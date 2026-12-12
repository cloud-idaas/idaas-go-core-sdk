package authentication

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/http"
)

// AzureVmOidcTokenProvider Azure VM Managed Identity OIDC Token 提供者。
// 通过 Azure IMDS 获取 Managed Identity ID Token，用于 IDaaS OIDC 联邦认证：
//
//	GET http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fmanagement.azure.com%2F
//	Header: Metadata: true
//
// 适用场景：authnMethod=OIDC、clientDeployEnvironment=AZURE_VM。
// resource 固定 https://management.azure.com/（取 ARM 令牌）；IMDS 返回 JSON
// {"access_token":"<JWT>","expires_on":"<unix秒>",...}；用 expires_on 判过期，
// 按固定 TTL 比例提前刷新；expires_on 解析失败回退到 JWT payload 的 exp，都失败则禁用缓存。
// 参考：https://learn.microsoft.com/azure/active-directory/managed-identities-azure-resources/how-to-use-vm-token
//
// 与 GCP 复用 metadataSource：共享刷新归宿主所有，每个调用只取消自己的等待。
// 已知期限使用固定计划和最小尝试间隔；失败冷却不隐式交付旧值。
type AzureVmOidcTokenProvider struct {
	httpClient http.HttpClient

	metadataSource
}

// azureImdsTokenResponse Azure IMDS Managed Identity Token 接口返回体
//
// 字段含义参考 https://learn.microsoft.com/azure/active-directory/managed-identities-azure-resources/how-to-use-vm-token#get-a-token-using-http
// 注意 expires_on / expires_in 等数值字段在 IMDS 响应中均为字符串类型（Azure 的历史设计）
type azureImdsTokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresOn   string `json:"expires_on"`
	ExpiresIn   string `json:"expires_in"`
	TokenType   string `json:"token_type"`
	Resource    string `json:"resource"`
}

// NewAzureVmOidcTokenProvider 创建 AzureVmOidcTokenProvider
//
// httpClient：HTTP 客户端（必填）
func NewAzureVmOidcTokenProvider(httpClient http.HttpClient) *AzureVmOidcTokenProvider {
	return &AzureVmOidcTokenProvider{
		httpClient:     httpClient,
		metadataSource: newMetadataSource(),
	}
}

// WithBaseContext 注入宿主级 baseCtx(factory 路径,与 CachedResultSupplier
// 同源)。baseCtx 取消时,在飞 worker 的 refreshCtx(WithTimeout(baseCtx,...))
// 收 ctx.Done 提前返回,worker 不挂到 imdsTimeout("goroutine 可被宿主关闭")。
//
// Experimental: GA 前可能调整 baseCtx 注入方式。
func (p *AzureVmOidcTokenProvider) WithBaseContext(ctx context.Context) *AzureVmOidcTokenProvider {
	p.configure(ctx, p.imdsTimeout)
	return p
}

// WithImdsTimeout 覆盖 IMDS 请求超时(默认 DefaultAzureImdsTimeout)。
// 仅供宿主在慢实例/特殊网络下调;生产路径无须调用。
//
// Experimental: GA 前可能调整。
func (p *AzureVmOidcTokenProvider) WithImdsTimeout(d time.Duration) *AzureVmOidcTokenProvider {
	p.imdsTimeout = d
	return p
}

// GetOidcToken 获取 OIDC Token（带轻量缓存，按固定 TTL 比例提前刷新）
func (p *AzureVmOidcTokenProvider) GetOidcToken() (string, error) {
	return p.GetOidcTokenWithContext(context.Background())
}

// GetOidcTokenWithContext 获取 OIDC Token,带 context。
// ctx 仅控制当前调用的等待；共享 IMDS 请求由来源宿主 baseCtx 和整体超时控制。
//
// 已有刷新时同步等待同一轮结果，来源成功限速窗口可交付仍有效值。
func (p *AzureVmOidcTokenProvider) GetOidcTokenWithContext(ctx context.Context) (string, error) {
	return p.get(ctx, constants.AzureVmIdentityTokenFetchFailed, "azure.imds", p.fetchImds)
}

// fetchImds 执行一次 IMDS token 请求 + 解析,返回 (token, expiresAt unix秒, err)。
// 不触碰 p.mu(无锁副作用),由调用方(worker)在 scoped lock 内写缓存。
func (p *AzureVmOidcTokenProvider) fetchImds(ctx context.Context) (tok string, expiresAt int64, err error) {
	tokenUrl := fmt.Sprintf(constants.AzureVmIdentityTokenUrlTemplate, url.QueryEscape(constants.AzureVmManagementResource))
	resp, metadata, err := http.ExecuteContextWithRetryMetadata(p.httpClient, ctx, &domain.HttpRequest{
		Method: enums.HttpMethodGet,
		URL:    tokenUrl,
		Headers: map[string]string{
			constants.HeaderMetadata: constants.HeaderMetadataValueTrue,
		},
	})
	if err != nil {
		return "", 0, errors.WithRetryMetadata(errors.NewCredentialError(
			constants.AzureVmIdentityTokenFetchFailed,
			fmt.Sprintf("Failed to fetch Azure VM identity token: %s", err.Error()),
			err,
		), metadata)
	}
	if !resp.IsSuccess() {
		return "", 0, errors.WithRetryMetadata(metadataResponseError(
			constants.ClientError,
			"Failed to fetch Azure VM identity token",
			resp,
		), metadata)
	}

	var imdsResp azureImdsTokenResponse
	if err := json.Unmarshal(resp.Body, &imdsResp); err != nil {
		return "", 0, errors.WithRetryMetadata(errors.NewCredentialError(
			constants.AzureVmIdentityTokenInvalidJson,
			fmt.Sprintf("Failed to parse Azure VM identity token JSON: %s", err.Error()),
			err,
		), metadata)
	}

	token := strings.TrimSpace(imdsResp.AccessToken)
	if token == "" {
		return "", 0, errors.WithRetryMetadata(errors.NewCredentialError(
			constants.AzureVmIdentityTokenEmpty,
			"Azure VM identity token response missing access_token field",
			nil,
		), metadata)
	}

	return token, resolveAzureTokenExpiresAt(imdsResp.ExpiresOn, token), nil
}

// resolveAzureTokenExpiresAt 解析 token 过期时间（unix 秒）
//
// 优先级：
// 1. IMDS 响应里的 expires_on（unix 秒字符串，Azure 官方推荐字段）
// 2. JWT payload 里的 exp 字段（兜底）
// 3. 都解析不出来 -> 返回 0，表示不缓存
func resolveAzureTokenExpiresAt(expiresOnStr, jwtToken string) int64 {
	if expiresOnStr != "" {
		if exp, err := strconv.ParseInt(expiresOnStr, 10, 64); err == nil && exp > 0 {
			return exp
		}
	}
	if exp, err := parseJwtExpiration(jwtToken); err == nil {
		return exp
	}
	return 0
}

package authentication

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/http"
)

// GcpVmOidcTokenProvider Google Cloud VM OIDC Token 提供者
//
// 通过 Google Cloud VM 元数据服务获取 ID Token，用于 IDaaS OIDC 联邦认证：
//
//	GET http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity
//
// ?audience=<URL-encoded audience>&format=full//	Header: Metadata-Flavor: Google
//
// 参考：https://cloud.google.com/compute/docs/instances/verifying-instance-identity
//
// 适用场景：authnMethod = OIDC、clientDeployEnvironment = GOOGLE_VM
//
// 实现细节：
// 1. audience 由调用方传入，约定为 IDaaS 配置中的 issuer endpoint
// 2. 元数据服务返回的是 JWT 字符串（裸 token，非 JSON）
// 3. 复用 parseJwtExpiration（与 FileOidcTokenProvider 一致）解析 exp，按固定 TTL 比例提前刷新
type GcpVmOidcTokenProvider struct {
	httpClient http.HttpClient
	audience   string

	metadataSource
}

// NewGcpVmOidcTokenProvider 创建 GcpVmOidcTokenProvider
//
// audience：写入 ID Token aud claim 的值，通常传入 IDaaS issuer endpoint（必填）
// httpClient：HTTP 客户端（必填）
func NewGcpVmOidcTokenProvider(httpClient http.HttpClient, audience string) *GcpVmOidcTokenProvider {
	return &GcpVmOidcTokenProvider{
		httpClient:     httpClient,
		audience:       audience,
		metadataSource: newMetadataSource(),
	}
}

// GetOidcToken 获取 OIDC Token（带轻量缓存，按固定 TTL 比例提前刷新）
func (p *GcpVmOidcTokenProvider) GetOidcToken() (string, error) {
	return p.GetOidcTokenWithContext(context.Background())
}

// GetOidcTokenWithContext 获取 OIDC Token,带 context。
// ctx 只控制本调用的等待，共享请求使用来源宿主的整体预算。
func (p *GcpVmOidcTokenProvider) GetOidcTokenWithContext(ctx context.Context) (string, error) {
	if p.audience == "" {
		return "", errors.NewConfigError(
			constants.OidcAudienceNotFound,
			"audience is required for GCP VM OIDC token (typically the IDaaS issuer endpoint)",
			nil,
		)
	}

	return p.get(ctx, constants.GcpVmIdentityTokenFetchFailed, "gcp.imds", p.fetchImds)
}

func (p *GcpVmOidcTokenProvider) fetchImds(ctx context.Context) (token string, expiresAt int64, err error) {
	tokenUrl := fmt.Sprintf(constants.GcpVmIdentityTokenUrlTemplate, url.QueryEscape(p.audience))
	resp, metadata, err := http.ExecuteContextWithRetryMetadata(p.httpClient, ctx, &domain.HttpRequest{
		Method: enums.HttpMethodGet,
		URL:    tokenUrl,
		Headers: map[string]string{
			constants.HeaderMetadataFlavor: constants.HeaderMetadataFlavorValueGoogle,
		},
	})
	if err != nil {
		return "", 0, errors.WithRetryMetadata(errors.NewCredentialError(
			constants.GcpVmIdentityTokenFetchFailed,
			"Failed to fetch GCP VM identity token",
			err,
		), metadata)
	}
	if !resp.IsSuccess() {
		return "", 0, errors.WithRetryMetadata(metadataResponseError(
			constants.ClientError,
			"Failed to fetch GCP VM identity token",
			resp,
		), metadata)
	}

	token = strings.TrimSpace(string(resp.Body))
	if token == "" {
		return "", 0, errors.WithRetryMetadata(errors.NewCredentialError(
			constants.GcpVmIdentityTokenEmpty,
			"GCP VM identity token response body is empty",
			nil,
		), metadata)
	}

	exp, err := parseJwtExpiration(token)
	if err != nil {
		// JWT 解析失败不阻断本轮使用，也不跨轮缓存成功结果。
		exp = 0
	}

	return token, exp, nil
}

// Audience 返回当前 audience 值
func (p *GcpVmOidcTokenProvider) Audience() string {
	return p.audience
}

// WithBaseContext sets the source owner before the provider is published.
func (p *GcpVmOidcTokenProvider) WithBaseContext(ctx context.Context) *GcpVmOidcTokenProvider {
	p.configure(ctx, p.imdsTimeout)
	return p
}

// WithImdsTimeout sets the shared IMDS operation budget before publication.
func (p *GcpVmOidcTokenProvider) WithImdsTimeout(d time.Duration) *GcpVmOidcTokenProvider {
	p.imdsTimeout = d
	return p
}

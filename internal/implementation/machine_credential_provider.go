package implementation

import (
	"context"
	"net/http"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/implementation/authentication"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/tokenrefresh"
	"github.com/cloud-idaas/idaas-go-core-sdk/oauth2"
	"github.com/cloud-idaas/idaas-go-core-sdk/plugin"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
	"github.com/cloud-idaas/idaas-go-core-sdk/util"
)

// IDaaSMachineCredentialProvider 机器凭证提供者 ( Layer3)
// 支持 8 种认证方式的 switch
type IDaaSMachineCredentialProvider struct {
	*AbstractRefreshedCredentialProvider
	config           *config.IDaaSClientConfig
	authority        *tokenrefresh.Authority
	httpClient       sdkhttp.HttpClient
	pluginHTTPClient sdkhttp.HttpClient
	pluginHTTPError  error
	// scope 构造时绑定、之后不变，所有 grant 都发送它。
	// 不读 config.Scope：factory 按 scope 为每个 scope 各建一个 provider，共享同一份 config。
	scope         string
	oidcSource    provider.OidcTokenProvider
	metadataOwner *DefaultMetadataSourceOwner
	pkcs7Source   provider.Pkcs7AttestedDocumentProvider
	sourceTimeout time.Duration
	cancel        context.CancelFunc
}

// NewIDaaSMachineCredentialProvider 创建使用 cfg.Scope 的 IDaaSMachineCredentialProvider。
func NewIDaaSMachineCredentialProvider(
	cfg *config.IDaaSClientConfig,
	staleBehavior enums.StaleValueBehavior,
	httpClient sdkhttp.HttpClient,
) *IDaaSMachineCredentialProvider {
	return NewIDaaSMachineCredentialProviderForScope(cfg, cfg.Scope, staleBehavior, httpClient)
}

// NewIDaaSMachineCredentialProviderForScope 创建向 token endpoint 请求指定 scope 的
// IDaaSMachineCredentialProvider。
func NewIDaaSMachineCredentialProviderForScope(
	cfg *config.IDaaSClientConfig,
	scope string,
	staleBehavior enums.StaleValueBehavior,
	httpClient sdkhttp.HttpClient,
) *IDaaSMachineCredentialProvider {
	mcp := &IDaaSMachineCredentialProvider{
		config:     cfg,
		httpClient: httpClient,
		scope:      scope,
	}

	// Refresh windows use the token's effective lifetime; ctx propagates cancellation.
	refreshFunc := func(ctx context.Context) (*cache.RefreshResult[credential.IDaaSCredential], error) {
		startedAt := time.Now()
		cred, err := mcp.refreshCredential(ctx)
		if err != nil {
			return nil, err
		}
		// HTTP responses already use the token request's start time. Only plugin
		// results need the entire invocation bounded by its start time.
		pluginStartedAt := time.Time{}
		if mcp.config.AuthnConfiguration.AuthnMethod == enums.TokenAuthnMethodPlugin {
			pluginStartedAt = startedAt
		}
		grant, _ := cred.(*tokenrefresh.Grant)
		if grant != nil {
			cred = grant.IDaaSTokenResponse
		}
		response, err := normalizeCredential(cred, pluginStartedAt)
		if err != nil {
			return nil, err
		}
		result, err := cache.NewRefreshResultWithExpiration[credential.IDaaSCredential](
			response, response.ReceivedAt, response.ExpirationTime(),
		)
		if err != nil {
			return nil, err
		}
		if grant != nil {
			grant.IDaaSTokenResponse = response
			result.Value = grant
		}
		return &result, nil
	}

	mcp.AbstractRefreshedCredentialProvider = NewAbstractRefreshedCredentialProvider(
		refreshFunc,
		staleBehavior,
	)
	// 设置 scope 使 RefreshEvent 能携带 scope 信息。
	mcp.SetScope(scope)
	mode, err := cfg.EffectiveFailureMode()
	if err != nil {
		mode = enums.FailureModeStrict
	}
	mcp.supplier.WithTokenPolicy(mode).WithSafeBackoffDiagnostics().WithAsyncRefreshTimeout(CredentialTimeout(cfg, false, 0))

	return mcp
}

// WithHumanAuthority shares revocation state only among this login's target providers.
func (p *IDaaSMachineCredentialProvider) WithHumanAuthority(a *tokenrefresh.Authority) *IDaaSMachineCredentialProvider {
	p.authority = a
	return p
}

// Called only for the target client_credentials exchange. Generic status codes,
// malformed scope input and assertion errors do not establish revocation.
func isFederationRejection(err error) bool {
	c := errors.Classify(err)
	return !c.IsRetryable && ((c.StatusCode == http.StatusForbidden && c.ErrorCode == "application_disabled") ||
		(c.StatusCode == http.StatusNotFound && c.ErrorCode == "scope_not_found"))
}

func normalizeCredential(value credential.IDaaSCredential, startedAt time.Time) (*credential.IDaaSTokenResponse, error) {
	original, ok := value.(*credential.IDaaSTokenResponse)
	if !ok || original == nil {
		return nil, errors.NewCredentialError(constants.InvalidTokenResponse, "credential source must return a non-nil *credential.IDaaSTokenResponse", nil)
	}
	response := original.Clone()
	if !original.ReceivedAt.IsZero() && (startedAt.IsZero() || original.ReceivedAt.Before(startedAt)) {
		// Preserve an earlier legacy base without postponing invocation expiry.
		startedAt = original.ReceivedAt
	}
	// Also bound already-normalized responses, whose Normalize call preserves
	// their existing deadline. Work on the clone so the plugin retains ownership.
	if !startedAt.IsZero() && response.ExpiresIn > 0 {
		deadline := startedAt.Add(util.DurationFromSeconds(response.ExpiresIn)).Truncate(time.Second).Unix()
		if response.ExpiresAt == nil || deadline < *response.ExpiresAt {
			response.ExpiresAt = &deadline
		}
	}
	if err := response.Normalize(startedAt, time.Now()); err != nil {
		return nil, err
	}
	return response, nil
}

// refreshCredential 根据 authn_method 刷新凭证 (ctx 透传到刷新链路)
func (p *IDaaSMachineCredentialProvider) refreshCredential(ctx context.Context) (credential.IDaaSCredential, error) {
	if p.config.AuthnConfiguration == nil {
		return nil, errors.NewConfigError(constants.AuthnConfigurationNotFound, "Authn configuration is required", nil)
	}

	switch p.config.AuthnConfiguration.AuthnMethod {
	case enums.TokenAuthnMethodClientSecretBasic,
		enums.TokenAuthnMethodClientSecretPost,
		enums.TokenAuthnMethodClientSecretJwt:
		return p.getClientSecretCredential(ctx)
	case enums.TokenAuthnMethodPrivateKeyJwt:
		return p.getPrivateKeyJwtCredential(ctx)
	case enums.TokenAuthnMethodPca:
		return p.getPcaCredential(ctx)
	case enums.TokenAuthnMethodPkcs7:
		return p.getPkcs7Credential(ctx)
	case enums.TokenAuthnMethodOidc:
		return p.getOidcCredential(ctx)
	case enums.TokenAuthnMethodPlugin:
		return p.getPluginCredential(ctx)
	default:
		return nil, errors.NewClientError(constants.UnsupportedAuthenticationMethod, "Unsupported authn method: "+string(p.config.AuthnConfiguration.AuthnMethod), nil)
	}
}

// loadPrivateKeyFromEnv 从环境变量加载 PEM 私钥，供 getPcaCredential / getPrivateKeyJwtCredential 共用
func (p *IDaaSMachineCredentialProvider) loadPrivateKeyFromEnv(authnMethodLabel string) (interface{}, error) {
	return loadClientPrivateKey(p.config, authnMethodLabel)
}

// getPcaCredential 获取 PCA (Private CA) X509 证书凭证
//
// 与 Java SDK IDaaSMachineCredentialProvider.case PCA 完全对齐：
// - 复用 StaticX509AssertionProvider 构造 JWT assertion（iss=sub=clientId）
// - 调用 OAuth2TokenUtil.GetTokenByX509JwtBearer 发送 token 请求
// - 必填配置：privateKeyEnvVarName、clientX509Certificate、x509CertChains、applicationFederatedCredentialName
func (p *IDaaSMachineCredentialProvider) getPcaCredential(ctx context.Context) (credential.IDaaSCredential, error) {
	authnConf := p.config.AuthnConfiguration
	privateKey, err := p.loadPrivateKeyFromEnv("pca")
	if err != nil {
		return nil, err
	}

	// 配置必填项（applicationFederatedCredentialName / clientX509Certificate / x509CertChains）
	// 已在 config.ConfigValidator.Validate 中校验，此处不再重复。
	// provider 侧只保留运行期才能知道的检查：环境变量取值与私钥解析（已在 loadPrivateKeyFromEnv 中完成）。

	x509Provider := authentication.NewStaticX509AssertionProvider(
		p.config.ClientId,
		privateKey,
		authnConf.ClientX509Certificate,
		authnConf.X509CertChains,
		authnConf.ApplicationFederatedCredentialName,
		p.config.TokenEndpoint,
		p.scope,
		p.httpClient,
	)
	return x509Provider.GetCredentialWithContext(ctx)
}

// getClientSecretCredential 获取 Client Secret 凭证 (ctx 透传)
func (p *IDaaSMachineCredentialProvider) getClientSecretCredential(ctx context.Context) (credential.IDaaSCredential, error) {
	clientSecret, err := readClientSecret(p.config)
	if err != nil {
		return nil, err
	}

	secretProvider := authentication.NewStaticClientSecretAssertionProvider(
		p.config.ClientId,
		clientSecret,
		p.config.TokenEndpoint,
		p.scope,
		p.config.AuthnConfiguration.AuthnMethod,
		p.httpClient,
	)
	return secretProvider.GetCredentialWithContext(ctx)
}

// getPrivateKeyJwtCredential 获取 Private Key JWT 凭证 (ctx 透传)
//
// 复用 loadPrivateKeyFromEnv（与 getPcaCredential 共用），消除重复的环境变量读取 +
// PEM 解析逻辑 (DRY 修复)。
func (p *IDaaSMachineCredentialProvider) getPrivateKeyJwtCredential(ctx context.Context) (credential.IDaaSCredential, error) {
	privateKey, err := p.loadPrivateKeyFromEnv("private_key_jwt")
	if err != nil {
		return nil, err
	}

	keyProvider := authentication.NewStaticPrivateKeyAssertionProvider(
		p.config.ClientId,
		privateKey,
		p.config.TokenEndpoint,
		p.scope,
		p.httpClient,
	)
	return keyProvider.GetCredentialWithContext(ctx)
}

// getPkcs7Credential 获取 PKCS7 联邦凭证（按 authnConfiguration.clientDeployEnvironment 路由到不同 attestation provider）(ctx 透传)
//
// 与 Java SDK IDaaSMachineCredentialProvider.case PKCS7 完全对齐。
func (p *IDaaSMachineCredentialProvider) getPkcs7Credential(ctx context.Context) (credential.IDaaSCredential, error) {
	return p.getPkcs7CredentialForDeployEnv(ctx, p.config.AuthnConfiguration.ClientDeployEnvironment)
}

// getPkcs7CredentialForDeployEnv 根据 deployEnv 路由到具体的 PKCS7 attestation provider (ctx 透传)
func (p *IDaaSMachineCredentialProvider) getPkcs7CredentialForDeployEnv(ctx context.Context, deployEnv enums.ClientDeployEnvironmentEnum) (credential.IDaaSCredential, error) {
	var attestedDoc string
	var err error
	if p.pkcs7Source != nil {
		attestedDoc, err = fetchCustomAssertion(ctx, p.config, p.oidcSource, p.pkcs7Source, p.sourceTimeout)
	} else {
		attestedDoc, err = fetchPkcs7AttestedDocument(ctx, p.config, p.httpClient, deployEnv)
	}
	if err != nil {
		return nil, err
	}
	return oauth2.NewOAuth2TokenUtil(p.httpClient).GetTokenWithPKCS7AttestedDocumentWithContext(
		ctx,
		p.config.TokenEndpoint,
		p.config.ClientId,
		p.config.AuthnConfiguration.ApplicationFederatedCredentialName,
		attestedDoc,
		p.scope,
	)
}

// getOidcCredential 获取 OIDC 联邦凭证（按 authnConfiguration.clientDeployEnvironment 路由到不同 oidc token provider）(ctx 透传)
//
// 与 Java SDK IDaaSMachineCredentialProvider.case OIDC 完全对齐。
func (p *IDaaSMachineCredentialProvider) getOidcCredential(ctx context.Context) (credential.IDaaSCredential, error) {
	return p.getOidcCredentialForDeployEnv(ctx, p.config.AuthnConfiguration.ClientDeployEnvironment)
}

// getOidcCredentialForDeployEnv 根据 deployEnv 路由到具体的 OIDC token provider (ctx 透传)
func (p *IDaaSMachineCredentialProvider) getOidcCredentialForDeployEnv(ctx context.Context, deployEnv enums.ClientDeployEnvironmentEnum) (credential.IDaaSCredential, error) {
	var oidcToken string
	var grant *tokenrefresh.Grant
	var err error
	source, human := p.oidcSource.(*authentication.HumanFederatedOidcTokenProvider)
	switch {
	case human && p.authority == &source.Authority:
		sourceCtx, cancel := sourceContext(ctx, p.config, p.sourceTimeout)
		oidcToken, grant, err = source.GetAssertionForExchange(sourceCtx, p.config.ClientId, p.scope)
		if err == nil {
			err = sourceCtx.Err()
		}
		cancel()
	case p.oidcSource != nil:
		oidcToken, err = fetchCustomAssertion(ctx, p.config, p.oidcSource, p.pkcs7Source, p.sourceTimeout)
	case p.metadataOwner != nil:
		oidcToken, err = p.metadataOwner.GetOidcTokenWithContext(ctx)
	default:
		oidcToken, err = fetchOidcToken(ctx, p.config, p.httpClient, deployEnv)
	}
	if err != nil {
		return nil, err
	}
	if grant == nil && p.authority != nil {
		grant = p.authority.Begin(p.config.ClientId, p.scope)
	}
	if grant != nil && tokenrefresh.Revoked(grant) {
		return nil, cache.ErrRefreshInvalidated
	}
	tokenResp, err := oauth2.NewOAuth2TokenUtil(p.httpClient).GetTokenWithOIDCFederatedCredentialWithContext(
		ctx,
		p.config.TokenEndpoint,
		p.config.ClientId,
		p.config.AuthnConfiguration.ApplicationFederatedCredentialName,
		oidcToken,
		p.scope,
	)
	if err != nil {
		if p.config.AuthnConfiguration.IdentityType == enums.AuthenticationIdentityHuman && isFederationRejection(err) {
			if grant != nil {
				if errors.Classify(err).ErrorCode == "application_disabled" {
					grant.RevokeApplication()
				} else {
					grant.RevokeScope()
				}
			}
			return nil, tokenrefresh.Rejection{Cause: err}
		}
		return nil, err
	}
	if grant != nil {
		grant.IDaaSTokenResponse = tokenResp
		return grant, nil
	}
	return tokenResp, nil
}

type pluginHTTPClientKey struct{}

type pluginHTTPTransport struct {
	client sdkhttp.HttpClient
	err    error
}

// PluginHTTPClient reads the request-scoped transport, including through
// contexts derived by a delegating plugin.
func PluginHTTPClient(ctx context.Context) (sdkhttp.HttpClient, error) {
	if ctx == nil {
		return nil, nil
	}
	transport, _ := ctx.Value(pluginHTTPClientKey{}).(pluginHTTPTransport)
	return transport.client, transport.err
}

// WithPluginHTTPClient binds the factory-owned transport before the provider is used.
func (p *IDaaSMachineCredentialProvider) WithPluginHTTPClient(client sdkhttp.HttpClient, err error) {
	p.pluginHTTPClient, p.pluginHTTPError = client, err
}

// getPluginCredential 通过插件获取凭证，并将取消和超时传给插件。
func (p *IDaaSMachineCredentialProvider) getPluginCredential(ctx context.Context) (*credential.IDaaSTokenResponse, error) {
	pluginName := p.config.AuthnConfiguration.PluginName
	// 查注册表前先校验 pluginName 非空（防御性：即使调用方绕过了 validator 也不会用空名查注册表）
	if pluginName == "" {
		return nil, errors.NewConfigError(constants.PluginNameNotFound, "pluginName is required for PLUGIN authentication", nil)
	}

	registry := plugin.GetInstance()
	pluginProvider, err := registry.GetPlugin(pluginName)
	if err != nil {
		return nil, err
	}

	if p.sourceTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, p.sourceTimeout)
		defer cancel()
	}
	if snapshot, ok := pluginProvider.(provider.PluginCredentialProviderWithConfig); ok {
		if p.pluginHTTPClient != nil || p.pluginHTTPError != nil {
			ctx = context.WithValue(ctx, pluginHTTPClientKey{}, pluginHTTPTransport{client: p.pluginHTTPClient, err: p.pluginHTTPError})
		}
		return snapshot.GetIDaaSCredentialWithConfig(ctx, p.scope, p.config.Clone())
	}
	if err := acquirePluginInvocation(ctx); err != nil {
		return nil, err
	}
	defer releasePluginInvocation()
	// 优先使用 context 版本,使插件能响应调用方取消/超时;
	// 未实现 PluginCredentialProviderWithContext 的插件回退到无 ctx 版本。
	if withCtx, ok := pluginProvider.(provider.PluginCredentialProviderWithContext); ok {
		return withCtx.GetIDaaSCredentialWithContext(ctx, p.scope)
	}
	return pluginProvider.GetIDaaSCredential(p.scope)
}

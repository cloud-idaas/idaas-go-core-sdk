package implementation

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/oauth2"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

// IDaaSMachineTokenExchangeCredentialProvider 机器令牌交换凭证提供者 ( Layer3)
//
// 客户端认证与 Java SDK 一致，支持 PLUGIN 以外的全部 authn method：
// client_secret_basic / client_secret_post / client_secret_jwt / private_key_jwt / PCA / PKCS7 / OIDC。
// 认证材料（secret、私钥、attested document、OIDC token）在每次请求时读取，凭证轮换后无需重建 provider。
//
// 重构:ExchangeToken 签名由 (subjectToken, actorToken string) 改为
// (req TokenExchangeRequest),token type 参数化,不再硬编码。
type IDaaSMachineTokenExchangeCredentialProvider struct {
	tokenUtil  *oauth2.OAuth2TokenUtil
	config     *config.IDaaSClientConfig
	httpClient http.HttpClient
	// scope 构造时绑定；req.Scope 为空时使用它 (与 machine provider 的 一致)。
	scope            string
	oidcSource       provider.OidcTokenProvider
	pkcs7Source      provider.Pkcs7AttestedDocumentProvider
	sourceTimeout    time.Duration
	baseCtx          context.Context
	cancel           context.CancelFunc
	ownedHTTP        bool
	metadataOwner    *DefaultMetadataSourceOwner
	borrowedMetadata bool
	closeOnce        sync.Once
	lifecycleMu      sync.Mutex
	closed           bool
}

// NewIDaaSMachineTokenExchangeCredentialProvider 创建 IDaaSMachineTokenExchangeCredentialProvider。
// scope 是 req.Scope 为空时发送的默认 scope。
func NewIDaaSMachineTokenExchangeCredentialProvider(
	cfg *config.IDaaSClientConfig,
	scope string,
	httpClient http.HttpClient,
) *IDaaSMachineTokenExchangeCredentialProvider {
	base, cancel := context.WithCancel(context.Background())
	return &IDaaSMachineTokenExchangeCredentialProvider{
		tokenUtil:     oauth2.NewOAuth2TokenUtil(httpClient),
		config:        cfg,
		httpClient:    httpClient,
		scope:         scope,
		baseCtx:       base,
		cancel:        cancel,
		metadataOwner: NewDefaultMetadataSourceOwner(cfg, httpClient, base),
	}
}

// ExchangeToken 交换令牌。内部委托给 ExchangeTokenWithContext。
func (p *IDaaSMachineTokenExchangeCredentialProvider) ExchangeToken(
	req provider.TokenExchangeRequest,
) (credential.IDaaSCredential, error) {
	return p.ExchangeTokenWithContext(context.Background(), req)
}

// ExchangeTokenWithContext 交换令牌,带 context。
// ctx 透传到 token endpoint 请求,使令牌交换可被上层请求取消。
func (p *IDaaSMachineTokenExchangeCredentialProvider) ExchangeTokenWithContext(
	ctx context.Context,
	req provider.TokenExchangeRequest,
) (credential.IDaaSCredential, error) {
	// RFC 8693：subject_token 为 REQUIRED。空值在客户端拦截（ClientError），
	// 不再原样发往服务端——省一次网络往返，且负例行为不依赖服务端是否严格。
	if strings.TrimSpace(req.SubjectToken) == "" {
		return nil, errors.NewClientError(
			constants.SubjectTokenNotFound,
			"subject_token is required for RFC 8693 token exchange (rejected client-side, no request sent)",
			nil,
		)
	}

	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := p.admitExchange(); err != nil {
		return nil, err
	}
	if p.baseCtx != nil {
		if err := p.baseCtx.Err(); err != nil {
			return nil, err
		}
	}
	custom := p.config.AuthnConfiguration != nil && (p.config.AuthnConfiguration.AuthnMethod == enums.TokenAuthnMethodOidc && p.oidcSource != nil || p.config.AuthnConfiguration.AuthnMethod == enums.TokenAuthnMethodPkcs7 && p.pkcs7Source != nil)
	budget := CredentialTimeout(p.config, custom, p.sourceTimeout)
	if req.Authentication != nil {
		budget = HTTPBudget(p.config) + time.Second
	}
	requestCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	// Bind a single-use exchange to the owning provider's lifetime as well.
	if p.baseCtx != nil {
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-p.baseCtx.Done():
				cancel()
			case <-done:
			case <-requestCtx.Done():
			}
		}()
	}
	ctx = requestCtx
	auth, err := p.exchangeAuthentication(ctx, req.Authentication, custom)
	if err != nil {
		return nil, err
	}
	params, err := exchangeParameters(req, p.scope)
	if err != nil {
		return nil, err
	}

	// Admission and Close share a lock. Once admitted, a request may finish;
	// transport callbacks run outside this lock so Close never waits on HTTP.
	if err := p.admitExchange(); err != nil {
		return nil, err
	}
	result, err := p.tokenUtil.TokenExchangeWithParametersWithContext(
		ctx,
		p.config.TokenEndpoint,
		auth,
		params,
	)
	if err != nil {
		return nil, err
	}
	if err := requestCtx.Err(); err != nil {
		return nil, err
	}
	if p.baseCtx != nil {
		if err := p.baseCtx.Err(); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// exchangeAuthentication resolves only the authentication material for this call.
func (p *IDaaSMachineTokenExchangeCredentialProvider) exchangeAuthentication(ctx context.Context, explicit *oauth2.ClientAuthentication, custom bool) (oauth2.ClientAuthentication, error) {
	if explicit != nil {
		return *explicit, nil
	}
	if !custom {
		if p.metadataOwner != nil {
			assertion, err := p.metadataOwner.GetOidcTokenWithContext(ctx)
			if err != nil {
				return oauth2.ClientAuthentication{}, err
			}
			return oauth2.ClientAuthentication{Form: url.Values{"client_id": {p.config.ClientId}, "application_federated_credential_name": {p.config.AuthnConfiguration.ApplicationFederatedCredentialName}, "client_assertion_type": {constants.AssertionTypeIdTokenBearer}, "client_assertion": {assertion}}}, nil
		}
		return buildClientAuthentication(ctx, p.config, p.httpClient)
	}
	assertion, err := fetchCustomAssertion(ctx, p.config, p.oidcSource, p.pkcs7Source, p.sourceTimeout)
	if err != nil {
		return oauth2.ClientAuthentication{}, err
	}
	form := url.Values{"client_id": {p.config.ClientId}, "application_federated_credential_name": {p.config.AuthnConfiguration.ApplicationFederatedCredentialName}}
	assertionType := constants.AssertionTypePkcs7Bearer
	if p.config.AuthnConfiguration.AuthnMethod == enums.TokenAuthnMethodOidc {
		assertionType = constants.AssertionTypeIdTokenBearer
	}
	form.Set("client_assertion_type", assertionType)
	form.Set("client_assertion", assertion)
	return oauth2.ClientAuthentication{Form: form}, nil
}

// exchangeParameters applies defaults without changing authentication or input.
func exchangeParameters(req provider.TokenExchangeRequest, defaultScope string) (oauth2.TokenExchangeParameters, error) {
	if req.ActorToken == "" && req.ActorTokenType != "" {
		return oauth2.TokenExchangeParameters{}, errors.NewClientError(constants.InvalidParameter, "actor_token_type requires actor_token", nil)
	}

	// token type 默认值:urn:ietf:params:oauth:token-type:access_token
	subjectTokenType := req.SubjectTokenType
	if subjectTokenType == "" {
		subjectTokenType = "urn:ietf:params:oauth:token-type:access_token"
	}
	actorTokenType := req.ActorTokenType
	if actorTokenType == "" && req.ActorToken != "" {
		actorTokenType = "urn:ietf:params:oauth:token-type:access_token"
	}
	scope := req.Scope
	if scope == "" {
		scope = defaultScope
	}

	return oauth2.TokenExchangeParameters{
		SubjectToken: req.SubjectToken, SubjectTokenType: subjectTokenType,
		ActorToken: req.ActorToken, ActorTokenType: actorTokenType,
		RequestedTokenType: req.RequestedTokenType, Scope: scope,
		Audience: req.Audience, AdditionalForm: req.AdditionalForm,
	}, nil
}

func (p *IDaaSMachineTokenExchangeCredentialProvider) WithCredentialSources(oidc provider.OidcTokenProvider, pkcs7 provider.Pkcs7AttestedDocumentProvider, timeout time.Duration) *IDaaSMachineTokenExchangeCredentialProvider {
	p.oidcSource, p.pkcs7Source, p.sourceTimeout = oidc, pkcs7, timeout
	return p
}
func (p *IDaaSMachineTokenExchangeCredentialProvider) WithLifecycleContext(ctx context.Context) *IDaaSMachineTokenExchangeCredentialProvider {
	if ctx == nil {
		ctx = context.Background()
	}
	p.cancel()
	if !p.borrowedMetadata {
		_ = p.metadataOwner.Close()
	}
	p.baseCtx, p.cancel = context.WithCancel(ctx)
	if !p.borrowedMetadata {
		p.metadataOwner = NewDefaultMetadataSourceOwner(p.config, p.httpClient, p.baseCtx)
	}
	return p
}

// WithDefaultMetadataSource borrows the factory generation's source owner.
func (p *IDaaSMachineTokenExchangeCredentialProvider) WithDefaultMetadataSource(owner *DefaultMetadataSourceOwner) *IDaaSMachineTokenExchangeCredentialProvider {
	if !p.borrowedMetadata {
		_ = p.metadataOwner.Close()
	}
	p.metadataOwner, p.borrowedMetadata = owner, true
	return p
}
func (p *IDaaSMachineTokenExchangeCredentialProvider) OwnHTTPClient() *IDaaSMachineTokenExchangeCredentialProvider {
	p.ownedHTTP = true
	return p
}

func (p *IDaaSMachineTokenExchangeCredentialProvider) Close() error {
	p.closeOnce.Do(func() {
		p.lifecycleMu.Lock()
		p.closed = true
		if p.cancel != nil {
			p.cancel()
		}
		p.lifecycleMu.Unlock()
		if !p.borrowedMetadata {
			_ = p.metadataOwner.Close()
		}
		if p.ownedHTTP {
			if closer, ok := p.httpClient.(http.ResourceCloser); ok {
				closer.CloseIdleConnections()
			}
		}
	})
	return nil
}

func (p *IDaaSMachineTokenExchangeCredentialProvider) admitExchange() error {
	p.lifecycleMu.Lock()
	defer p.lifecycleMu.Unlock()
	if p.closed {
		return context.Canceled
	}
	if p.baseCtx != nil {
		return p.baseCtx.Err()
	}
	return nil
}

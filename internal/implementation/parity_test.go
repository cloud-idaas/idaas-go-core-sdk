package implementation

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/oauth2"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
	"github.com/golang-jwt/jwt/v4"
)

func TestReviewExchangeAuthenticationRejectsEC(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.MarshalECPrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("REVIEW_EXCHANGE_EC_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})))
			cfg := &config.IDaaSClientConfig{ClientId: "synthetic-client", TokenEndpoint: "https://example.test/token", AuthnConfiguration: &config.IdentityAuthenticationConfiguration{AuthnMethod: enums.TokenAuthnMethodPrivateKeyJwt, PrivateKeyEnvVarName: "REVIEW_EXCHANGE_EC_KEY"}}
			if _, err := buildClientAuthentication(context.Background(), cfg, nil); !sdkerrors.HasCode(err, constants.UnsupportedPrivateKeyType) {
				t.Fatal("exchange authentication accepted EC")
			}
		})
	}
}

func TestPluginResultParity(t *testing.T) {
	now := time.Now()
	expired := now.Unix()
	future := now.Add(time.Hour).Unix()
	var typedNil *credential.IDaaSTokenResponse
	for _, value := range []credential.IDaaSCredential{nil, typedNil, &credential.IDaaSTokenResponse{AccessToken: "x", TokenType: "Bearer"}, &credential.IDaaSTokenResponse{AccessToken: "x", TokenType: "Bearer", ExpiresAt: &future}, &credential.IDaaSTokenResponse{AccessToken: "x", ExpiresIn: 60}, &credential.IDaaSTokenResponse{AccessToken: "x", TokenType: "Bearer", ExpiresIn: 60, ExpiresAt: &expired}} {
		if r, e := normalizeCredential(value, now); e == nil || r != nil {
			t.Fatalf("invalid plugin result %v %v", r, e)
		}
	}
	absolute := now.Add(30 * time.Second).Unix()
	source := &credential.IDaaSTokenResponse{AccessToken: "custom", TokenType: "bEaReR", ExpiresIn: 60, ExpiresAt: &absolute, IssuedTokenType: "issued", RefreshToken: "refresh"}
	r, e := normalizeCredential(source, now)
	if e != nil || r.TokenType != "Bearer" || r.GetExpiresAt() != absolute || r.IssuedTokenType != "issued" || r.RefreshToken != "refresh" {
		t.Fatal(r, e)
	}
	if source.TokenType != "bEaReR" {
		t.Fatal("plugin response mutated")
	}
	old := &credential.IDaaSTokenResponse{AccessToken: "old", TokenType: "bearer", ExpiresIn: 60, ReceivedAt: now.Add(-30 * time.Second)}
	r, e = normalizeCredential(old, now)
	if e != nil || r.GetExpiresAt() != old.ReceivedAt.Add(time.Minute).Unix() {
		t.Fatal("legacy deadline lost", r, e)
	}
	if old.ExpiresAt != nil || old.TokenType != "bearer" {
		t.Fatal("legacy response mutated")
	}
}

func TestReviewNormalizedPluginDeadlineIsCopied(t *testing.T) {
	now := time.Now()
	source := &credential.IDaaSTokenResponse{AccessToken: "synthetic", TokenType: "Bearer", ExpiresIn: 3600, ReceivedAt: now}
	if err := source.Normalize(now, now); err != nil {
		t.Fatal(err)
	}
	result, err := normalizeCredential(source, now)
	if err != nil {
		t.Fatal(err)
	}
	expiry := result.GetExpiresAt()
	*source.ExpiresAt = 1
	if result.GetExpiresAt() != expiry {
		t.Fatal("plugin retained ownership of the cached deadline")
	}
}
func TestCredentialBudgets(t *testing.T) {
	cfg := &config.IDaaSClientConfig{HttpConfiguration: &config.HttpConfiguration{ConnectTimeout: 60000, ReadTimeout: 60000}, AuthnConfiguration: &config.IdentityAuthenticationConfiguration{}}
	h := 180 * time.Second
	for _, tt := range []struct {
		method enums.TokenAuthnMethod
		env    enums.ClientDeployEnvironmentEnum
		custom bool
		source time.Duration
		want   time.Duration
	}{
		{enums.TokenAuthnMethodClientSecretBasic, "", false, 0, h + time.Second},
		{enums.TokenAuthnMethodPkcs7, enums.ClientDeployEnvironmentAwsEc2, false, 0, 3*h + time.Second},
		{enums.TokenAuthnMethodOidc, enums.ClientDeployEnvironmentGoogleVm, false, 0, 2*h + time.Second},
		{enums.TokenAuthnMethodOidc, enums.ClientDeployEnvironmentAzureVm, false, 0, 2*h + time.Second},
		{enums.TokenAuthnMethodOidc, enums.ClientDeployEnvironmentComputer, false, 0, h + time.Second},
		{enums.TokenAuthnMethodOidc, "CUSTOM", true, 0, 2*h + time.Second},
		{enums.TokenAuthnMethodOidc, "CUSTOM", true, 15 * time.Minute, 15*time.Minute + h + time.Second},
		{enums.TokenAuthnMethodPlugin, "", false, 0, 3*h + time.Second},
		{enums.TokenAuthnMethodPlugin, "", false, 15 * time.Minute, 15*time.Minute + time.Second},
	} {
		cfg.AuthnConfiguration.AuthnMethod = tt.method
		cfg.AuthnConfiguration.ClientDeployEnvironment = tt.env
		if got := CredentialTimeout(cfg, tt.custom, tt.source); got != tt.want {
			t.Fatalf("%+v: %s", tt, got)
		}
	}
	if HTTPBudget(nil) != 25*time.Second || CredentialTimeout(nil, false, 0) != 26*time.Second {
		t.Fatal("default budgets")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if AcquirePluginConfiguration(ctx) == nil {
		ReleasePluginConfiguration() /* select can acquire if both ready; verify canceled fence below */
	}
	if e := AcquirePluginConfiguration(context.Background()); e != nil {
		t.Fatal(e)
	}
	ctx, stop := context.WithTimeout(context.Background(), time.Millisecond)
	defer stop()
	if AcquirePluginConfiguration(ctx) == nil {
		t.Fatal("legacy fence ignored")
	}
	ReleasePluginConfiguration()
}
func TestExchangeExplicitParametersAndIsolation(t *testing.T) {
	var forms []url.Values
	cfg := &config.IDaaSClientConfig{ClientId: "unused", TokenEndpoint: "https://token", Scope: "a|read"}
	client := &mockHttpClientForImpl{executeFn: func(r *domain.HttpRequest) (*domain.HttpResponse, error) {
		f, _ := url.ParseQuery(r.Body.(string))
		forms = append(forms, f)
		if r.Headers["Authorization"] != "explicit" {
			t.Error("explicit auth not used")
		}
		return &domain.HttpResponse{StatusCode: 200, Body: []byte(`{"access_token":"exchange","token_type":"bearer","expires_in":60,"issued_token_type":"issued","scope":"returned","id_token":"id","refresh_token":"refresh"}`)}, nil
	}}
	p := NewIDaaSMachineTokenExchangeCredentialProvider(cfg, cfg.Scope, client).WithLifecycleContext(context.Background())
	defer p.Close()
	auth := oauth2.ClientAuthentication{Form: url.Values{"custom_auth": {"value"}}, Headers: map[string]string{"Authorization": "explicit"}}
	request := provider.TokenExchangeRequest{SubjectToken: "subject", SubjectTokenType: "subject-type", ActorToken: "actor", ActorTokenType: constants.TokenTypeAGIActorToken, RequestedTokenType: "requested", Scope: "explicit scope", Audience: "audience", Authentication: &auth, AdditionalForm: url.Values{"resource": {"one", "two"}}}
	for i := 0; i < 2; i++ {
		r, e := p.ExchangeToken(request)
		if e != nil {
			t.Fatal(e)
		}
		token := r.(*credential.IDaaSTokenResponse)
		if token.TokenType != "Bearer" || token.IssuedTokenType != "issued" || token.IdToken != "id" || token.Scope != "returned" || token.RefreshToken != "refresh" {
			t.Fatal(token)
		}
	}
	if len(forms) != 2 {
		t.Fatal("exchange cached")
	}
	f := forms[0]
	if f.Get("audience") != "audience" || f.Get("scope") != "explicit scope" || f.Get("subject_token_type") != "subject-type" || f.Get("actor_token_type") != constants.TokenTypeAGIActorToken || f.Get("requested_token_type") != "requested" || len(f["resource"]) != 2 || len(auth.Form) != 1 {
		t.Fatal(f, auth.Form)
	}
	for _, key := range []string{"client_secret", "subject_token", "audience", "scope", "custom_auth"} {
		request.AdditionalForm = url.Values{key: {"overwrite"}}
		if _, e := p.ExchangeToken(request); e == nil {
			t.Fatal("extension overwrote", key)
		}
	}
	request.AdditionalForm = nil
	request.ActorToken = ""
	if _, e := p.ExchangeToken(request); e == nil {
		t.Fatal("orphan actor type")
	}
	request.SubjectToken = " "
	if _, e := p.ExchangeToken(request); e == nil {
		t.Fatal("blank subject")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request.SubjectToken = "subject"
	if _, e := p.ExchangeTokenWithContext(ctx, request); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}
func TestSigningHelperCurves(t *testing.T) {
	for _, tt := range []struct {
		curve elliptic.Curve
		alg   string
	}{{elliptic.P256(), "ES256"}, {elliptic.P384(), "ES384"}, {elliptic.P521(), "ES512"}} {
		key, _ := ecdsa.GenerateKey(tt.curve, rand.Reader)
		raw, e := signClientAssertion("client", "https://token", key)
		if e != nil {
			t.Fatal(e)
		}
		token, e := jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return &key.PublicKey, nil })
		if e != nil || token.Method.Alg() != tt.alg || !strings.Contains(raw, ".") {
			t.Fatal(e)
		}
	}
}

type paritySource struct {
	value    string
	err      error
	deadline time.Time
}

func (p *paritySource) GetOidcToken() (string, error) {
	return p.GetOidcTokenWithContext(context.Background())
}
func (p *paritySource) GetOidcTokenWithContext(ctx context.Context) (string, error) {
	p.deadline, _ = ctx.Deadline()
	return p.value, p.err
}
func (p *paritySource) GetAttestedDocument() (string, error) {
	return p.GetAttestedDocumentWithContext(context.Background())
}
func (p *paritySource) GetAttestedDocumentWithContext(ctx context.Context) (string, error) {
	return p.GetOidcTokenWithContext(ctx)
}
func TestCustomSourcesLifecycleAndExchange(t *testing.T) {
	for _, method := range []enums.TokenAuthnMethod{enums.TokenAuthnMethodOidc, enums.TokenAuthnMethodPkcs7} {
		t.Run(string(method), func(t *testing.T) {
			cfg := &config.IDaaSClientConfig{ClientId: "client", TokenEndpoint: "https://token", Scope: "a|read", AuthnConfiguration: &config.IdentityAuthenticationConfiguration{AuthnMethod: method, ClientDeployEnvironment: "CUSTOM", ApplicationFederatedCredentialName: "fed"}}
			source := &paritySource{value: "assertion"}
			var calls int
			client := &mockHttpClientForImpl{executeFn: func(r *domain.HttpRequest) (*domain.HttpResponse, error) {
				calls++
				form, _ := url.ParseQuery(r.Body.(string))
				if form.Get("client_assertion") != "assertion" {
					t.Error(form)
				}
				return &domain.HttpResponse{StatusCode: 200, Body: []byte(`{"access_token":"token","token_type":"Bearer","expires_in":60,"issued_token_type":"issued"}`)}, nil
			}}
			p := NewIDaaSMachineCredentialProvider(cfg, enums.StaleValueBehaviorAllow, client).WithCredentialSources(source, source, 3*time.Second).WithLifecycleContext(nil) //nolint:staticcheck // Deliberately exercise the nil-context fallback.
			if _, e := p.GetCredential(); e != nil {
				t.Fatal(e)
			}
			if source.deadline.Before(time.Now()) || time.Until(source.deadline) > 3*time.Second {
				t.Fatal("custom source budget missing")
			}
			if e := p.Close(); e != nil {
				t.Fatal(e)
			}
			if _, e := p.GetCredential(); e == nil {
				t.Fatal("closed machine ran source")
			}
			x := NewIDaaSMachineTokenExchangeCredentialProvider(cfg, cfg.Scope, client).WithCredentialSources(source, source, 3*time.Second).WithLifecycleContext(nil) //nolint:staticcheck // Deliberately exercise the nil-context fallback.
			if _, e := x.ExchangeTokenWithContext(nil, provider.TokenExchangeRequest{SubjectToken: "subject"}); e != nil {                                             //nolint:staticcheck // Deliberately exercise the nil-context fallback.
				t.Fatal(e)
			}
			source.err = errors.New("source failed")
			if _, e := x.ExchangeToken(provider.TokenExchangeRequest{SubjectToken: "subject"}); !errors.Is(e, source.err) {
				t.Fatal(e)
			}
			source.err = nil
			x.OwnHTTPClient()
			if e := x.Close(); e != nil {
				t.Fatal(e)
			}
			if _, e := x.ExchangeToken(provider.TokenExchangeRequest{SubjectToken: "subject"}); !errors.Is(e, context.Canceled) {
				t.Fatal(e)
			}
			if calls != 2 {
				t.Fatal("unexpected source HTTP calls", calls)
			}
		})
	}
	cfg := &config.IDaaSClientConfig{FailureMode: "unknown", AuthnConfiguration: &config.IdentityAuthenticationConfiguration{AuthnMethod: enums.TokenAuthnMethodClientSecretBasic}}
	p := NewIDaaSMachineCredentialProvider(cfg, enums.StaleValueBehaviorAllow, nil)
	p.Close()
}

func TestEmptyCustomSourcesNeverReachHTTP(t *testing.T) {
	for _, method := range []enums.TokenAuthnMethod{enums.TokenAuthnMethodOidc, enums.TokenAuthnMethodPkcs7} {
		for _, value := range []string{"", " \t\n"} {
			source := &paritySource{value: value}
			cfg := &config.IDaaSClientConfig{TokenEndpoint: "https://token", Scope: "a|read", AuthnConfiguration: &config.IdentityAuthenticationConfiguration{AuthnMethod: method}}
			client := &mockHttpClientForImpl{executeFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
				t.Error("HTTP called with empty assertion")
				return nil, errors.New("unexpected")
			}}
			p := NewIDaaSMachineCredentialProvider(cfg, enums.StaleValueBehaviorBlock, client).WithCredentialSources(source, source, 0)
			if _, e := p.GetCredential(); e == nil {
				t.Fatal("empty source accepted")
			}
			p.Close()
			x := NewIDaaSMachineTokenExchangeCredentialProvider(cfg, cfg.Scope, client).WithCredentialSources(source, source, 0)
			if _, e := x.ExchangeToken(provider.TokenExchangeRequest{SubjectToken: "subject"}); e == nil {
				t.Fatal("exchange accepted empty source")
			}
		}
	}
}
func TestPluginFenceReadLeasesAndCancellation(t *testing.T) {
	gate := &pluginConfigurationGate{changed: make(chan struct{})}
	if e := gate.acquire(context.Background(), false); e != nil {
		t.Fatal(e)
	}
	if e := gate.acquire(context.Background(), false); e != nil {
		t.Fatal("read leases serialized", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	if e := gate.acquire(ctx, true); e == nil {
		t.Fatal("writer bypassed active readers")
	}
	gate.release(false)
	gate.release(false)
	if e := gate.acquire(context.Background(), true); e != nil {
		t.Fatal(e)
	}
	ctx, cancel = context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	if e := gate.acquire(ctx, false); e == nil {
		t.Fatal("reader bypassed writer")
	}
	gate.release(true)
	if e := gate.acquire(context.Background(), false); e != nil {
		t.Fatal("canceled writer poisoned read leases", e)
	}
	gate.release(false)
}

func TestAzureSourceThroughSharedAuthentication(t *testing.T) {
	cfg := &config.IDaaSClientConfig{IssuerEndpoint: "https://issuer.test", HttpConfiguration: &config.HttpConfiguration{ConnectTimeout: 60000, ReadTimeout: 60000}, AuthnConfiguration: &config.IdentityAuthenticationConfiguration{AuthnMethod: enums.TokenAuthnMethodOidc, ClientDeployEnvironment: enums.ClientDeployEnvironmentAzureVm, ApplicationFederatedCredentialName: "federation"}}
	calls := 0
	client := &mockHttpClientForImpl{executeFn: func(req *domain.HttpRequest) (*domain.HttpResponse, error) {
		calls++
		if req.Headers[constants.HeaderMetadata] != "true" {
			t.Error("missing Azure metadata protection header")
		}
		return &domain.HttpResponse{StatusCode: 200, Body: []byte(`{"access_token":"azure-source","expires_in":"3600"}`)}, nil
	}}
	value, e := fetchOidcToken(context.Background(), cfg, client, enums.ClientDeployEnvironmentAzureVm)
	if e != nil || value != "azure-source" || calls != 1 {
		t.Fatal(value, e, calls)
	}
}

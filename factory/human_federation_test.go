package factory

import (
	"context"
	"fmt"
	"net/url"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/implementation"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/tokenrefresh"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

type humanFederationHTTP struct {
	factoryHTTPFixture
	mu                 sync.Mutex
	forms              []url.Values
	paths              []string
	reject             bool
	machineUnavailable bool
}

func (c *humanFederationHTTP) Execute(r *domain.HttpRequest) (*domain.HttpResponse, error) {
	return c.ExecuteContext(context.Background(), r)
}
func (c *humanFederationHTTP) ExecuteContext(ctx context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	form, err := url.ParseQuery(fmt.Sprint(r.Body))
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.forms = append(c.forms, form)
	c.paths = append(c.paths, r.URL)
	body := `{"id_token":"synthetic-id","access_token":"synthetic-human","token_type":"Bearer","expires_in":3600,"refresh_token":"synthetic-refresh"}`
	switch {
	case r.URL == "https://login.invalid/device":
		body = `{"device_code":"synthetic-device","user_code":"TEST","verification_uri":"https://login.invalid/verify","expires_in":600,"interval":1}`
	case form.Get("grant_type") == "client_credentials":
		if c.reject {
			return &domain.HttpResponse{StatusCode: 403, Body: []byte(`{"error":"application_disabled"}`)}, nil
		}
		if c.machineUnavailable {
			return &domain.HttpResponse{StatusCode: 503, Body: []byte(`{"error":"temporarily_unavailable"}`)}, nil
		}
		body = `{"access_token":"synthetic-machine","token_type":"Bearer","expires_in":3600}`
	case form.Get("grant_type") == "urn:ietf:params:oauth:grant-type:token-exchange":
		body = `{"access_token":"synthetic-exchange","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`
	}
	return &domain.HttpResponse{StatusCode: 200, Body: []byte(body)}, nil
}

type federationOIDCSource struct {
	calls int
}

func (s *federationOIDCSource) GetOidcToken() (string, error) {
	s.calls++
	return "synthetic-external-oidc", nil
}

func (s *federationOIDCSource) GetOidcTokenWithContext(context.Context) (string, error) {
	return s.GetOidcToken()
}

func TestHumanFederationUsesExplicitOIDCSource(t *testing.T) {
	f := GetInstance()
	f.Reset()
	t.Cleanup(f.Reset)
	client := &humanFederationHTTP{}
	source := &federationOIDCSource{}
	f.WithHttpClient(client).WithOidcTokenProvider(source)
	if err := f.Initialize(humanFederationConfig()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.GetIDaaSCredentialProviderByScope("pam|other"); err != nil {
		t.Fatal(err)
	}
	exchangeProvider, err := f.GetIDaaSTokenExchangeCredentialProviderByScope("pam|role")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exchangeProvider.ExchangeToken(provider.TokenExchangeRequest{SubjectToken: "synthetic-subject"}); err != nil {
		t.Fatal(err)
	}
	if source.calls != 3 || len(client.forms) != 3 {
		t.Fatalf("expected three exchanges using the explicit source, got %d source calls and %d requests", source.calls, len(client.forms))
	}
	for i, form := range client.forms {
		if client.paths[i] != "https://login.invalid/token" || form.Get("client_assertion") != "synthetic-external-oidc" {
			t.Fatalf("request %d did not exchange the external assertion directly", i)
		}
	}
}

type transportWithTLSCheck struct {
	humanFederationHTTP
	checkErr error
}

func (c *transportWithTLSCheck) RequireVerifiedTLS() error { return c.checkErr }

func TestHumanFactoryHonorsWrappedTransportTLSCheck(t *testing.T) {
	f := GetInstance()
	f.Reset()
	t.Cleanup(f.Reset)
	rejection := fmt.Errorf("test TLS policy rejection")
	transport := &transportWithTLSCheck{checkErr: rejection}
	client, err := http.WithUserAgentConfiguration(transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.WithHttpClient(client)
	if err := f.Initialize(humanFederationConfig()); err != rejection {
		t.Fatalf("wrapped transport's TLS policy was not enforced: %v", err)
	}
	if len(transport.forms) != 0 {
		t.Fatal("authentication made requests after TLS policy rejection")
	}
}

func humanFederationConfig() *config.IDaaSClientConfig {
	return &config.IDaaSClientConfig{InstanceId: "instance", ClientId: "machine-client", Scope: "pam|role",
		IssuerEndpoint: "https://login.invalid", TokenEndpoint: "https://login.invalid/token",
		DeviceAuthorizationEndpoint: "https://login.invalid/device",
		AuthnConfiguration: &config.IdentityAuthenticationConfiguration{IdentityType: enums.AuthenticationIdentityHuman,
			AuthnMethod: enums.TokenAuthnMethodOidc, ClientDeployEnvironment: enums.ClientDeployEnvironmentComputer,
			HumanAuthenticateClientId: "human-client", ApplicationFederatedCredentialName: "human-federation"}}
}

// The public factory must return a target-application token and share only the human session between scopes.
func TestHumanFederationFactoryUsesSeparateClientsAndScopes(t *testing.T) {
	f := GetInstance()
	f.Reset()
	t.Cleanup(f.Reset)
	t.Setenv("CLOUD_IDAAS_HUMAN_CREDENTIAL_CACHE_PATH", filepath.Join(t.TempDir(), "session.json"))
	client := &humanFederationHTTP{}
	prompts := 0
	f.WithHttpClient(client).WithUserCodeHandler(func(string, string) { prompts++ })
	if err := f.Initialize(humanFederationConfig()); err != nil {
		t.Fatal(err)
	}
	if len(client.forms) != 3 {
		t.Fatal("federation initialization did not warm the target application")
	}
	for _, scope := range []string{"pam|role", "pam|other", "pam|role"} {
		p, err := f.GetIDaaSCredentialProviderByScope(scope)
		if err != nil {
			t.Fatal(err)
		}
		value, err := p.GetCredential()
		if err != nil || value.GetAccessToken() != "synthetic-machine" {
			t.Fatal("target machine credential not delivered", err)
		}
	}
	if prompts != 1 {
		t.Fatal("human session was not shared")
	}
	machine := 0
	for i, form := range client.forms {
		if client.paths[i] == "https://login.invalid/device" {
			if form.Get("client_id") != "human-client" || form.Get("scope") != "openid offline_access" {
				t.Fatal("incorrect human request context")
			}
		} else if form.Get("grant_type") == "client_credentials" {
			machine++
			if form.Get("client_id") != "machine-client" || form.Get("client_assertion") != "synthetic-human" ||
				form.Get("client_assertion_type") != "urn:cloud:idaas:params:oauth:client-assertion-type:id-token-bearer" ||
				form.Get("application_federated_credential_name") != "human-federation" {
				t.Fatal("incorrect federation authentication")
			}
		}
	}
	if machine != 2 {
		t.Fatal("scope caches not isolated or reused")
	}
	source := f.humanSource
	f.Reset()
	if _, err := source.GetOidcTokenWithContext(context.Background()); err == nil {
		t.Fatal("retired human source remained usable")
	}
}

// A valid control precedes policy rejection; rejection must never deliver the valid control's credentials.
func TestHumanFederationPolicyFailureHasNoCredentialFallback(t *testing.T) {
	f := GetInstance()
	f.Reset()
	t.Cleanup(f.Reset)
	t.Setenv("CLOUD_IDAAS_HUMAN_CREDENTIAL_CACHE_PATH", filepath.Join(t.TempDir(), "session.json"))
	client := &humanFederationHTTP{}
	f.WithHttpClient(client).WithUserCodeHandler(func(string, string) {})
	if err := f.Initialize(humanFederationConfig()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.GetIDaaSCredentialProviderByScope("pam|role"); err != nil {
		t.Fatal(err)
	}
	client.mu.Lock()
	client.reject = true
	client.mu.Unlock()
	if value, err := f.GetIDaaSCredentialProviderByScope("pam|denied"); err == nil || value != nil {
		t.Fatal("rejected scope delivered credentials")
	}
}

type humanFederationTestClock struct{ nanos int64 }

func (c *humanFederationTestClock) Now() time.Time {
	return time.Unix(0, atomic.LoadInt64(&c.nanos))
}

func TestHumanFederationRefreshFailurePolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode enums.FailureMode
		deny bool
	}{
		{"denied lenient", enums.FailureModeLenient, true},
		{"denied strict", enums.FailureModeStrict, true},
		{"unavailable lenient", enums.FailureModeLenient, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := GetInstance()
			f.Reset()
			oldClock := cache.GetClock()
			t.Cleanup(func() {
				f.Reset()
				cache.SetClock(oldClock)
			})
			now := time.Now()
			clock := &humanFederationTestClock{nanos: now.UnixNano()}
			cache.SetClock(clock)
			client := &humanFederationHTTP{}
			f.WithHttpClient(client).WithOidcTokenProvider(&federationOIDCSource{})
			cfg := humanFederationConfig()
			cfg.FailureMode = tc.mode
			if err := f.Initialize(cfg); err != nil {
				t.Fatal(err)
			}
			p, err := f.GetIDaaSCredentialProviderByScope(cfg.Scope)
			if err != nil {
				t.Fatal(err)
			}
			warmed, err := p.GetCredential()
			if err != nil || warmed == nil {
				t.Fatal("credential cache did not warm", err)
			}

			client.mu.Lock()
			client.reject, client.machineUnavailable = tc.deny, !tc.deny
			before := len(client.forms)
			client.mu.Unlock()
			atomic.StoreInt64(&clock.nanos, now.Add(3560*time.Second).UnixNano())
			for i := 0; i < 2; i++ {
				got, err := p.GetCredential()
				if tc.deny && (got != nil || !errors.HasCode(err, "application_disabled")) {
					t.Fatalf("attempt %d did not surface refusal without a credential: %v", i, err)
				}
				if !tc.deny && (err != nil || got == nil || got.GetAccessToken() != warmed.GetAccessToken()) {
					t.Fatalf("attempt %d did not reuse the valid credential during a transient failure: %v", i, err)
				}
			}
			client.mu.Lock()
			requests := len(client.forms)
			client.reject, client.machineUnavailable = false, false
			client.mu.Unlock()
			if requests != before+1 {
				t.Fatalf("want one refresh during backoff, got %d", requests-before)
			}
			atomic.StoreInt64(&clock.nanos, now.Add(3575*time.Second).UnixNano())
			// Advancing the credential clock does not end monotonic cooldown.
			// Explicit invalidation begins a new generation for this recovery check.
			p.(interface{ Invalidate() }).Invalidate()
			if got, err := p.GetCredential(); err != nil || got == nil {
				t.Fatal("successful refresh did not restore credential delivery", err)
			}
			client.mu.Lock()
			requests = len(client.forms)
			client.mu.Unlock()
			if requests != before+2 {
				t.Fatalf("want one recovery refresh, got %d requests", requests-before)
			}
		})
	}
}

func TestHumanFederationRejectsExplicitHTTPBeforeRequest(t *testing.T) {
	for _, endpoint := range []string{"issuer", "token", "device", "developer", "openAPI"} {
		t.Run(endpoint, func(t *testing.T) {
			f := GetInstance()
			f.Reset()
			t.Cleanup(f.Reset)
			client := &humanFederationHTTP{}
			f.WithHttpClient(client).WithOidcTokenProvider(&federationOIDCSource{})
			cfg := humanFederationConfig()
			fields := map[string]*string{
				"issuer": &cfg.IssuerEndpoint, "token": &cfg.TokenEndpoint,
				"device": &cfg.DeviceAuthorizationEndpoint, "developer": &cfg.DeveloperApiEndpoint,
				"openAPI": &cfg.OpenApiEndpoint,
			}
			*fields[endpoint] = "http://login.invalid/" + endpoint
			if err := f.Initialize(cfg); !errors.HasCode(err, constants.InvalidEndpointScheme) {
				t.Fatalf("expected HTTP configuration to be rejected, got %v", err)
			}
			if len(client.forms) != 0 {
				t.Fatal("authentication made requests after invalid endpoint configuration")
			}
		})
	}
}

// Standalone HUMAN accepts ordinary OAuth scopes and remains separate from the new federated path.
func TestPureHumanFactoryAcceptsOAuthScopes(t *testing.T) {
	f := GetInstance()
	f.Reset()
	t.Cleanup(f.Reset)
	cfg := humanFederationConfig()
	cfg.AuthnConfiguration.AuthnMethod = ""
	cfg.Scope = "openid offline_access"
	f.WithHttpClient(&humanFederationHTTP{}).WithUserCodeHandler(func(string, string) {})
	if err := f.Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	p, err := f.GetIDaaSCredentialProviderByScope("openid offline_access")
	if err != nil {
		t.Fatal(err)
	}
	if _, machine := p.(*implementation.IDaaSMachineCredentialProvider); machine {
		t.Fatal("pure HUMAN was converted into M2M")
	}
	if _, err := f.GetIDaaSCredentialProviderByScope("scope\\"); err == nil {
		t.Fatal("invalid human scope accepted")
	}
}

func TestHumanFederationAuthorizationIsolation(t *testing.T) {
	for _, tc := range []struct {
		status                 int
		code                   string
		revokeApp, revokeScope bool
	}{
		{403, "application_disabled", true, true},
		{404, "scope_not_found", false, true},
		{403, "primary_instance_in_transition", false, false},
		{403, "backup_instance_not_accessible", false, false},
		{429, "access_denied", false, false},
		{401, "access_denied", false, false},
		{400, "unauthorized_client", false, false},
		{0, "timeout", false, false},
	} {
		t.Run(tc.code, func(t *testing.T) {
			now := time.Now()
			clock := &humanFederationTestClock{nanos: now.UnixNano()}
			previous := cache.GetClock()
			cache.SetClock(clock)
			defer cache.SetClock(previous)
			login := new(tokenrefresh.Authority)
			source := &federationOIDCSource{}
			denied := false
			wire := &warmupSequenceHTTPClient{respond: func(n int32) (*domain.HttpResponse, error) {
				if denied {
					if tc.status == 0 {
						return nil, context.DeadlineExceeded
					}
					return &domain.HttpResponse{StatusCode: tc.status, Body: []byte(`{"error":"` + tc.code + `"}`)}, nil
				}
				ttl := 36000
				if n == 1 {
					ttl = 3600
				}
				return &domain.HttpResponse{StatusCode: 200, Body: []byte(fmt.Sprintf(`{"access_token":"target-%d","token_type":"Bearer","expires_in":%d}`, n, ttl))}, nil
			}}
			build := func(client, scope string) *implementation.IDaaSMachineCredentialProvider {
				cfg := humanFederationConfig()
				cfg.ClientId = client
				cfg.FailureMode = enums.FailureModeLenient
				p := implementation.NewIDaaSMachineCredentialProviderForScope(cfg, scope, enums.StaleValueBehaviorRefresh, wire).
					WithHumanAuthority(login).WithCredentialSources(source, nil, time.Minute)
				if _, err := p.GetCredential(); err != nil {
					t.Fatal(err)
				}
				return p
			}
			ax, ay, bx := build("A", "pam|X"), build("A", "pam|Y"), build("B", "pam|X")
			denied = true
			atomic.StoreInt64(&clock.nanos, now.Add(3550*time.Second).UnixNano())
			check := func(p *implementation.IDaaSMachineCredentialProvider, rejected bool, expected string) {
				v, err := p.GetCredential()
				if rejected && (err == nil || v != nil) {
					t.Errorf("revoked %s was served", expected)
				}
				if !rejected && (err != nil || v == nil || v.GetAccessToken() != expected) {
					t.Errorf("%s unexpectedly unavailable: %v", expected, err)
				}
			}
			check(ax, tc.revokeScope, "target-1")
			check(ax, tc.revokeScope, "target-1")
			check(ay, tc.revokeApp, "target-2")
			check(bx, false, "target-3")
			login.RevokeLogin()
			check(bx, true, "target-3")
			check(ay, true, "target-2")
			check(ax, true, "target-1")
		})
	}
}

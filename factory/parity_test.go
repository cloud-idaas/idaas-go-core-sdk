package factory

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/implementation"
	"github.com/cloud-idaas/idaas-go-core-sdk/oauth2"
	"github.com/cloud-idaas/idaas-go-core-sdk/plugin"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

type parityHTTP struct {
	factoryHTTPFixture
	fn     func(context.Context, *domain.HttpRequest) (*domain.HttpResponse, error)
	closed int32
}

func (c *parityHTTP) ExecuteContext(ctx context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
	if c.fn != nil {
		return c.fn(ctx, r)
	}
	return c.factoryHTTPFixture.ExecuteContext(ctx, r)
}
func (c *parityHTTP) CloseIdleConnections() { atomic.AddInt32(&c.closed, 1) }
func newParityFactory(t *testing.T, client *parityHTTP) *IDaaSCredentialProviderFactory {
	t.Helper()
	t.Setenv("CLOUD_IDAAS_CLIENT_SECRET", "secret")
	f := &IDaaSCredentialProviderFactory{}
	f.WithHttpClient(client)
	t.Cleanup(f.Reset)
	return f
}
func TestCustomClientWithoutProxySnapshotIgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("IDAAS_USE_HTTPS_PROXY", "invalid")
	f := newParityFactory(t, &parityHTTP{})
	if err := f.Initialize(validTestConfig()); err != nil {
		t.Fatal(err)
	}
	if f.GetProxyConfig() != nil {
		t.Fatal("自定义客户端未提供快照时不应推断代理配置")
	}
}

type transportRecordingPlugin struct {
	transports []sdkhttp.HttpClient
	fail       bool
}

func (*transportRecordingPlugin) GetName() string { return "transport-recording-plugin" }
func (*transportRecordingPlugin) GetIDaaSCredential(string) (*credential.IDaaSTokenResponse, error) {
	return nil, errors.New("expected the existing configuration callback")
}
func (p *transportRecordingPlugin) GetIDaaSCredentialWithConfig(ctx context.Context, _ string, _ *config.IDaaSClientConfig) (*credential.IDaaSTokenResponse, error) {
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	transport, err := GetInstance().GetPluginHTTPClient(child)
	if err != nil {
		return nil, err
	}
	p.transports = append(p.transports, transport)
	if p.fail {
		return nil, errors.New("warmup failed")
	}
	return &credential.IDaaSTokenResponse{AccessToken: "fixture", TokenType: "Bearer", ExpiresIn: 3600}, nil
}

func TestPluginTransportOwnershipAcrossWarmupFailureAndReset(t *testing.T) {
	t.Setenv("IDAAS_USE_HTTPS_PROXY", "invalid")
	injected := &parityHTTP{}
	f := newParityFactory(t, injected)
	p := &transportRecordingPlugin{fail: true}
	if err := plugin.GetInstance().Register(p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plugin.GetInstance().Unregister(p.GetName()) })
	cfg := validTestConfig()
	cfg.AuthnConfiguration.AuthnMethod = enums.TokenAuthnMethodPlugin
	cfg.AuthnConfiguration.PluginName = p.GetName()
	if err := f.Initialize(cfg); err == nil {
		t.Fatal("expected warmup failure")
	}
	if f.pluginHTTPClient != nil || atomic.LoadInt32(&injected.closed) != 0 {
		t.Fatal("warmup failure retained plugin resources or closed the borrowed Core client")
	}
	p.fail = false
	if err := f.Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	credentials, err := f.GetIDaaSCredentialProviderByScope("")
	if err != nil {
		t.Fatal(err)
	}
	credentials.(interface{ Invalidate() }).Invalidate()
	if _, err := credentials.GetCredential(); err != nil {
		t.Fatal(err)
	}
	if len(p.transports) != 3 || p.transports[0] == p.transports[1] ||
		p.transports[1] != p.transports[2] || p.transports[1] == injected {
		t.Fatal("the verified plugin transport did not follow the factory lifecycle")
	}
	f.Reset()
	if f.pluginHTTPClient != nil || atomic.LoadInt32(&injected.closed) != 0 {
		t.Fatal("Reset retained plugin resources or closed the borrowed Core client")
	}
}

type parityProxyHTTP struct{ *parityHTTP }

func (*parityProxyHTTP) ResolvedProxyConfig() *config.ProxyConfiguration {
	return &config.ProxyConfiguration{}
}

func TestParityInitReadinessRetryAndScopes(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var calls int32
	client := &parityHTTP{}
	client.fn = func(ctx context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return client.factoryHTTPFixture.ExecuteContext(ctx, r)
	}
	f := newParityFactory(t, client)
	f.WithHttpClient(&parityProxyHTTP{client})
	done := make(chan error, 1)
	go func() { done <- f.Initialize(validTestConfig()) }()
	<-entered
	if f.GetProxyConfig() != nil {
		t.Error("预热完成前返回了代理快照")
	}
	if f.IsInitialized() {
		t.Fatal("ready before first token")
	}
	if _, e := f.GetIDaaSCredentialProviderByScope(""); e == nil {
		t.Fatal("published partial provider")
	}
	close(release)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if f.GetProxyConfig() == nil {
		t.Fatal("预热成功后缺少代理快照")
	}
	if !f.IsInitialized() {
		t.Fatal("not ready")
	}
	p, e := f.GetIDaaSCredentialProviderByScope("")
	if e != nil {
		t.Fatal(e)
	}
	same, e := f.GetIDaaSCredentialProviderByScope(" api://test.example.com|read api://test.example.com|read ")
	if e != nil || p != same || atomic.LoadInt32(&calls) != 1 {
		t.Fatal("default not reused", e, calls)
	}
	if _, e = f.GetIDaaSCredentialProviderByScope(" "); e == nil {
		t.Fatal("blank scope accepted")
	}
	var wg sync.WaitGroup
	results := make(chan provider.IDaaSCredentialProvider, 20)
	wg.Add(20)
	for i := 0; i < 20; i++ {
		go func() {
			defer wg.Done()
			p, e := f.GetIDaaSCredentialProviderByScope("a|write a|read a|read")
			if e != nil {
				t.Error(e)
			}
			results <- p
		}()
	}
	wg.Wait()
	close(results)
	var first provider.IDaaSCredentialProvider
	for p := range results {
		if first == nil {
			first = p
		}
		if p != first {
			t.Fatal("scope creation not merged")
		}
	}
	if calls != 2 {
		t.Fatal("duplicate initial fetch", calls)
	}
	all, e := f.GetIDaaSCredentialProviderByScope("a|.all")
	if e != nil || all == first {
		t.Fatal(".all collapsed", e)
	}
	var failed int32
	client.fn = func(ctx context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
		if atomic.AddInt32(&failed, 1) == 1 {
			return nil, errors.New("temporary")
		}
		return client.factoryHTTPFixture.ExecuteContext(ctx, r)
	}
	if _, e = f.GetIDaaSCredentialProviderByScope("b|read"); e == nil {
		t.Fatal("first-scope failure swallowed")
	}
	if _, e = f.GetIDaaSCredentialProviderByScope("b|read"); e != nil {
		t.Fatal("first-scope retry poisoned", e)
	}
	// A fresh factory must return init failure, remain unready, and retry cleanly.
	f2 := newParityFactory(t, &parityHTTP{fn: func(context.Context, *domain.HttpRequest) (*domain.HttpResponse, error) {
		return nil, errors.New("unavailable")
	}})
	if e = f2.Initialize(validTestConfig()); e == nil || f2.IsInitialized() || f2.GetConfig() != nil {
		t.Fatal("init failure swallowed", e)
	}
	f2.WithHttpClient(&parityHTTP{})
	if e = f2.Initialize(validTestConfig()); e != nil {
		t.Fatal("init retry failed", e)
	}
}
func TestParityResetDuringInitialization(t *testing.T) {
	entered := make(chan struct{})
	client := &parityHTTP{fn: func(ctx context.Context, _ *domain.HttpRequest) (*domain.HttpResponse, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	f := newParityFactory(t, client)
	done := make(chan error, 1)
	go func() { done <- f.Initialize(validTestConfig()) }()
	<-entered
	f.Reset()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("reset init succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("reset failed to cancel init")
	}
	if f.IsInitialized() {
		t.Fatal("old init restored readiness")
	}
	f.WithHttpClient(&parityHTTP{})
	if e := f.Initialize(validTestConfig()); e != nil {
		t.Fatal(e)
	}
}

type paritySource struct {
	value    string
	calls    int32
	err      error
	deadline time.Duration
}

func (s *paritySource) GetOidcToken() (string, error) {
	return s.GetOidcTokenWithContext(context.Background())
}
func (s *paritySource) GetOidcTokenWithContext(ctx context.Context) (string, error) {
	atomic.AddInt32(&s.calls, 1)
	if d, ok := ctx.Deadline(); ok {
		s.deadline = time.Until(d)
	}
	return s.value, s.err
}
func (s *paritySource) GetAttestedDocument() (string, error) {
	return s.GetAttestedDocumentWithContext(context.Background())
}
func (s *paritySource) GetAttestedDocumentWithContext(ctx context.Context) (string, error) {
	return s.GetOidcTokenWithContext(ctx)
}
func TestParityCustomSourcesAndConfigurationFreeze(t *testing.T) {
	for _, method := range []enums.TokenAuthnMethod{enums.TokenAuthnMethodOidc, enums.TokenAuthnMethodPkcs7} {
		t.Run(string(method), func(t *testing.T) {
			source := &paritySource{value: "custom-assertion"}
			client := &parityHTTP{}
			var form url.Values
			client.fn = func(ctx context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
				if r.Headers["User-Agent"] == "" {
					t.Error("missing UA on custom client")
				}
				form, _ = url.ParseQuery(r.Body.(string))
				return client.factoryHTTPFixture.ExecuteContext(ctx, r)
			}
			f := newParityFactory(t, client)
			f.WithOidcTokenProvider(source).WithPkcs7AttestedDocumentProvider(source).WithCredentialSourceTimeout(3 * time.Second)
			cfg := validTestConfig()
			cfg.AuthnConfiguration.AuthnMethod = method
			cfg.AuthnConfiguration.ClientDeployEnvironment = "CUSTOM"
			cfg.AuthnConfiguration.ApplicationFederatedCredentialName = "federation"
			flag := false
			cfg.HttpConfiguration = &config.HttpConfiguration{UserAgentHostnameEnabled: &flag, UserAgentApplicationName: "app"}
			if e := f.Initialize(cfg); e != nil {
				t.Fatal(e)
			}
			if form.Get("client_assertion") != "custom-assertion" || source.calls != 1 || source.deadline <= 0 || source.deadline > 3*time.Second {
				t.Fatal(form, source)
			}
			*cfg.HttpConfiguration.UserAgentHostnameEnabled = true
			got := f.GetHttpConfig()
			if *got.UserAgentHostnameEnabled {
				t.Fatal("input aliases factory")
			}
			*got.UserAgentHostnameEnabled = true
			if *f.GetHttpConfig().UserAgentHostnameEnabled {
				t.Fatal("getter aliases factory")
			}
			x, e := f.GetIDaaSTokenExchangeCredentialProviderByScope("")
			if e != nil {
				t.Fatal(e)
			}
			if _, e = x.ExchangeToken(provider.TokenExchangeRequest{SubjectToken: "subject"}); e != nil || source.calls != 2 {
				t.Fatal("exchange ignored source", e)
			}
			f.WithOidcTokenProvider(nil).WithPkcs7AttestedDocumentProvider(nil).WithCredentialSourceTimeout(time.Second)
			if f.oidcSource != source {
				t.Fatal("ready configuration changed")
			}
		})
	}
	for _, d := range []time.Duration{time.Second, -time.Second, 16 * time.Minute} {
		f := newParityFactory(t, &parityHTTP{}).WithCredentialSourceTimeout(d)
		if e := f.Initialize(validTestConfig()); e == nil {
			t.Fatal("invalid source timeout", d)
		}
	}
}

type paritySnapshotPlugin struct {
	calls int32
	seen  string
}

func (*paritySnapshotPlugin) GetName() string { return "parity-snapshot" }
func (*paritySnapshotPlugin) GetIDaaSCredential(string) (*credential.IDaaSTokenResponse, error) {
	return nil, errors.New("legacy path selected")
}
func (p *paritySnapshotPlugin) GetIDaaSCredentialWithConfig(_ context.Context, s string, cfg *config.IDaaSClientConfig) (*credential.IDaaSTokenResponse, error) {
	atomic.AddInt32(&p.calls, 1)
	p.seen = cfg.ClientId
	cfg.ClientId = "mutated"
	return &credential.IDaaSTokenResponse{AccessToken: "plugin", TokenType: "bearer", ExpiresIn: 60, Scope: s}, nil
}
func TestParityPluginSnapshotAndStandaloneExchange(t *testing.T) {
	p := &paritySnapshotPlugin{}
	if e := plugin.GetInstance().Register(p); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = plugin.GetInstance().Unregister(p.GetName()) })
	f := newParityFactory(t, &parityHTTP{})
	cfg := validTestConfig()
	cfg.AuthnConfiguration.AuthnMethod = enums.TokenAuthnMethodPlugin
	cfg.AuthnConfiguration.PluginName = p.GetName()
	cfg.OpenApiEndpoint = ""
	if e := f.Initialize(cfg); e != nil {
		t.Fatal(e)
	}
	if p.calls != 1 || p.seen != cfg.ClientId || f.GetClientId() != cfg.ClientId {
		t.Fatal("snapshot not isolated")
	}
	cp, _ := f.GetIDaaSCredentialProviderByScope("")
	c, e := cp.GetCredential()
	if e != nil || c.GetTokenType() != "Bearer" {
		t.Fatal(c, e)
	}
	before := GetInstance().GetConfig()
	client := &parityHTTP{}
	var requests int
	client.fn = func(ctx context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
		requests++
		form, _ := url.ParseQuery(r.Body.(string))
		if form.Get("subject_token") != "subject" || form.Get("actor_token_type") != constants.TokenTypeAGIActorToken || form.Get("audience") != "target" || strings.Join(form["resource"], ",") != "one,two" || r.Headers["Authorization"] != "Custom explicit" {
			t.Error(form, r.Headers)
		}
		return client.factoryHTTPFixture.ExecuteContext(ctx, r)
	}
	standalone := validTestConfig()
	standalone.AuthnConfiguration = nil
	x, e := NewTokenExchangeProvider(standalone, client)
	if e != nil || requests != 0 {
		t.Fatal("standalone fetched token", e)
	}
	req := provider.TokenExchangeRequest{SubjectToken: "subject", ActorToken: "actor", ActorTokenType: constants.TokenTypeAGIActorToken, SubjectTokenType: "custom", RequestedTokenType: "custom-result", Audience: "target", Scope: "explicit scope", Authentication: &oauthAuthenticationFixture, AdditionalForm: url.Values{"resource": {"one", "two"}}}
	for i := 0; i < 2; i++ {
		c, e = x.ExchangeToken(req)
		if e != nil || c.(*credential.IDaaSTokenResponse).IssuedTokenType == "" {
			t.Fatal(c, e)
		}
	}
	if requests != 2 {
		t.Fatal("exchange cached")
	}
	if GetInstance().GetConfig() != nil && before == nil {
		t.Fatal("standalone changed singleton")
	}
	if e := x.Close(); e != nil {
		t.Fatal(e)
	}
	if e := x.Close(); e != nil {
		t.Fatal(e)
	}
	if client.closed != 0 {
		t.Fatal("standalone closed injected client")
	}
	if _, e = x.ExchangeToken(req); e == nil {
		t.Fatal("closed exchange still runs")
	}
	if _, e = NewTokenExchangeProvider(nil, nil); e == nil {
		t.Fatal("nil config accepted")
	}
	owned, e := NewTokenExchangeProvider(validTestConfig(), nil)
	if e != nil {
		t.Fatal(e)
	}
	if e := owned.Close(); e != nil {
		t.Fatal(e)
	}
	if e := owned.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e := owned.ExchangeToken(provider.TokenExchangeRequest{SubjectToken: "subject"}); e == nil {
		t.Fatal("closed owned provider accepted a request")
	}
}

var oauthAuthenticationFixture = oauth2.ClientAuthentication{Headers: map[string]string{"Authorization": "Custom explicit"}}

type parityLegacyPlugin struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	seen    string
}

func (*parityLegacyPlugin) GetName() string { return "parity-legacy" }
func (p *parityLegacyPlugin) GetIDaaSCredential(string) (*credential.IDaaSTokenResponse, error) {
	p.once.Do(func() { close(p.entered) })
	<-p.release
	cfg := GetInstance().GetConfig()
	if cfg != nil {
		p.seen = cfg.ClientId
	}
	return &credential.IDaaSTokenResponse{AccessToken: "legacy", TokenType: "Bearer", ExpiresIn: 60}, nil
}
func TestParityLegacyPluginResetFence(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	p := &parityLegacyPlugin{entered: make(chan struct{}), release: make(chan struct{})}
	if e := plugin.GetInstance().Register(p); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = plugin.GetInstance().Unregister(p.GetName()) })
	cfg := validTestConfig()
	cfg.AuthnConfiguration.AuthnMethod = enums.TokenAuthnMethodPlugin
	cfg.AuthnConfiguration.PluginName = p.GetName()
	f := GetInstance().WithCredentialSourceTimeout(2 * time.Second)
	first := make(chan error, 1)
	go func() { first <- f.Initialize(cfg) }()
	<-p.entered
	f.Reset()
	if e := <-first; e == nil {
		t.Fatal("reset initialization succeeded")
	}
	t.Setenv("CLOUD_IDAAS_CLIENT_SECRET", "new-secret")
	nextCfg := validTestConfig()
	nextCfg.ClientId = "new-identity"
	f.WithHttpClient(&parityHTTP{})
	next := make(chan error, 1)
	go func() { next <- f.Initialize(nextCfg) }()
	close(p.release)
	if e := <-next; e != nil {
		t.Fatal(e)
	}
	if p.seen != cfg.ClientId {
		t.Fatalf("retiring plugin lost its original configuration: %q", p.seen)
	}
	if f.GetClientId() != "new-identity" || !f.IsInitialized() {
		t.Fatal("new initialization failed")
	}
}

type parallelLegacyPlugin struct {
	entered chan struct{}
	release chan struct{}
}

func (*parallelLegacyPlugin) GetName() string { return "parity-parallel-legacy" }
func (p *parallelLegacyPlugin) GetIDaaSCredential(scope string) (*credential.IDaaSTokenResponse, error) {
	if scope == "a|slow" {
		close(p.entered)
		<-p.release
	}
	return &credential.IDaaSTokenResponse{AccessToken: "legacy", TokenType: "Bearer", ExpiresIn: 60}, nil
}
func TestLegacyPluginScopesDoNotBlockEachOther(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	p := &parallelLegacyPlugin{entered: make(chan struct{}), release: make(chan struct{})}
	if e := plugin.GetInstance().Register(p); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = plugin.GetInstance().Unregister(p.GetName()) })
	cfg := validTestConfig()
	cfg.AuthnConfiguration.AuthnMethod = enums.TokenAuthnMethodPlugin
	cfg.AuthnConfiguration.PluginName = p.GetName()
	if e := GetInstance().Initialize(cfg); e != nil {
		t.Fatal(e)
	}
	slow := make(chan error, 1)
	go func() { _, e := GetIDaaSCredentialProviderByScope("a|slow"); slow <- e }()
	<-p.entered
	fast := make(chan error, 1)
	go func() { _, e := GetIDaaSCredentialProviderByScope("a|fast"); fast <- e }()
	select {
	case e := <-fast:
		if e != nil {
			t.Error(e)
		}
	case <-time.After(time.Second):
		t.Error("slow legacy scope blocked independent scope")
	}
	close(p.release)
	if e := <-slow; e != nil {
		t.Fatal(e)
	}
}
func TestStandaloneExchangeNeedsOnlyEndpointForExplicitAuth(t *testing.T) {
	client := &parityHTTP{}
	cfg := &config.IDaaSClientConfig{TokenEndpoint: "https://exchange.test/token"}
	p, e := NewTokenExchangeProvider(cfg, client)
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	r, e := p.ExchangeToken(provider.TokenExchangeRequest{SubjectToken: "subject", Authentication: &oauth2.ClientAuthentication{Headers: map[string]string{"Authorization": "explicit"}}})
	if e != nil || r.GetAccessToken() != "fixture-token" {
		t.Fatal(r, e)
	}
	if client.closed != 0 {
		t.Fatal("custom client closed")
	}
	for _, c := range []*config.IDaaSClientConfig{nil, {}, {TokenEndpoint: "ftp://invalid"}, {TokenEndpoint: "https://token", HttpConfiguration: &config.HttpConfiguration{ReadTimeout: 1}}} {
		if _, e := NewTokenExchangeProvider(c, client); e == nil {
			t.Fatal("invalid standalone configuration accepted", c)
		}
	}
}

type retiringLegacyPlugin struct {
	entered chan struct{}
	release chan struct{}
	exited  chan struct{}
	seen    string
}

func (*retiringLegacyPlugin) GetName() string { return "parity-retiring-legacy" }
func (p *retiringLegacyPlugin) GetIDaaSCredential(string) (*credential.IDaaSTokenResponse, error) {
	defer close(p.exited)
	close(p.entered)
	<-p.release
	cfg := GetInstance().GetConfig()
	if cfg != nil {
		p.seen = cfg.ClientId
	}
	return &credential.IDaaSTokenResponse{AccessToken: "legacy", TokenType: "Bearer", ExpiresIn: 60}, nil
}
func TestFailedInitializationRetainsConfigurationUntilLegacyExit(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	p := &retiringLegacyPlugin{entered: make(chan struct{}), release: make(chan struct{}), exited: make(chan struct{})}
	if e := plugin.GetInstance().Register(p); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = plugin.GetInstance().Unregister(p.GetName()) })
	cfg := validTestConfig()
	cfg.AuthnConfiguration.AuthnMethod = enums.TokenAuthnMethodPlugin
	cfg.AuthnConfiguration.PluginName = p.GetName()
	f := GetInstance().WithCredentialSourceTimeout(2 * time.Second)
	result := make(chan error, 1)
	go func() { result <- f.Initialize(cfg) }()
	<-p.entered
	if e := <-result; e == nil {
		t.Fatal("legacy invocation ignored source budget")
	}
	if f.IsInitialized() {
		t.Fatal("failed initialization ready")
	}
	if snapshot := f.GetConfig(); snapshot == nil || snapshot.ClientId != cfg.ClientId {
		t.Fatal("retiring config not readable")
	}
	if e := f.Initialize(cfg); e == nil || !strings.Contains(e.Error(), constants.LegacyPluginCallInProgress) {
		t.Fatal("unrecognized legacy publication fence", e)
	}
	close(p.release)
	<-p.exited
	if p.seen != cfg.ClientId {
		t.Fatal("legacy plugin lost config after init failure", p.seen)
	}
	// The lease is released immediately after the plugin returns; wait through the
	// exclusive publication barrier rather than relying on scheduler timing.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if e := implementation.AcquirePluginConfiguration(ctx); e != nil {
		t.Fatal(e)
	}
	implementation.ReleasePluginConfiguration()
	if f.GetConfig() != nil || f.GetClientId() != "" {
		t.Fatal("retired config visible after lease drained")
	}
}

type blockingCloseHTTP struct {
	parityHTTP
	entered chan struct{}
	release chan struct{}
}

func (c *blockingCloseHTTP) CloseIdleConnections() { close(c.entered); <-c.release }

type generationLegacyPlugin struct{ clients chan string }

func (*generationLegacyPlugin) GetName() string { return "parity-generation-legacy" }
func (p *generationLegacyPlugin) GetIDaaSCredential(string) (*credential.IDaaSTokenResponse, error) {
	cfg := GetInstance().GetConfig()
	if cfg == nil {
		return nil, errors.New("missing plugin config")
	}
	p.clients <- cfg.ClientId
	return &credential.IDaaSTokenResponse{AccessToken: cfg.ClientId, TokenType: "Bearer", ExpiresIn: 60}, nil
}
func TestResetCancelsOldProviderBeforeExternalCleanup(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	p := &generationLegacyPlugin{clients: make(chan string, 10)}
	if e := plugin.GetInstance().Register(p); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = plugin.GetInstance().Unregister(p.GetName()) })
	client := &blockingCloseHTTP{entered: make(chan struct{}), release: make(chan struct{})}
	cfg := validTestConfig()
	cfg.ClientId = "old-client"
	cfg.AuthnConfiguration.AuthnMethod = enums.TokenAuthnMethodPlugin
	cfg.AuthnConfiguration.PluginName = p.GetName()
	f := GetInstance().WithHttpClient(client)
	if e := f.Initialize(cfg); e != nil {
		t.Fatal(e)
	}
	// Simulate an owned transport whose cleanup overlaps the next generation.
	f.mu.Lock()
	f.ownedHTTPClient = client
	f.mu.Unlock()
	old, e := f.GetIDaaSCredentialProviderByScope("")
	if e != nil {
		t.Fatal(e)
	}
	if id := <-p.clients; id != "old-client" {
		t.Fatal(id)
	}
	resetDone := make(chan struct{})
	go func() { f.Reset(); close(resetDone) }()
	<-client.entered
	// Reset has released the state lock, but external cleanup is still blocked.
	next := cfg.Clone()
	next.ClientId = "new-client"
	f.WithHttpClient(&parityHTTP{})
	if e = f.Initialize(next); e != nil {
		t.Fatal(e)
	}
	if id := <-p.clients; id != "new-client" {
		t.Fatal(id)
	}
	if value, e := old.GetCredential(); e == nil || value != nil {
		t.Fatal("retired cache remained usable", value, e)
	}
	old.(interface{ Invalidate() }).Invalidate()
	if value, e := old.GetCredential(); e == nil || value != nil {
		t.Fatal("retired provider used new identity", value, e)
	}
	select {
	case id := <-p.clients:
		t.Fatal("old provider invoked plugin against new identity", id)
	default:
	}
	close(client.release)
	<-resetDone
	if !f.IsInitialized() || f.GetClientId() != "new-client" {
		t.Fatal("old cleanup corrupted new lifecycle")
	}
}

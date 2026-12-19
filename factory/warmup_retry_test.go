package factory

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/plugin"
)

type warmupSequenceHTTPClient struct {
	sdkhttp.HttpClient
	calls   int32
	respond func(attempt int32) (*domain.HttpResponse, error)
}

func (c *warmupSequenceHTTPClient) Execute(req *domain.HttpRequest) (*domain.HttpResponse, error) {
	return c.ExecuteContext(context.Background(), req)
}

func (c *warmupSequenceHTTPClient) ExecuteContext(_ context.Context, _ *domain.HttpRequest) (*domain.HttpResponse, error) {
	n := atomic.AddInt32(&c.calls, 1)
	return c.respond(n)
}

type warmupThrottledPlugin struct {
	calls int32
}

func (p *warmupThrottledPlugin) GetName() string { return "warmup-throttled-plugin" }

func (p *warmupThrottledPlugin) GetIDaaSCredential(scope string) (*credential.IDaaSTokenResponse, error) {
	return p.GetIDaaSCredentialWithContext(context.Background(), scope)
}

func (p *warmupThrottledPlugin) GetIDaaSCredentialWithContext(_ context.Context, _ string) (*credential.IDaaSTokenResponse, error) {
	n := atomic.AddInt32(&p.calls, 1)
	if n <= 2 {
		return nil, sdkerrors.NewClientError("Throttling.Api", "plugin throttled", nil).WithRequestId("reqpre_plug")
	}
	return &credential.IDaaSTokenResponse{
		AccessToken: "plugin-warmed-token",
		TokenType:   "Bearer",
		ExpiresIn:   3600,
	}, nil
}

type warmupLog struct {
	recordingLogger
	warnings []map[string]interface{}
}

func (l *warmupLog) Warn(ctx context.Context, message string, kv ...interface{}) {
	if message != "credential warmup failed, retrying" {
		return
	}
	fields := map[string]interface{}{}
	for i := 0; i < len(kv); i += 2 {
		fields[kv[i].(string)] = kv[i+1]
	}
	l.warnings = append(l.warnings, fields)
}

func TestInitializeWithProxy_WarmupRetriesAndRollback(t *testing.T) {
	// 1. Two retryable failures (400 Throttling.User, 503 service_unavailable) -> 200 succeeds
	Reset()
	prepareFactoryTest(t)
	t.Cleanup(Reset)

	var sleeps []time.Duration
	log := &warmupLog{}
	f := GetInstance().WithLogger(log)
	f.warmupSleeper = func(_ context.Context, d time.Duration) error {
		if len(log.warnings) != len(sleeps)+1 {
			t.Fatal("missing warning before sleep")
		}
		sleeps = append(sleeps, d)
		return nil
	}
	f.warmupRandom = func() float64 { return 0.5 }

	client := &warmupSequenceHTTPClient{
		respond: func(n int32) (*domain.HttpResponse, error) {
			switch n {
			case 1:
				return &domain.HttpResponse{
					StatusCode: 400,
					Headers:    map[string][]string{"X-IDaaS-Request-Id": {"reqpre_w1"}},
					Body:       []byte(`{"Code":"Throttling.User","Message":"throttled"}`),
				}, nil
			case 2:
				return &domain.HttpResponse{
					StatusCode: 503,
					Headers:    map[string][]string{"X-IDaaS-Request-Id": {"reqpre_w2"}},
					Body:       []byte(`{"error":"service_unavailable"}`),
				}, nil
			default:
				return &domain.HttpResponse{
					StatusCode: 200,
					Body:       []byte(`{"access_token":"warmed-after-retry","token_type":"Bearer","expires_in":3600}`),
				}, nil
			}
		},
	}
	f.WithHttpClient(client)
	if err := InitWithConfig(validTestConfig()); err != nil {
		t.Fatalf("expected warmup retry recovery, got %v", err)
	}
	if got := atomic.LoadInt32(&client.calls); got != 3 {
		t.Fatalf("calls = %d, want 3", got)
	}
	if len(sleeps) != 2 || sleeps[0] < 250*time.Millisecond || sleeps[0] > 500*time.Millisecond ||
		sleeps[1] < 500*time.Millisecond || sleeps[1] > 1000*time.Millisecond {
		t.Fatalf("unexpected Equal-Jitter sleeps: %v", sleeps)
	}
	for i, code := range []string{"Throttling.User", "service_unavailable"} {
		fields := log.warnings[i]
		if fields["attempt"] != i+1 || fields["maxAttempts"] != 4 || fields["errorCode"] != code ||
			fields["requestId"] != []string{"reqpre_w1", "reqpre_w2"}[i] || fields["nextBackoffMs"] != sleeps[i].Milliseconds() || len(fields) != 6 {
			t.Fatalf("unexpected warning fields %v", fields)
		}
	}
	p, err := GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal(err)
	}
	cred, err := p.GetCredential()
	if err != nil || cred == nil || cred.GetAccessToken() != "warmed-after-retry" {
		t.Fatalf("GetCredential = %v, %v", cred, err)
	}

	// 2. Non-retryable 400 invalid_client_credential -> 0 retries, immediate rollback
	Reset()
	prepareFactoryTest(t)
	sleeps = nil
	f.warmupSleeper = func(_ context.Context, d time.Duration) error {
		sleeps = append(sleeps, d)
		return nil
	}
	authFailClient := &warmupSequenceHTTPClient{
		respond: func(_ int32) (*domain.HttpResponse, error) {
			return &domain.HttpResponse{
				StatusCode: 400,
				Body:       []byte(`{"error":"invalid_client_credential"}`),
			}, nil
		},
	}
	f.WithHttpClient(authFailClient)
	if err := InitWithConfig(validTestConfig()); err == nil {
		t.Fatal("expected invalid_client_credential to fail")
	}
	if atomic.LoadInt32(&authFailClient.calls) != 1 || len(sleeps) != 0 || f.IsInitialized() {
		t.Fatalf("non-retryable error retried or left initialized: calls=%d sleeps=%v init=%v",
			authFailClient.calls, sleeps, f.IsInitialized())
	}

	// 3. Exhaust 3 retries (4 total attempts) -> rollback to uninitialized, subsequent Init succeeds
	sleeps = nil
	exhaustClient := &warmupSequenceHTTPClient{
		respond: func(_ int32) (*domain.HttpResponse, error) {
			return &domain.HttpResponse{
				StatusCode: 503,
				Headers:    map[string][]string{"X-IDaaS-Request-Id": {"req_exhaust_503"}},
				Body:       []byte(`{"error":"service_unavailable"}`),
			}, nil
		},
	}
	f.WithHttpClient(exhaustClient)
	err = InitWithConfig(validTestConfig())
	if err == nil || sdkerrors.RequestIdOf(err) != "req_exhaust_503" {
		t.Fatalf("expected exhausted 503 error with requestId, got %v", err)
	}
	if atomic.LoadInt32(&exhaustClient.calls) != 4 || len(sleeps) != 3 || f.IsInitialized() {
		t.Fatalf("exhaustion mismatch: calls=%d sleeps=%v init=%v", exhaustClient.calls, sleeps, f.IsInitialized())
	}
	if _, notInitErr := GetIDaaSCredentialProvider(); !sdkerrors.HasCode(notInitErr, constants.IDaaSCredentialProviderFactoryNotInit) {
		t.Fatalf("expected NotInit after rollback, got %v", notInitErr)
	}

	// Re-init on the rolled-back factory succeeds cleanly
	recoverClient := &warmupSequenceHTTPClient{
		respond: func(_ int32) (*domain.HttpResponse, error) {
			return &domain.HttpResponse{
				StatusCode: 200,
				Body:       []byte(`{"access_token":"recovered-token","token_type":"Bearer","expires_in":3600}`),
			}, nil
		},
	}
	f.WithHttpClient(recoverClient)
	if err := InitWithConfig(validTestConfig()); err != nil || !f.IsInitialized() {
		t.Fatalf("re-init after rollback failed: %v", err)
	}

	// 4. Retry-After <= 5s raises delay to Retry-After; Retry-After > 5s aborts immediately
	Reset()
	prepareFactoryTest(t)
	sleeps = nil
	f.warmupSleeper = func(_ context.Context, d time.Duration) error {
		sleeps = append(sleeps, d)
		return nil
	}
	f.warmupRandom = func() float64 { return 0 }
	retryAfterOkClient := &warmupSequenceHTTPClient{
		respond: func(n int32) (*domain.HttpResponse, error) {
			if n == 1 {
				return &domain.HttpResponse{
					StatusCode: 429,
					Headers:    map[string][]string{"Retry-After": {"3"}},
					Body:       []byte(`{"error":"too_many_requests"}`),
				}, nil
			}
			return &domain.HttpResponse{
				StatusCode: 200,
				Body:       []byte(`{"access_token":"ra-ok","token_type":"Bearer","expires_in":3600}`),
			}, nil
		},
	}
	f.WithHttpClient(retryAfterOkClient)
	if err := InitWithConfig(validTestConfig()); err != nil {
		t.Fatalf("Retry-After=3s warmup failed: %v", err)
	}
	if len(sleeps) != 1 || sleeps[0] < 2500*time.Millisecond || sleeps[0] > 3100*time.Millisecond {
		t.Fatalf("expected sleep ~3s honoring Retry-After, got %v", sleeps)
	}

	Reset()
	prepareFactoryTest(t)
	sleeps = nil
	f.warmupSleeper = func(_ context.Context, d time.Duration) error {
		sleeps = append(sleeps, d)
		return nil
	}
	retryAfterTooLong := &warmupSequenceHTTPClient{
		respond: func(_ int32) (*domain.HttpResponse, error) {
			return &domain.HttpResponse{
				StatusCode: 429,
				Headers:    map[string][]string{"Retry-After": {"10"}},
				Body:       []byte(`{"error":"too_many_requests"}`),
			}, nil
		},
	}
	f.WithHttpClient(retryAfterTooLong)
	if err := InitWithConfig(validTestConfig()); err == nil {
		t.Fatal("expected Retry-After=10s (>5s) to abort warmup")
	}
	if atomic.LoadInt32(&retryAfterTooLong.calls) != 1 || len(sleeps) != 0 || f.IsInitialized() {
		t.Fatalf("Retry-After > 5s did not abort immediately: calls=%d sleeps=%v", retryAfterTooLong.calls, sleeps)
	}

	// 5. Plugin mode warmup also retries Throttling up to 3 times
	Reset()
	prepareFactoryTest(t)
	sleeps = nil
	f.warmupSleeper = func(_ context.Context, d time.Duration) error {
		sleeps = append(sleeps, d)
		return nil
	}
	plug := &warmupThrottledPlugin{}
	if err := plugin.GetInstance().Register(plug); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plugin.GetInstance().Unregister(plug.GetName()) })
	plugCfg := validTestConfig()
	plugCfg.AuthnConfiguration.AuthnMethod = enums.TokenAuthnMethodPlugin
	plugCfg.AuthnConfiguration.PluginName = plug.GetName()
	if err := InitWithConfig(plugCfg); err != nil {
		t.Fatalf("plugin warmup retry failed: %v", err)
	}
	if atomic.LoadInt32(&plug.calls) != 3 || len(sleeps) != 2 {
		t.Fatalf("plugin calls=%d sleeps=%v, want 3 and 2", plug.calls, sleeps)
	}
}

func TestWarmupHonorsLongServerHintOnTransition(t *testing.T) {
	Reset()
	prepareFactoryTest(t)
	t.Cleanup(Reset)
	f := GetInstance()
	slept := false
	f.warmupSleeper = func(context.Context, time.Duration) error { slept = true; return nil }
	client := &warmupSequenceHTTPClient{respond: func(int32) (*domain.HttpResponse, error) {
		return &domain.HttpResponse{StatusCode: 403, Headers: map[string][]string{"Retry-After": {"6"}}, Body: []byte(`{"error":"primary_instance_in_transition"}`)}, nil
	}}
	f.WithHttpClient(client)
	err := InitWithConfig(validTestConfig())
	if !sdkerrors.IsRetryable(err) || slept || atomic.LoadInt32(&client.calls) != 1 || f.IsInitialized() {
		t.Fatal("warmup failed to stop on Retry-After > 5s", err)
	}
}

//go:build integration

package integration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

// Only the cache clock is accelerated. Tokens and OAuth rejections come from
// the configured endpoint. The hard-expiry probe uses a local 503 response.
// These tests must remain sequential because cache.SetClock is process global.
type liveCacheClock struct{ nanos int64 }

func (c *liveCacheClock) Now() time.Time    { return time.Unix(0, atomic.LoadInt64(&c.nanos)) }
func (c *liveCacheClock) set(now time.Time) { atomic.StoreInt64(&c.nanos, now.UnixNano()) }

type liveFaultClient struct {
	sdkhttp.HttpClient
	mu          sync.Mutex
	reject      bool
	gate        <-chan struct{}
	entered     chan struct{}
	requests    int
	rejections  int
	retryAt     time.Duration
	localRescue bool
}

func (c *liveFaultClient) Execute(r *domain.HttpRequest) (*domain.HttpResponse, error) {
	return c.ExecuteContext(context.Background(), r)
}
func (c *liveFaultClient) ExecuteContext(ctx context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
	c.mu.Lock()
	reject, gate, entered := c.reject, c.gate, c.entered
	c.requests++
	localRescue := c.localRescue
	c.mu.Unlock()
	if localRescue {
		// Probe the cache boundary without sending another invalid credential.
		return &domain.HttpResponse{StatusCode: 503}, nil
	}
	if entered != nil {
		select {
		case entered <- struct{}{}:
		default:
		}
	}
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if reject {
		copyRequest := *r
		copyRequest.Headers = make(map[string]string, len(r.Headers))
		for k, v := range r.Headers {
			copyRequest.Headers[k] = v
		}
		copyRequest.Headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte("invalid-live-test:invalid-live-test"))
		r = &copyRequest
	}
	response, err := c.HttpClient.ExecuteContext(ctx, r)
	if reject && response != nil && response.StatusCode >= 400 && response.StatusCode < 500 {
		var rejection sdkerrors.OAuth2Error
		_ = json.Unmarshal(response.Body, &rejection)
		rejection.HTTPStatus = response.StatusCode
		var deadline time.Duration
		if sdkerrors.IsThrottling(&rejection) {
			deadline, _ = internalretry.Snapshot(response.StatusCode, response.Headers).NotBefore()
		}
		c.mu.Lock()
		c.retryAt = deadline
		c.rejections++
		c.mu.Unlock()
	}
	return response, err
}
func (c *liveFaultClient) CloseIdleConnections() {
	if v, ok := c.HttpClient.(sdkhttp.ResourceCloser); ok {
		v.CloseIdleConnections()
	}
}
func (c *liveFaultClient) count() int { c.mu.Lock(); defer c.mu.Unlock(); return c.requests }
func (c *liveFaultClient) rejectionCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rejections
}
func (c *liveFaultClient) fault(reject bool, gate <-chan struct{}, entered chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reject, c.gate, c.entered = reject, gate, entered
}

func initLiveFaultFactory(t *testing.T, mode enums.FailureMode) (*config.IDaaSClientConfig, *liveFaultClient, provider.IDaaSCredentialProvider, *credential.IDaaSTokenResponse, *liveCacheClock) {
	t.Helper()
	skipIfIntegrationDisabled(t)
	cfg := loadConfig(t, "client_secret_basic")
	ensureCredentials(t, cfg)
	cfg.FailureMode = mode
	cfg.StaleValueBehavior = ""
	factory.Reset()
	original := cache.GetClock()
	clock := &liveCacheClock{}
	clock.set(time.Now())
	cache.SetClock(clock)
	t.Cleanup(func() { factory.Reset(); cache.SetClock(original) })
	client := &liveFaultClient{HttpClient: newHttpClientFromConfig(cfg)}
	factory.GetInstance().WithHttpClient(client) //nolint:staticcheck // Public transport injection is exposed on the instance.
	if err := factory.InitWithConfig(cfg); err != nil {
		t.Fatal("live initialization failed; raw error withheld")
	}
	p, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal("provider unavailable")
	}
	value, err := p.GetCredential()
	if err != nil {
		t.Fatal("warm credential unavailable")
	}
	first, ok := value.(*credential.IDaaSTokenResponse)
	if !ok || time.Until(first.ExpirationTime()) < 2*time.Minute {
		t.Fatal("test requires a real token with at least two minutes remaining")
	}
	return cfg, client, p, first, clock
}

func TestLiveCacheFailurePolicies(t *testing.T) {
	for _, mode := range []enums.FailureMode{enums.FailureModeStrict, enums.FailureModeLenient} {
		t.Run(string(mode), func(t *testing.T) {
			_, client, p, first, clock := initLiveFaultFactory(t, mode)
			client.fault(true, nil, nil)
			clock.set(first.ExpirationTime().Add(-time.Second))
			got, err := p.GetCredential()
			if mode == enums.FailureModeStrict {
				var oauth *sdkerrors.OAuth2Error
				if got != nil || err == nil || !errors.As(err, &oauth) || oauth.HTTPStatus < 400 || oauth.HTTPStatus >= 500 {
					t.Fatal("STRICT must return real OAuth rejection without a credential")
				}
			} else if err != nil || got == nil || got.GetAccessToken() != first.GetAccessToken() {
				t.Fatal("LENIENT must retain the still-valid cached token")
			}
			count := client.count()
			_, _ = p.GetCredential()
			if client.count() != count {
				t.Fatal("failure backoff did not suppress another token request")
			}
			if client.rejectionCount() == 0 {
				t.Fatal("expected a live 4xx rejection before expiry")
			}
			client.mu.Lock()
			client.localRescue = true
			retryAt := client.retryAt
			client.mu.Unlock()
			clock.set(first.ExpirationTime())
			restricted := internalretry.MonotonicNow() < retryAt
			got, err = p.GetCredential()
			if got != nil || err == nil {
				t.Fatal("expired cached token was delivered after refresh rejection")
			}
			if restricted {
				if client.count() != count || !errors.Is(err, cache.ErrRefreshInBackoff) {
					t.Fatal("expiry bypassed the server retry deadline")
				}
				return
			}
			if client.count() != count+1 || sdkerrors.Classify(err).StatusCode != 503 {
				t.Fatal("expected one rescue refresh at hard expiry")
			}
			got, err = p.GetCredential()
			if got != nil || !errors.Is(err, cache.ErrRefreshInBackoff) || client.count() != count+1 {
				t.Fatal("a repeated read bypassed the failed rescue cooldown")
			}
		})
	}
}

func TestLiveCacheRecoveryAfterRejection(t *testing.T) {
	_, client, p, first, clock := initLiveFaultFactory(t, enums.FailureModeStrict)
	clock.set(first.ExpirationTime().Add(-25 * time.Second))
	client.fault(true, nil, nil)
	if got, err := p.GetCredential(); err == nil || got != nil {
		t.Fatal("real rejection did not reach the caller")
	}
	client.fault(false, nil, nil)
	clock.set(first.ExpirationTime().Add(-14 * time.Second))
	// The accelerated clock selects the refresh window; only real monotonic
	// time can end the shared cooldown. Keep the same provider throughout.
	recoveryDeadline := time.Now().Add(10 * time.Second)
	var got credential.IDaaSCredential
	for {
		var err error
		got, err = p.GetCredential()
		if err == nil {
			break
		}
		if !errors.Is(err, cache.ErrRefreshInBackoff) {
			t.Fatal("unexpected failure while waiting for cache recovery; raw error withheld")
		}
		if !time.Now().Before(recoveryDeadline) {
			t.Fatal("shared failure cooldown did not end within the recovery budget")
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got == nil || got.GetAccessToken() == first.GetAccessToken() {
		t.Fatal("same provider did not recover with a newly issued token after backoff")
	}
	if client.count() != 3 {
		t.Fatal("expected warmup, rejection and recovery requests")
	}
}

func TestLiveRefreshWaitTimeoutAndCancellation(t *testing.T) {
	for _, mode := range []enums.FailureMode{enums.FailureModeStrict, enums.FailureModeLenient} {
		t.Run(string(mode), func(t *testing.T) {
			_, client, p, first, clock := initLiveFaultFactory(t, mode)
			gate := make(chan struct{})
			var release sync.Once
			unblock := func() { release.Do(func() { close(gate) }) }
			defer unblock()
			entered := make(chan struct{}, 1)
			client.fault(false, gate, entered)
			clock.set(first.ExpirationTime().Add(-25 * time.Second))
			type outcome struct {
				value credential.IDaaSCredential
				err   error
			}
			leader := make(chan outcome, 1)
			go func() { v, e := p.GetCredential(); leader <- outcome{v, e} }()
			select {
			case <-entered:
			case <-time.After(10 * time.Second):
				t.Fatal("shared refresh did not reach transport")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			if got, err := p.GetCredentialWithContext(ctx); got != nil || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("canceled caller was not isolated")
			}
			start := time.Now()
			got, err := p.GetCredential()
			if time.Since(start) < 4500*time.Millisecond || time.Since(start) > 8*time.Second {
				t.Fatal("shared refresh wait timeout was outside its expected budget")
			}
			if mode == enums.FailureModeStrict {
				if got != nil || !errors.Is(err, cache.ErrRefreshWaitTimeout) {
					t.Fatal("STRICT waiter did not report shared-refresh timeout")
				}
			} else if err != nil || got == nil || got.GetAccessToken() != first.GetAccessToken() {
				t.Fatal("LENIENT waiter did not return the valid cached token")
			}
			unblock()
			select {
			case out := <-leader:
				if out.err != nil || out.value == nil || out.value.GetAccessToken() == first.GetAccessToken() {
					t.Fatal("cancellation or waiter timeout interrupted shared real refresh")
				}
			case <-time.After(20 * time.Second):
				t.Fatal("shared refresh did not complete")
			}
			if client.count() != 2 {
				t.Fatal("waiters generated duplicate refresh requests")
			}
		})
	}
}

func TestLiveFactoryInitializationAndScopeRecovery(t *testing.T) {
	skipIfIntegrationDisabled(t)
	cfg := loadConfig(t, "client_secret_basic")
	ensureCredentials(t, cfg)
	factory.Reset()
	t.Cleanup(factory.Reset)
	client := &liveFaultClient{HttpClient: newHttpClientFromConfig(cfg)}
	client.fault(true, nil, nil)
	factory.GetInstance().WithHttpClient(client) //nolint:staticcheck // Public transport injection is exposed on the instance.
	if factory.InitWithConfig(cfg) == nil {
		t.Fatal("initialization accepted rejected credentials")
	}
	if _, err := factory.GetIDaaSCredentialProvider(); err == nil {
		t.Fatal("failed warmup exposed an initialized provider")
	}
	client.fault(false, nil, nil)
	if err := factory.InitWithConfig(cfg); err != nil {
		t.Fatal("initialization could not recover without Reset")
	}
	p, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal("default provider unavailable after retry")
	}
	scope := os.Getenv("IDAAS_SECOND_SCOPE")
	if scope == "" || scope == cfg.Scope {
		t.Skip("a distinct authorized IDAAS_SECOND_SCOPE is required")
	}
	client.fault(true, nil, nil)
	if _, err = factory.GetIDaaSCredentialProviderByScope(scope); err == nil {
		t.Fatal("scope creation accepted rejected credentials")
	}
	if got, e := p.GetCredential(); e != nil || got == nil {
		t.Fatal("failed second scope poisoned default provider")
	}
	client.fault(false, nil, nil)
	second, err := factory.GetIDaaSCredentialProviderByScope(scope)
	if err != nil {
		t.Fatal("scope creation could not recover after rejection")
	}
	got, err := second.GetCredential()
	if err != nil || got == nil || !grantedScopeMatches(scope, got.GetScope()) {
		t.Fatal("recovered second scope did not receive its authorized grant")
	}
	again, err := factory.GetIDaaSCredentialProviderByScope(scope)
	if err != nil || again != second {
		t.Fatal("recovered scope provider was not cached")
	}
	if client.count() != 4 {
		t.Fatal("initialization or scope retry generated an unexpected request count")
	}
}

func TestLiveConcurrentRefreshWithCanceledWaiters(t *testing.T) {
	_, client, p, first, clock := initLiveFaultFactory(t, enums.FailureModeStrict)
	gate := make(chan struct{})
	var release sync.Once
	unblock := func() { release.Do(func() { close(gate) }) }
	defer unblock()
	entered := make(chan struct{}, 1)
	client.fault(false, gate, entered)
	clock.set(first.ExpirationTime().Add(-25 * time.Second))
	type outcome struct {
		value credential.IDaaSCredential
		err   error
	}
	leader := make(chan outcome, 1)
	go func() { value, err := p.GetCredential(); leader <- outcome{value, err} }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("shared refresh did not reach transport")
	}
	const callers = 16
	failures := make(chan bool, callers)
	for i := 0; i < callers; i++ {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			value, err := p.GetCredentialWithContext(ctx)
			failures <- value != nil || !errors.Is(err, context.DeadlineExceeded)
		}()
	}
	for i := 0; i < callers; i++ {
		if <-failures {
			t.Error("a canceled refresh waiter received a credential or lost cancellation")
		}
	}
	if client.count() != 2 {
		t.Fatal("concurrent refresh waiters generated duplicate token requests")
	}
	clock.set(time.Now())
	unblock()
	select {
	case result := <-leader:
		if result.err != nil || result.value == nil || result.value.GetAccessToken() == first.GetAccessToken() {
			t.Fatal("canceled waiters interrupted the shared real authentication")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("shared refresh did not complete after waiter cancellation")
	}
	cached, err := p.GetCredential()
	if err != nil || cached == nil || cached.GetAccessToken() == first.GetAccessToken() || client.count() != 2 {
		t.Fatal("shared refresh result was not committed and reused")
	}
}

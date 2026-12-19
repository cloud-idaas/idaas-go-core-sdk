package cache

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"
)

func TestColdStartSingleflightThrottlingRetry_CoalescesConcurrentCallers(t *testing.T) {
	base := time.Unix(1766000000, 0)
	wall := NewMockClock(base)
	mono := &renewalClock{}

	var sleepsMu sync.Mutex
	var sleeps []time.Duration
	var upstreamCalls int32
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})

	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		n := atomic.AddInt32(&upstreamCalls, 1)
		if n == 1 {
			close(firstEntered)
			<-releaseFirst
		}
		switch n {
		case 1:
			return nil, sdkerrors.NewClientError("Throttling.Api", "throttled", nil).WithRequestId("req_c1")
		case 2:
			return nil, sdkerrors.NewServerError("InvalidParameter.OverLimit", "tencent limit", 500, nil).WithRequestId("req_c2")
		case 3:
			return nil, sdkerrors.NewOAuth2Error(429, "too_many_requests", "rate limit", "", nil).WithRequestId("req_c3")
		default:
			return &RefreshResult[string]{
				Value:        "sts-token-ok",
				PrefetchTime: wall.Now().Add(40 * time.Minute),
				StaleTime:    wall.Now().Add(48 * time.Minute),
				ExpiresAt:    wall.Now().Add(60 * time.Minute),
			}, nil
		}
	}, enums.StaleValueBehaviorRefresh).
		WithClock(wall).
		WithTokenPolicy(enums.FailureModeLenient).
		WithColdStartThrottlingRetry(true).
		WithRetrySleeper(func(_ context.Context, d time.Duration) error {
			sleepsMu.Lock()
			sleeps = append(sleeps, d)
			sleepsMu.Unlock()
			return nil
		})
	controlRenewal(s, mono, 0.5)

	const callers = 50
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := s.Get()
			if err != nil {
				errs <- err
				return
			}
			if res == nil || res.Value != "sts-token-ok" {
				errs <- sdkerrors.NewUnexpectedError("wrong value", nil)
			}
		}()
	}
	<-firstEntered
	close(releaseFirst)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent cold caller failed: %v", err)
	}

	if got := atomic.LoadInt32(&upstreamCalls); got != 4 {
		t.Fatalf("upstreamCalls = %d, want 4 (initial + 3 retries in singleflight)", got)
	}
	if len(sleeps) != 3 {
		t.Fatalf("sleeps = %v, want 3 sleeps", sleeps)
	}
	if sleeps[0] < 150*time.Millisecond || sleeps[0] > 300*time.Millisecond ||
		sleeps[1] < 300*time.Millisecond || sleeps[1] > 600*time.Millisecond ||
		sleeps[2] < 550*time.Millisecond || sleeps[2] > 1100*time.Millisecond {
		t.Fatalf("Equal-Jitter bounds violated: %v", sleeps)
	}
	totalWait := sleeps[0] + sleeps[1] + sleeps[2]
	if totalWait > 2*time.Second {
		t.Fatalf("total cold-start wait = %v, must be <= 2s", totalWait)
	}
}

func TestColdStartThrottlingRetry_AbortsOnLongRetryAfterOrNonThrottlingOrDisabled(t *testing.T) {
	base := time.Unix(1766000000, 0)

	// 1. Default disabled -> 0 retries even on Throttling
	var calls int32
	sDisabled := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		atomic.AddInt32(&calls, 1)
		return nil, sdkerrors.NewClientError("Throttling.User", "throttled", nil)
	}, enums.StaleValueBehaviorBlock)
	if _, err := sDisabled.Get(); err == nil || atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("default supplier retried cold throttling: calls=%d err=%v", calls, err)
	}

	// 2. Enabled, but Retry-After = 3s (> 2s) -> aborts immediately without sleeping
	calls = 0
	slept := 0
	mono := &renewalClock{}
	longRA := internalretry.Parse(400, map[string][]string{"Retry-After": {"3"}}, base, 0)
	sLongRA := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		atomic.AddInt32(&calls, 1)
		return nil, sdkerrors.WithRetryMetadata(sdkerrors.NewClientError("Throttling.User", "throttled", nil), longRA)
	}, enums.StaleValueBehaviorBlock).
		WithColdStartThrottlingRetry(true).
		WithRetrySleeper(func(context.Context, time.Duration) error {
			slept++
			return nil
		})
	controlRenewal(sLongRA, mono, 0)
	if _, err := sLongRA.Get(); err == nil || atomic.LoadInt32(&calls) != 1 || slept != 0 {
		t.Fatalf("Retry-After > 2s did not abort immediately: calls=%d slept=%d err=%v", calls, slept, err)
	}
	// And 400 Throttling.User with Retry-After=3s MUST retain Retry-After in cache cooldown!
	if sLongRA.retryAt != 3*time.Second {
		t.Fatalf("400 Throttling.User Retry-After not adopted in cooldown: retryAt=%v want 3s", sLongRA.retryAt)
	}

	// 3. Enabled, but non-throttling 503 service_unavailable -> 0 cold throttling retries
	calls = 0
	slept = 0
	sTransient := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		atomic.AddInt32(&calls, 1)
		return nil, sdkerrors.NewServerError("service_unavailable", "down", 503, nil)
	}, enums.StaleValueBehaviorBlock).
		WithColdStartThrottlingRetry(true).
		WithRetrySleeper(func(context.Context, time.Duration) error {
			slept++
			return nil
		})
	if _, err := sTransient.Get(); err == nil || atomic.LoadInt32(&calls) != 1 || slept != 0 {
		t.Fatalf("non-throttling 503 triggered cold throttling retry: calls=%d slept=%d", calls, slept)
	}
}

func TestHighConcurrencyRenewal_PreservesValidTokenMonotonicCommitAndExpiryRescueReset(t *testing.T) {
	t0 := time.Unix(1766000000, 0)
	wall := NewMockClock(t0)
	mono := &renewalClock{}

	var slept int32
	var upstreamCalls int32
	var mode int32

	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		call := atomic.AddInt32(&upstreamCalls, 1)
		if call == 1 {
			return &RefreshResult[string]{
				Value:        "sts-valid-v1",
				PrefetchTime: t0.Add(60 * time.Second),
				StaleTime:    t0.Add(80 * time.Second),
				ExpiresAt:    t0.Add(100 * time.Second),
			}, nil
		}
		switch atomic.LoadInt32(&mode) {
		case 1:
			return nil, sdkerrors.NewOAuth2Error(400, "Throttling.User", "throttled", "", nil).WithRequestId("req_th")
		case 2:
			return nil, sdkerrors.NewOAuth2Error(403, "primary_instance_in_transition", "dr", "", nil).WithRequestId("req_dr")
		case 3:
			return nil, sdkerrors.NewOAuth2Error(401, "invalid_access_token", "rejected", "", nil).WithRequestId("req_401")
		case 4:
			return nil, sdkerrors.NewServerError("UnauthorizedOperation", "tencent denied", 500, nil).WithRequestId("req_tc")
		case 5:
			// Earlier-expiring out-of-order response (T0+95s < cached T0+100s) -> monotonic guard must keep v1!
			return &RefreshResult[string]{
				Value:        "sts-older-expiry",
				PrefetchTime: t0.Add(88 * time.Second),
				StaleTime:    t0.Add(90 * time.Second),
				ExpiresAt:    t0.Add(95 * time.Second),
			}, nil
		default:
			return &RefreshResult[string]{
				Value:        "sts-rescued-v2",
				PrefetchTime: wall.Now().Add(40 * time.Minute),
				StaleTime:    wall.Now().Add(48 * time.Minute),
				ExpiresAt:    wall.Now().Add(60 * time.Minute),
			}, nil
		}
	}, enums.StaleValueBehaviorRefresh).
		WithClock(wall).
		WithTokenPolicy(enums.FailureModeLenient).
		WithSafeBackoffDiagnostics().
		WithColdStartThrottlingRetry(true).
		WithRetrySleeper(func(context.Context, time.Duration) error {
			atomic.AddInt32(&slept, 1)
			return nil
		})
	controlRenewal(s, mono, 0)

	// Warm initial v1
	res, err := s.Get()
	if err != nil || res.Value != "sts-valid-v1" || atomic.LoadInt32(&upstreamCalls) != 1 {
		t.Fatalf("initial warm failed: res=%v err=%v calls=%d", res, err, upstreamCalls)
	}

	// Enter stale window (T0 + 85s < ExpiresAt T0 + 100s) under 100 concurrent callers while 400 Throttling.User occurs
	wall.SetTime(t0.Add(85 * time.Second))
	mono.set(85 * time.Second)
	atomic.StoreInt32(&mode, 1)

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, gErr := s.Get()
			if gErr != nil || got == nil || got.Value != "sts-valid-v1" {
				t.Errorf("renewal fallback failed: got=%v err=%v", got, gErr)
			}
		}()
	}
	wg.Wait()

	// Renewal performs 0 blocking sleeps, at most 1 refresh attempt hit upstream, and 1s cooldown suppressed remaining!
	if atomic.LoadInt32(&slept) != 0 || atomic.LoadInt32(&upstreamCalls) != 2 {
		t.Fatalf("expected 0 sleeps and 2 total calls, got slept=%d calls=%d", slept, upstreamCalls)
	}

	// Inside 1s cooldown (+500ms): 100 concurrent callers fast-return under RLock with 0 upstream calls
	wall.SetTime(t0.Add(85*time.Second + 500*time.Millisecond))
	mono.set(85*time.Second + 500*time.Millisecond)
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, gErr := s.Get()
			if gErr != nil || got == nil || got.Value != "sts-valid-v1" {
				t.Errorf("cooldown fast-return failed: got=%v err=%v", got, gErr)
			}
		}()
	}
	wg.Wait()
	if atomic.LoadInt32(&upstreamCalls) != 2 {
		t.Fatalf("cooldown leaked upstream calls: %d", upstreamCalls)
	}

	// Past 1s cooldown (T0 + 86.1s): 403 primary_instance_in_transition -> enters 2s cooldown, preserves v1
	wall.SetTime(t0.Add(86*time.Second + 100*time.Millisecond))
	mono.set(86*time.Second + 100*time.Millisecond)
	atomic.StoreInt32(&mode, 2)
	if got, gErr := s.Get(); gErr != nil || got.Value != "sts-valid-v1" || atomic.LoadInt32(&upstreamCalls) != 3 {
		t.Fatalf("403 DR fallback failed: got=%v err=%v calls=%d", got, gErr, upstreamCalls)
	}

	// Past 2s cooldown (T0 + 88.2s): 401 invalid_access_token -> enters 4s cooldown, NEVER clears unexpired v1!
	wall.SetTime(t0.Add(88*time.Second + 200*time.Millisecond))
	mono.set(88*time.Second + 200*time.Millisecond)
	atomic.StoreInt32(&mode, 3)
	if got, gErr := s.Get(); gErr != nil || got.Value != "sts-valid-v1" || atomic.LoadInt32(&upstreamCalls) != 4 {
		t.Fatalf("401 renewal wiped valid cache: got=%v err=%v calls=%d", got, gErr, upstreamCalls)
	}

	// Past 4s cooldown (T0 + 92.3s): 500 UnauthorizedOperation -> enters 8s cooldown, preserves v1
	wall.SetTime(t0.Add(92*time.Second + 300*time.Millisecond))
	mono.set(92*time.Second + 300*time.Millisecond)
	atomic.StoreInt32(&mode, 4)
	if got, gErr := s.Get(); gErr != nil || got.Value != "sts-valid-v1" || atomic.LoadInt32(&upstreamCalls) != 5 {
		t.Fatalf("500 renewal wiped valid cache: got=%v err=%v calls=%d", got, gErr, upstreamCalls)
	}

	// Past 8s cooldown? Wait: T0+100s is ExpiresAt! Move monotonic to 100.4s while wall is T0+94s to test monotonic commit!
	wall.SetTime(t0.Add(94 * time.Second))
	mono.set(100*time.Second + 400*time.Millisecond)
	atomic.StoreInt32(&mode, 5)
	if got, gErr := s.Get(); gErr != nil || got.Value != "sts-valid-v1" || atomic.LoadInt32(&upstreamCalls) != 6 {
		t.Fatalf("monotonic commit failed to preserve longer-lived v1: got=%v err=%v calls=%d", got, gErr, upstreamCalls)
	}

	// Fail again at wall = T0 + 99.5s (0.5s before ExpiresAt T0 + 100s) -> records 1s local pre-expiry cooldown (until mono + 1s)
	wall.SetTime(t0.Add(99*time.Second + 500*time.Millisecond))
	mono.set(101*time.Second + 400*time.Millisecond)
	atomic.StoreInt32(&mode, 2)
	if got, gErr := s.Get(); gErr != nil || got.Value != "sts-valid-v1" || atomic.LoadInt32(&upstreamCalls) != 7 {
		t.Fatalf("pre-expiry failure failed: got=%v err=%v calls=%d", got, gErr, upstreamCalls)
	}

	// Cross hard ExpiresAt at wall = T0 + 100.1s, mono = 102s (only 600ms elapsed < 1s local cooldown!):
	// Pre-expiry local cooldown MUST reset so 1 immediate singleflight rescue refresh succeeds!
	wall.SetTime(t0.Add(100*time.Second + 100*time.Millisecond))
	mono.set(102 * time.Second)
	atomic.StoreInt32(&mode, 6)
	rescued, rErr := s.Get()
	if rErr != nil || rescued == nil || rescued.Value != "sts-rescued-v2" || atomic.LoadInt32(&upstreamCalls) != 8 {
		t.Fatalf("hard-expiry boundary rescue failed: got=%v err=%v calls=%d", rescued, rErr, upstreamCalls)
	}
}

func TestSTSSoftBudget(t *testing.T) {
	for _, tc := range []struct {
		first, wake   int
		sleeps, calls int
	}{{3300, 0, 0, 1}, {3200, 3500, 1, 1}, {3200, 3400, 1, 2}} {
		mono := &renewalClock{}
		wall := NewMockClock(time.Unix(1730000000, 0))
		sleeps, calls := 0, 0
		s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
			calls++
			if calls == 1 {
				mono.set(time.Duration(tc.first) * time.Millisecond)
				return nil, sdkerrors.NewOAuth2Error(429, "Throttling", "", "", nil)
			}
			if mono.now() != 3400*time.Millisecond {
				t.Error("retry started outside budget")
			}
			mono.set(3700 * time.Millisecond)
			return &RefreshResult[string]{Value: "rescued", PrefetchTime: wall.Now().Add(time.Minute), StaleTime: wall.Now().Add(2 * time.Minute), ExpiresAt: wall.Now().Add(time.Hour)}, nil
		}, enums.StaleValueBehaviorRefresh).WithTokenPolicy(enums.FailureModeLenient).WithClock(wall).
			WithColdStartThrottlingRetry(true).WithRetrySleeper(func(_ context.Context, d time.Duration) error {
			sleeps++
			if d != 200*time.Millisecond {
				t.Errorf("unexpected sleep %v", d)
			}
			mono.set(time.Duration(tc.wake) * time.Millisecond)
			return nil
		})
		controlRenewal(s, mono, 1.0/3)
		s.cachedResult = &RefreshResult[string]{Value: "old", ExpiresAt: wall.Now()}
		s.successRevision = 1
		result, err := s.Get()
		if calls != tc.calls || sleeps != tc.sleeps {
			t.Fatalf("%+v: calls=%d sleeps=%d", tc, calls, sleeps)
		}
		if calls == 1 && (!sdkerrors.IsThrottling(err) || result != nil) {
			t.Fatal("failed to propagate throttling", err)
		}
		if calls == 2 && (err != nil || result.Value != "rescued" || s.cachedResult != result) {
			t.Fatal("late result lost", err)
		}
	}
}

func TestTokenCooldownAndIndependentServerDeadline(t *testing.T) {
	for _, mode := range []enums.FailureMode{enums.FailureModeStrict, enums.FailureModeLenient} {
		wall := NewMockClock(time.Unix(1730000000, 0))
		mono := &renewalClock{}
		calls := 0
		failure := sdkerrors.NewServerError("service_unavailable", "sensitive description", 503, nil)
		s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
			calls++
			if calls == 3 || calls == 11 {
				return &RefreshResult[string]{Value: "valid", PrefetchTime: wall.Now(), StaleTime: wall.Now(), ExpiresAt: wall.Now().Add(time.Second)}, nil
			}
			if calls == 4 {
				return nil, sdkerrors.WithRetryMetadata(failure, internalretry.Parse(503, map[string][]string{"Retry-After": {"3"}}, wall.Now(), mono.now()))
			}
			return nil, failure
		}, enums.StaleValueBehaviorRefresh).WithClock(wall).WithTokenPolicy(mode).WithSafeBackoffDiagnostics()
		controlRenewal(s, mono, 0)
		for i := 1; i <= 2; i++ {
			if r, err := s.Get(); r != nil || err == nil || calls != i {
				t.Fatal("cold failure incorrectly cooled")
			}
			mono.set(mono.now() + 100*time.Millisecond)
		}
		if _, err := s.Get(); err != nil {
			t.Fatal(err)
		}
		s.consecutiveFailures = 3
		for i := 0; i < 2; i++ {
			r, err := s.Get()
			if (mode == enums.FailureModeStrict) != (err != nil) || (r != nil) != (mode == enums.FailureModeLenient) || calls != 4 {
				t.Fatal("stale fallback incorrect", err)
			}
		}
		wall.SetTime(wall.Now().Add(time.Second))
		mono.set(mono.now() + time.Second)
		if got, err := s.Get(); got != nil || err == nil || calls != 4 {
			t.Fatal("ignored server deadline")
		}
		mono.set(mono.now() + 2*time.Second)
		for i, delay := range []time.Duration{1, 2, 4, 8, 10, 10} {
			start := mono.now()
			if got, err := s.Get(); got != nil || err == nil || calls != 5+i || s.retryAt != start+delay*time.Second {
				t.Fatal("wrong rescue cooldown", i, calls, s.retryAt)
			}
			mono.set(start + 100*time.Millisecond)
			if got, err := s.Get(); got != nil || err == nil || calls != 5+i {
				t.Fatal("repeat read bypassed rescue cooldown")
			}
			mono.set(start + delay*time.Second)
		}
		if _, err := s.Get(); err != nil || calls != 11 || s.consecutiveFailures != 0 {
			t.Fatal("success did not reset", err)
		}
		_, _ = s.Get()
		if s.retryAt != mono.now()+time.Second {
			t.Fatal("failure did not restart at one second")
		}
	}
}

func TestRepeatedThrottlingBeforeExpiryAndRecovery(t *testing.T) {
	mono := &renewalClock{}
	base := time.Unix(1700000000, 0)
	wall := NewMockClock(base)
	calls := 0
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		calls++
		if calls <= 3 {
			return nil, sdkerrors.NewServerError("InvalidParameter.OverLimit", "", 500, nil)
		}
		return &RefreshResult[string]{Value: "new", PrefetchTime: base.Add(time.Minute), StaleTime: base.Add(2 * time.Minute), ExpiresAt: base.Add(time.Hour)}, nil
	}, enums.StaleValueBehaviorRefresh).WithClock(wall).WithTokenPolicy(enums.FailureModeLenient).WithColdStartThrottlingRetry(true)
	s.cachedResult = &RefreshResult[string]{Value: "old", StaleTime: base, ExpiresAt: base.Add(10 * time.Second)}
	controlRenewal(s, mono, 0)
	for i, second := range []time.Duration{0, 1, 3, 7} {
		mono.set(second * time.Second)
		wall.SetTime(base.Add(mono.now()))
		expected := "old"
		if second == 7 {
			expected = "new"
		}
		for j := 0; j < 3; j++ {
			got, err := s.Get()
			if err != nil || got.Value != expected || calls != i+1 {
				t.Fatalf("second=%d calls=%d err=%v", second, calls, err)
			}
		}
	}
}

func TestRenewalCompletingAfterExpiryDoesNotConsumeRescue(t *testing.T) {
	for _, hint := range []bool{false, true} {
		expiry := time.Unix(1740000000, 0)
		wall := NewMockClock(expiry.Add(-100 * time.Millisecond))
		mono := &renewalClock{}
		calls := 0
		s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
			calls++
			failure := sdkerrors.NewServerError("service_unavailable", "", 503, nil)
			if calls == 1 {
				wall.SetTime(expiry.Add(50 * time.Millisecond))
				mono.set(150 * time.Millisecond)
				if hint {
					return nil, sdkerrors.WithRetryMetadata(failure, internalretry.Parse(503, map[string][]string{"Retry-After": {"3"}}, wall.Now(), mono.now()))
				}
			}
			return nil, failure
		}, enums.StaleValueBehaviorRefresh).WithClock(wall).WithTokenPolicy(enums.FailureModeLenient).WithColdStartThrottlingRetry(true)
		controlRenewal(s, mono, 0)
		s.cachedResult = &RefreshResult[string]{Value: "old", StaleTime: expiry.Add(-time.Second), ExpiresAt: expiry}
		s.successRevision = 1
		s.consecutiveFailures = 3
		attempt := func(want int) {
			t.Helper()
			got, err := s.Get()
			if got != nil || err == nil || calls != want {
				t.Fatalf("hint=%v got=%v err=%v calls=%d want=%d", hint, got, err, calls, want)
			}
		}
		attempt(1)
		if hint {
			attempt(1)
			mono.set(mono.now() + 3*time.Second)
		}
		attempt(2)
		if s.retryAt != mono.now()+time.Second || s.consecutiveFailures != 1 {
			t.Fatal("rescue did not restart at one second")
		}
		mono.set(mono.now() + 100*time.Millisecond)
		attempt(2)
	}
}

func TestSTSDoesNotTruncateJitterToFitSleepBudget(t *testing.T) {
	mono := &renewalClock{}
	calls, sleeps := 0, 0
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		calls++
		failure := sdkerrors.NewOAuth2Error(429, "Throttling", "", "", nil)
		if calls == 1 {
			return nil, sdkerrors.WithRetryMetadata(failure, internalretry.Parse(429, map[string][]string{"Retry-After": {"1"}}, time.Now(), mono.now()))
		}
		return nil, failure
	}, enums.StaleValueBehaviorBlock).WithColdStartThrottlingRetry(true).WithRetrySleeper(func(_ context.Context, d time.Duration) error {
		sleeps++
		mono.set(mono.now() + d)
		return nil
	})
	controlRenewal(s, mono, 1)
	if _, err := s.Get(); !sdkerrors.IsThrottling(err) || calls != 3 || sleeps != 2 || mono.now() != 1600*time.Millisecond {
		t.Fatal("partial sleep attempted", err, calls, sleeps, mono.now())
	}
}

func TestSTSRetryAfterSleepBudget(t *testing.T) {
	for _, tc := range []struct {
		name, retryAfter      string
		actualSleep           time.Duration
		wantCalls, wantSleeps int
		wantFailureID         string
	}{
		{"oversleepSuccess", "2", 2010 * time.Millisecond, 2, 1, ""},
		{"oversleepThrottledAgain", "2", 2010 * time.Millisecond, 2, 1, "req_second"},
		{"wakeAtSoftLimit", "2", 3400 * time.Millisecond, 1, 1, "req_first"},
		{"serverDelayExceedsBudget", "3", 0, 1, 0, "req_first"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mono := &renewalClock{}
			wall := NewMockClock(time.Unix(1730000000, 0))
			calls, sleeps := 0, 0
			s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
				calls++
				if calls == 1 {
					mono.set(100 * time.Millisecond)
					failure := sdkerrors.NewOAuth2Error(429, "Throttling", "", "", nil).WithRequestId("req_first")
					hint := internalretry.Parse(429, map[string][]string{"Retry-After": {tc.retryAfter}}, wall.Now(), mono.now())
					return nil, sdkerrors.WithRetryMetadata(failure, hint)
				}
				if mono.now() != 2110*time.Millisecond {
					t.Errorf("retry started at %v, want 2110ms", mono.now())
				}
				if tc.wantFailureID != "" {
					return nil, sdkerrors.NewOAuth2Error(429, "Throttling", "", "", nil).WithRequestId("req_second")
				}
				return &RefreshResult[string]{
					Value:        "new",
					PrefetchTime: wall.Now().Add(time.Minute),
					StaleTime:    wall.Now().Add(2 * time.Minute),
					ExpiresAt:    wall.Now().Add(time.Hour),
				}, nil
			}, enums.StaleValueBehaviorRefresh).WithClock(wall).WithTokenPolicy(enums.FailureModeLenient).
				WithColdStartThrottlingRetry(true)
			s.WithRetrySleeper(func(_ context.Context, d time.Duration) error {
				sleeps++
				if d != 2*time.Second {
					t.Errorf("planned sleep = %v, want 2s", d)
				}
				mono.set(mono.now() + tc.actualSleep)
				return nil
			})
			controlRenewal(s, mono, 0)
			got, err := s.Get()
			if calls != tc.wantCalls || sleeps != tc.wantSleeps {
				t.Fatalf("calls=%d sleeps=%d err=%v", calls, sleeps, err)
			}
			if tc.wantFailureID == "" {
				if err != nil || got == nil || got.Value != "new" || got != s.cachedResult {
					t.Fatalf("missing cached success: result=%v err=%v", got, err)
				}
				return
			}
			if got != nil || !sdkerrors.IsThrottling(err) || sdkerrors.RequestIdOf(err) != tc.wantFailureID {
				t.Fatalf("want throttling from %s, got result=%v err=%v", tc.wantFailureID, got, err)
			}
			if tc.retryAfter == "3" {
				mono.set(3099 * time.Millisecond)
				if r, err := s.Get(); r != nil || err == nil || calls != 1 || s.retryAt != 3100*time.Millisecond {
					t.Fatalf("server deadline lost: calls=%d retryAt=%v err=%v", calls, s.retryAt, err)
				}
			}
		})
	}
}

func TestSTSOversleepConsumesRemainingSleepBudget(t *testing.T) {
	mono := &renewalClock{}
	calls, sleeps := 0, 0
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		calls++
		return nil, sdkerrors.NewOAuth2Error(429, "Throttling", "", "", nil)
	}, enums.StaleValueBehaviorBlock).WithColdStartThrottlingRetry(true).WithRetrySleeper(func(context.Context, time.Duration) error {
		sleeps++
		mono.set(1800 * time.Millisecond)
		return nil
	})
	controlRenewal(s, mono, 0)
	if _, err := s.Get(); !sdkerrors.IsThrottling(err) || calls != 2 || sleeps != 1 {
		t.Fatal("actual sleep omitted from cumulative budget", err, calls, sleeps)
	}
}

func TestRuntimeDoesNotHonorNonThrottlingTransitionHint(t *testing.T) {
	mono := &renewalClock{}
	calls := 0
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		calls++
		return nil, sdkerrors.WithRetryMetadata(sdkerrors.NewOAuth2Error(403, "primary_instance_in_transition", "", "", nil), internalretry.Parse(403, map[string][]string{"Retry-After": {"6"}}, time.Now(), mono.now()))
	}, enums.StaleValueBehaviorBlock).WithTokenPolicy(enums.FailureModeStrict)
	controlRenewal(s, mono, 0)
	for i := 0; i < 2; i++ {
		if _, err := s.Get(); !sdkerrors.IsRetryable(err) || calls != i+1 {
			t.Fatal("unexpected runtime cooldown", err, calls)
		}
	}
}

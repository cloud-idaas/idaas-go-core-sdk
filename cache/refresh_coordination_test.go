package cache

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache/strategy"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

type renewalClock struct{ nanos int64 }

type renewalTransport struct {
	sdkhttp.HttpClient
	metadata retry.Metadata
	err      error
	calls    int
}

func (c *renewalTransport) ExecuteContextWithRetryMetadata(context.Context, *domain.HttpRequest) (*domain.HttpResponse, retry.Metadata, error) {
	c.calls++
	return nil, c.metadata, c.err
}

func TestRenewalOptionalHTTPProjectionRespectsServerDeadline_GR15(t *testing.T) {
	base := time.Unix(1700000000, 0)
	old := internalretry.Parse(503, map[string][]string{"Retry-After": {"240"}}, base, 0)
	for _, status := range []int{503, 403} {
		for _, missing := range []bool{false, true} {
			var headers map[string][]string
			if !missing {
				headers = map[string][]string{"Retry-After": {"120"}}
			}
			m := internalretry.Parse(status, headers, base, 0)
			transport := &renewalTransport{metadata: m, err: sdkerrors.WithRetryMetadata(sdkerrors.NewHttpError("HTTP", "safe", 503, nil), old)}
			wrapped, err := sdkhttp.WithUserAgentConfiguration(transport, nil)
			if err != nil {
				t.Fatal(err)
			}
			s := NewCachedResultSupplier(func(ctx context.Context) (*RefreshResult[string], error) {
				_, snapshot, failure := sdkhttp.ExecuteContextWithRetryMetadata(wrapped, ctx, &domain.HttpRequest{})
				return nil, sdkerrors.WithRetryMetadata(sdkerrors.NewCredentialError("HTTP", "safe", failure), snapshot)
			}, enums.StaleValueBehaviorBlock).WithSafeBackoffDiagnostics()
			mono := &renewalClock{}
			controlRenewal(s, mono, 0)
			_, _ = s.Get()
			want := time.Second
			if status == 503 && !missing {
				want = 60 * time.Second
			}
			if s.retryAt != want {
				t.Fatalf("status=%d/missing=%v: retryAt=%v want=%v", status, missing, s.retryAt, want)
			}
			mono.set(want - time.Millisecond)
			_, err = s.GetWithContextAndCause(context.Background())
			if !errors.Is(err, ErrRefreshInBackoff) || transport.calls != 1 || retry.FromError(err) != m {
				t.Fatal("projection retried early or lost full snapshot")
			}
			mono.set(want)
			_, _ = s.Get()
			if transport.calls != 2 {
				t.Fatal("deadline did not restore one attempt")
			}
			_ = s.Close()
		}
	}
}

func (c *renewalClock) now() time.Duration  { return time.Duration(atomic.LoadInt64(&c.nanos)) }
func (c *renewalClock) set(v time.Duration) { atomic.StoreInt64(&c.nanos, int64(v)) }

func controlRenewal[T any](s *CachedResultSupplier[T], mono *renewalClock, u float64) {
	s.monotonicNow = mono.now
	s.retryRandom = func() float64 { return u }
}

type queuedPrefetch struct{ callbacks []func() }

func (p *queuedPrefetch) Prefetch(f func()) { p.callbacks = append(p.callbacks, f) }
func (p *queuedPrefetch) Close() error      { return nil }

func renewalResult(value string, now time.Time) *RefreshResult[string] {
	return &RefreshResult[string]{Value: value, PrefetchTime: now.Add(time.Minute), StaleTime: now.Add(2 * time.Minute), ExpiresAt: now.Add(3 * time.Minute)}
}

// GR-01: both synchronous late readers and queued callbacks belong to the
// revision they observed. A newer successful commit satisfies that wave.
func TestRenewalLateReadersReuseSuccessfulRevision(t *testing.T) {
	base := time.Unix(1700000000, 0)
	clock := NewMockClock(base)
	var calls int32
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		atomic.AddInt32(&calls, 1)
		return renewalResult("new", clock.Now()), nil
	}, enums.StaleValueBehaviorRefresh).WithClock(clock)
	if _, err := s.Get(); err != nil {
		t.Fatal(err)
	}
	clock.Advance(150 * time.Second)
	gen, revision := s.generation, s.successRevision
	q := &queuedPrefetch{}
	s.WithPrefetchStrategy(q)
	for i := 0; i < 16; i++ {
		s.triggerAsyncRefreshFor(gen, revision)
	}
	if got, err := s.Get(); err != nil || got.Value != "new" {
		t.Fatal(got, err)
	}
	if got, err := s.doRefreshFor(context.Background(), gen, revision, false); err != nil || got.Value != "new" {
		t.Fatal(got, err)
	}
	for _, callback := range q.callbacks {
		callback()
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf("initial + renewal = %d, want 2", got)
	}
	if s.generation != gen || s.successRevision != revision+1 {
		t.Fatal("success must not change lifecycle generation")
	}
}

func TestRenewalLateRevisionStillHonorsStalePolicy(t *testing.T) {
	for _, mode := range []enums.FailureMode{enums.FailureModeStrict, enums.FailureModeLenient} {
		base := time.Unix(1700000000, 0)
		wall := NewMockClock(base)
		failure := errors.New("synthetic required refresh failure")
		calls := 0
		s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) { calls++; return nil, failure }, enums.StaleValueBehaviorAllow).WithClock(wall).WithTokenPolicy(mode)
		s.cachedResult = &RefreshResult[string]{Value: "new-but-stale", StaleTime: base, ExpiresAt: base.Add(time.Minute)}
		s.successRevision = 1
		if result, err := s.doRefreshFor(context.Background(), s.generation, 0, false); result != nil || err != failure || calls != 1 {
			t.Fatalf("stale commit bypassed required refresh: %v %v %d", result, err, calls)
		}
	}
	base := time.Unix(1700000000, 0)
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) { return renewalResult("fresh", base), nil }, enums.StaleValueBehaviorRefresh).WithClock(NewMockClock(base))
	s.cachedResult = &RefreshResult[string]{Value: "new-but-stale", StaleTime: base, ExpiresAt: base.Add(time.Minute)}
	s.successRevision = 1
	if result, err := s.doRefreshFor(context.Background(), s.generation, 0, false); err != nil || result.Value != "fresh" {
		t.Fatal("generic REFRESH skipped stale refresh", result, err)
	}
}

// GR-02/03: miss, stale and hard expiry share the same eligibility gate.
func TestRenewalFailureCooldownCannotBeBypassed(t *testing.T) {
	for _, phase := range []string{"miss", "stale", "expired"} {
		t.Run(phase, func(t *testing.T) {
			base := time.Unix(1700000000, 0)
			wall := NewMockClock(base)
			mono := &renewalClock{}
			var calls int32
			started, release := make(chan struct{}), make(chan struct{})
			s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
				if atomic.AddInt32(&calls, 1) == 2 {
					close(started)
					<-release
				}
				return nil, errors.New("synthetic failure")
			}, enums.StaleValueBehaviorRefresh).WithClock(wall)
			controlRenewal(s, mono, 0)
			if phase == "stale" {
				// Only credential suppliers bypass a local failure delay at expiry.
				s.WithColdStartThrottlingRetry(true)
			}
			if phase != "miss" {
				s.cachedResult = renewalResult("old", base.Add(-150*time.Second))
				if phase == "expired" {
					s.cachedResult.ExpiresAt = base
				}
			}
			gen, rev := s.generation, s.successRevision
			_, _ = s.Get()
			if s.retryAt != time.Second || s.consecutiveFailures != 1 {
				t.Fatal(s.retryAt, s.consecutiveFailures)
			}
			q := &queuedPrefetch{}
			s.WithPrefetchStrategy(q)
			for i := 0; i < 16; i++ {
				s.triggerAsyncRefreshFor(gen, rev)
			}
			if phase == "stale" {
				// Before crossing ExpiresAt (base + 30s), wall movement cannot bypass cooldown.
				wall.Advance(10 * time.Second)
				for i := 0; i < 16; i++ {
					_, _ = s.Get()
					q.callbacks[i]()
				}
				if atomic.LoadInt32(&calls) != 1 {
					t.Fatal("pre-expiry cooldown bypass")
				}
				// Crossing hard ExpiresAt permits exactly one rescue attempt; after that
				// rescue fails post-expiry, cooldown holds for subsequent calls.
				close(release)
				wall.Advance(24 * time.Hour)
				for i := 0; i < 16; i++ {
					_, _ = s.Get()
					q.callbacks[i]()
				}
				if atomic.LoadInt32(&calls) != 2 || s.consecutiveFailures != 1 || s.retryAt != time.Second {
					t.Fatal("expected exactly one rescue attempt on hard expiry crossing", calls, s.consecutiveFailures, s.retryAt)
				}
				return
			}
			wall.Advance(24 * time.Hour) // Post-expiry/miss cooling cannot be bypassed by wall-clock movement.
			for i := 0; i < 16; i++ {
				_, _ = s.Get()
				q.callbacks[i]()
			}
			if atomic.LoadInt32(&calls) != 1 {
				t.Fatal("cooldown bypass")
			}
			mono.set(time.Second)
			var wg sync.WaitGroup
			for i := 0; i < 64; i++ {
				wg.Add(1)
				go func() { defer wg.Done(); _, _ = s.Get() }()
			}
			<-started
			close(release)
			wg.Wait()
			if atomic.LoadInt32(&calls) != 2 || s.consecutiveFailures != 2 || s.retryAt != 3*time.Second {
				t.Fatal(calls, s.consecutiveFailures, s.retryAt)
			}
		})
	}
}

func TestRenewalCooldownStepsAndSuccessReset(t *testing.T) {
	for _, u := range []float64{0, 1} {
		t.Run(map[float64]string{0: "lower", 1: "upper"}[u], func(t *testing.T) {
			mono := &renewalClock{}
			ok := false
			s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
				if ok {
					return renewalResult("new", time.Now()), nil
				}
				return nil, errors.New("synthetic failure")
			}, enums.StaleValueBehaviorBlock)
			controlRenewal(s, mono, u)
			steps := []time.Duration{1, 2, 4, 8, 10, 10}
			for _, seconds := range steps {
				at := mono.now()
				_, _ = s.Get()
				want := at + seconds*time.Second + time.Duration(float64(seconds)*0.2*u*float64(time.Second))
				if s.retryAt != want {
					t.Fatalf("retryAt=%v want %v", s.retryAt, want)
				}
				mono.set(want)
			}
			if s.consecutiveFailures != 5 {
				t.Fatal("failure count must saturate")
			}
			ok = true
			if _, err := s.Get(); err != nil {
				t.Fatal(err)
			}
			if s.consecutiveFailures != 0 || s.retryAt != 0 {
				t.Fatal("success did not clear cooldown")
			}
			s.cachedResult = nil
			ok = false
			at := mono.now()
			_, _ = s.Get()
			if s.consecutiveFailures != 1 || s.retryAt-at != time.Duration(1000+200*u)*time.Millisecond {
				t.Fatal("new failure did not restart first step")
			}
		})
	}
}

// GR-03/06: cancelling one caller neither cancels the worker nor records failure.
func TestRenewalWaiterCancellationAndGenerationIsolation(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var calls int32
	s := NewCachedResultSupplier(func(ctx context.Context) (*RefreshResult[string], error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			close(started)
			<-release
		}
		if err := ctx.Err(); err != nil {
			t.Error("waiter cancelled shared worker", err)
		}
		return renewalResult("new", time.Now()), nil
	}, enums.StaleValueBehaviorBlock)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := s.GetWithContext(ctx); done <- err }()
	<-started
	s.mu.RLock()
	call := s.ongoingRefresh
	s.mu.RUnlock()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if s.consecutiveFailures != 0 {
		t.Fatal("waiter cancellation counted as refresh failure")
	}
	s.Invalidate()
	if _, err := s.Get(); err != nil {
		t.Fatal(err)
	}
	close(release)
	<-call.done
	if call.err != ErrRefreshInvalidated || s.cachedResult == nil || s.consecutiveFailures != 0 {
		t.Fatal("old generation mutated new state")
	}
}

// GR-04: an ordinary prefetch read must complete while its worker is blocked.
func TestRenewalAsyncPrefetchDoesNotWait(t *testing.T) {
	for _, token := range []bool{false, true} {
		base := time.Now()
		started, release := make(chan struct{}), make(chan struct{})
		s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
			close(started)
			<-release
			return renewalResult("new", base), nil
		}, enums.StaleValueBehaviorBlock)
		if token {
			s.WithTokenPolicy(enums.FailureModeStrict)
		}
		s.cachedResult = renewalResult("old", base.Add(-90*time.Second))
		if got, err := s.Get(); err != nil || got.Value != "old" {
			t.Fatal(got, err)
		}
		<-started
		s.mu.RLock()
		call := s.ongoingRefresh
		s.mu.RUnlock()
		if got, err := s.Get(); err != nil || got.Value != "old" {
			t.Fatal("prefetch blocked valid delivery", got, err)
		}
		close(release)
		<-call.done
	}
}

func TestRenewalExplicitSynchronousPrefetchWaits(t *testing.T) {
	base := time.Now()
	started, release := make(chan struct{}), make(chan struct{})
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		close(started)
		<-release
		return renewalResult("new", base), nil
	}, enums.StaleValueBehaviorBlock).WithPrefetchStrategy(strategy.NewOneCallerBlocksPrefetchStrategy())
	s.cachedResult = renewalResult("old", base.Add(-90*time.Second))
	done := make(chan error, 1)
	go func() { _, err := s.Get(); done <- err }()
	<-started
	select {
	case err := <-done:
		t.Fatal("synchronous strategy returned before refresh", err)
	default:
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// GR-05: even a refresh result or fallback can expire between entry and delivery.
func TestRenewalGenericDeliveryDeadline(t *testing.T) {
	for _, behavior := range []enums.StaleValueBehavior{enums.StaleValueBehaviorBlock, enums.StaleValueBehaviorAllow, enums.StaleValueBehaviorRefresh} {
		for _, failed := range []bool{false, true} {
			base := time.Unix(1700000000, 0)
			wall := NewMockClock(base)
			s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
				wall.Advance(time.Second)
				if failed {
					return nil, errors.New("synthetic failure")
				}
				return &RefreshResult[string]{Value: "new", ExpiresAt: base.Add(time.Second)}, nil
			}, behavior).WithClock(wall)
			if failed {
				s.cachedResult = &RefreshResult[string]{Value: "old", StaleTime: base.Add(-time.Second), ExpiresAt: base.Add(time.Second)}
			}
			if failed && behavior != enums.StaleValueBehaviorRefresh {
				continue
			} // Only REFRESH synchronously waits while valid.
			got, err := s.Get()
			if !failed {
				if got != nil || !sdkerrors.HasCode(err, constants.InvalidExpiresAt) || s.successRevision != 0 || s.consecutiveFailures != 1 {
					t.Fatal("expired success must become a cooled failure", got, err)
				}
				continue
			}
			if !errors.Is(err, ErrStaleCredentialReturned) {
				t.Fatalf("behavior=%v failed=%v got=%v err=%v", behavior, failed, got, err)
			}
			if behavior == enums.StaleValueBehaviorBlock && got != nil {
				t.Fatal("BLOCK delivered expired value")
			}
			if behavior != enums.StaleValueBehaviorBlock && got == nil {
				t.Fatal("generic compatibility requires old value with sentinel")
			}
		}
	}
}

func TestRenewalSafeHintSnapshotAndServerCooldown(t *testing.T) {
	base := time.Unix(1700000000, 0)
	for _, status := range []int{503, 403} {
		mono := &renewalClock{}
		m := internalretry.Parse(status, map[string][]string{"Retry-After": {"120"}}, base, 0)
		failure := sdkerrors.WithRetryMetadata(sdkerrors.NewHttpError("Transient", "secret payload", status, nil), m)
		s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) { return nil, failure }, enums.StaleValueBehaviorBlock).WithSafeBackoffDiagnostics()
		controlRenewal(s, mono, 1)
		_, _ = s.Get()
		want := 60*time.Second + 200*time.Millisecond
		if status == 403 {
			want = 1200 * time.Millisecond
		}
		if s.retryAt != want {
			t.Fatal(s.retryAt, want)
		}
		_, first := s.Get()
		_, second := s.Get()
		if first == second || !errors.Is(first, ErrRefreshInBackoff) {
			t.Fatal("safe errors must be detached")
		}
		if hint, _ := retry.FromError(first).NotBefore(); hint != 120*time.Second {
			t.Fatal("snapshot lost original absolute hint", hint)
		}
		if s.retryAt != want {
			t.Fatal("reads moved retry deadline")
		}
	}
}

func TestRenewalExpiredResponsesDoNotResetFailures(t *testing.T) {
	base := time.Unix(1700000000, 0)
	mono := &renewalClock{}
	calls := 0
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		calls++
		return &RefreshResult[string]{Value: "expired", ExpiresAt: base}, nil
	}, enums.StaleValueBehaviorBlock).WithClock(NewMockClock(base))
	controlRenewal(s, mono, 0)
	for i, want := range []time.Duration{time.Second, 3 * time.Second} {
		if result, err := s.Get(); result != nil || !sdkerrors.HasCode(err, constants.InvalidExpiresAt) {
			t.Fatal(result, err)
		}
		if s.retryAt != want || s.successRevision != 0 || s.cachedResult != nil || s.consecutiveFailures != i+1 {
			t.Fatal("expired response was committed as success", s.retryAt, s.successRevision, s.consecutiveFailures)
		}
		if result, err := s.Get(); result != nil || err != ErrRefreshInBackoff || calls != i+1 {
			t.Fatal("expired response bypassed cooling", result, err, calls)
		}
		mono.set(want)
	}
}

func TestRenewalExplicitCauseUsesDetachedSafeSnapshot(t *testing.T) {
	failure := sdkerrors.NewHttpError("Transient", "synthetic-secret", 503, context.DeadlineExceeded)
	failure.RawBody = "synthetic-secret"
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) { return nil, failure }, enums.StaleValueBehaviorBlock)
	if _, err := s.Get(); err != failure {
		t.Fatal("first flight changed original error identity", err)
	}
	failure.Code = "mutated"
	for i := 0; i < 2; i++ {
		_, err := s.GetWithContextAndCause(context.Background())
		var cause *sdkerrors.HttpError
		if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrRefreshInBackoff) || !errors.As(err, &cause) || cause == failure || cause.Code != "Transient" || cause.RawBody != "" || strings.Contains(err.Error(), "synthetic-secret") {
			t.Fatal("unsafe persisted cause", err)
		}
		cause.Code = "caller-mutated-copy"
	}
}

func TestRenewalIndependentServerJitterIsSampledOnce(t *testing.T) {
	base := time.Unix(1700000000, 0)
	deadlines := map[time.Duration]bool{}
	for i := 0; i < 80; i++ {
		metadata := internalretry.Parse(503, map[string][]string{"Retry-After": {"120"}}, base, 0)
		failure := sdkerrors.WithRetryMetadata(sdkerrors.NewHttpError("Transient", "", 503, nil), metadata)
		s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) { return nil, failure }, enums.StaleValueBehaviorBlock)
		mono := &renewalClock{}
		controlRenewal(s, mono, 0)
		samples := 0
		v := float64(i) / 79
		s.retryRandom = func() float64 {
			samples++
			if samples == 1 {
				return 0
			}
			return v
		}
		_, _ = s.Get()
		at := s.retryAt
		for n := 0; n < 3; n++ {
			_, _ = s.Get()
		}
		if samples != 2 || s.retryAt != at || at < 60*time.Second || at > 60*time.Second+200*time.Millisecond {
			t.Fatal("server jitter was resampled or out of bounds", samples, s.retryAt)
		}
		deadlines[at] = true
	}
	if len(deadlines) != 80 || !deadlines[60*time.Second] || !deadlines[60*time.Second+200*time.Millisecond] {
		t.Fatal("independent provider jitter did not disperse", len(deadlines))
	}
}

func TestRenewalGenericWorkerBudgetRejectsLateSuccess(t *testing.T) {
	for _, behavior := range []enums.StaleValueBehavior{enums.StaleValueBehaviorBlock, enums.StaleValueBehaviorAllow, enums.StaleValueBehaviorRefresh} {
		t.Run(string(behavior), func(t *testing.T) {
			mono := &renewalClock{}
			var calls int32
			s := NewCachedResultSupplier(func(ctx context.Context) (*RefreshResult[string], error) {
				atomic.AddInt32(&calls, 1)
				<-ctx.Done()
				// An extension may ignore cancellation and return a usable value.
				// Its result still belongs to the expired worker budget.
				return renewalResult("late", time.Now()), nil
			}, behavior).WithAsyncRefreshTimeout(2 * time.Millisecond)
			controlRenewal(s, mono, 0)
			if result, err := s.Get(); result != nil || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("expired worker budget delivered late success", result, err)
			}
			if s.cachedResult != nil || s.successRevision != 0 || s.consecutiveFailures != 1 || s.retryAt != time.Second {
				t.Fatal("expired worker budget cleared failure state", s.cachedResult, s.successRevision, s.consecutiveFailures, s.retryAt)
			}
			if result, err := s.Get(); result != nil || err != ErrRefreshInBackoff || atomic.LoadInt32(&calls) != 1 {
				t.Fatal("expired worker budget bypassed cooling", result, err, calls)
			}
		})
	}
}

func TestRenewalWorkerBudgetRetainsReceivedServerDeadline(t *testing.T) {
	base := time.Unix(1700000000, 0)
	metadata := internalretry.Parse(503, map[string][]string{"Retry-After": {"120"}}, base, 0)
	for _, token := range []bool{false, true} {
		mono := &renewalClock{}
		var calls int32
		s := NewCachedResultSupplier(func(ctx context.Context) (*RefreshResult[string], error) {
			atomic.AddInt32(&calls, 1)
			<-ctx.Done()
			return nil, sdkerrors.WithRetryMetadata(sdkerrors.NewHttpError("Transient", "body failed", 503, ctx.Err()), metadata)
		}, enums.StaleValueBehaviorBlock).WithAsyncRefreshTimeout(2 * time.Millisecond)
		if token {
			s.WithTokenPolicy(enums.FailureModeStrict)
		}
		controlRenewal(s, mono, 0)
		result, err := s.Get()
		if result != nil || !errors.Is(err, context.DeadlineExceeded) || retry.FromError(err) != metadata || s.retryAt != 60*time.Second {
			t.Fatal("budget expiry lost received server deadline", result, err, s.retryAt)
		}
		mono.set(59 * time.Second)
		if result, err := s.Get(); result != nil || err != ErrRefreshInBackoff || atomic.LoadInt32(&calls) != 1 {
			t.Fatal("budget expiry retried before server deadline", result, err, calls)
		}
	}
}

func TestNestedTokenCooldownSchedulesFirstRealSTSRetry(t *testing.T) {
	const ms = time.Millisecond
	for _, tc := range []struct {
		name, hint           string
		prior, elapsed, want time.Duration
	}{
		{"local only", "", 0, 0, 1200 * ms},
		{"early wake", "", 0, 0, 1200 * ms},
		{"local longer", "1", 0, 0, 1200 * ms},
		{"server longer", "2", 0, 0, 2000 * ms},
		{"already cooling", "1", 100 * ms, 0, 1100 * ms},
		{"local jitter longer", "", 1150 * ms, 0, 150 * ms},
		{"past sleep budget", "3", 0, 0, 0},
		{"at soft boundary", "", 0, 2300 * ms, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := time.Unix(1700000000, 0)
			wall, mono := NewMockClock(base), &renewalClock{}
			var tokenCalls, stsCalls int
			var waits []time.Duration
			token := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
				tokenCalls++
				if tokenCalls == 1 {
					mono.set(tc.elapsed)
					metadata := internalretry.Parse(429, map[string][]string{"Retry-After": {tc.hint}}, base, mono.now())
					return nil, sdkerrors.WithRetryMetadata(sdkerrors.NewOAuth2Error(429, "VendorLimit", "", "", nil), metadata)
				}
				return renewalResult("new token", base), nil
			}, enums.StaleValueBehaviorRefresh).WithClock(wall).WithTokenPolicy(enums.FailureModeLenient).WithSafeBackoffDiagnostics()
			controlRenewal(token, mono, 1)
			token.cachedResult = renewalResult("expired", base.Add(-3*time.Minute))
			if tc.prior != 0 {
				_, first := token.Get()
				mono.set(tc.prior)
				for i := 0; i < 2; i++ {
					if _, err := token.Get(); !errors.Is(err, ErrRefreshInBackoff) || retry.FromError(err) != retry.FromError(first) {
						t.Fatalf("read changed the original deadline: %v", err)
					}
				}
			}
			sts := NewCachedResultSupplier(func(ctx context.Context) (*RefreshResult[string], error) {
				stsCalls++
				v, err := token.GetWithContext(ctx)
				if err != nil {
					return nil, sdkerrors.NewCredentialError("OidcTokenError", "failed", err)
				}
				if v.Value != "new token" {
					return nil, errors.New("expired token delivered")
				}
				return renewalResult("sts", base), nil
			}, enums.StaleValueBehaviorBlock).WithClock(wall).WithColdStartThrottlingRetry(true).WithRetrySleeper(func(_ context.Context, d time.Duration) error {
				waits = append(waits, d)
				if tc.name == "early wake" {
					d -= ms
				}
				mono.set(mono.now() + d)
				return nil
			})
			controlRenewal(sts, mono, 0)
			got, err := sts.Get()
			switch {
			case tc.name == "early wake":
				if got != nil || !sdkerrors.IsThrottling(err) || stsCalls != 1 || tokenCalls != 1 || len(waits) != 1 || waits[0] != tc.want {
					t.Fatalf("early wake consumed a retry: %v %v %v", got, err, waits)
				}
			case tc.want == 0:
				if got != nil || !sdkerrors.IsThrottling(err) || stsCalls != 1 || tokenCalls != 1 || len(waits) != 0 {
					t.Fatalf("budget exhausted: %v %v %v", got, err, waits)
				}
			case err != nil || got.Value != "sts" || stsCalls != 2 || tokenCalls != 2 || len(waits) != 1 || waits[0] != tc.want:
				t.Fatalf("err=%v tokenCalls=%d stsCalls=%d waits=%v", err, tokenCalls, stsCalls, waits)
			}
		})
	}
}

func TestRefreshWireDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		code, id, wantCode string
		wantID             interface{}
	}{
		{"APIGW.0308", "reqpre_example", "APIGW.0308", "reqpre_example"},
		{"Throttling.Api", "bad id", "Throttling.Api", nil},
		{"invalid " + diagnosticSecret, "bad id", "RefreshFailed", nil},
	} {
		inner := sdkerrors.NewOAuth2Error(429, tc.code, diagnosticSecret, diagnosticToken, nil).WithRequestId(tc.id)
		err := sdkerrors.WithRetryMetadata(inner, retry.Snapshot(429, nil))
		wrapper := sdkerrors.NewCacheError("RefreshInBackoff", "safe", err)
		fields := refreshFailureFields(wrapper)
		assertSafeDiagnosticText(t, fmt.Sprint(fields))
		got := diagnosticFieldMap(fields)
		if got["error_code"] != tc.wantCode || got["request_id"] != tc.wantID || got["http_status"] != 429 {
			t.Errorf("unexpected diagnostics %v", fields)
		}
	}
}

func TestNestedServerDeadlineIsCappedOnce(t *testing.T) {
	for _, tc := range []struct {
		name  string
		entry time.Duration
	}{
		{"enough budget", 59 * time.Second},
		{"insufficient budget", 10 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := time.Unix(1700000000, 0)
			wall, mono := NewMockClock(base), &renewalClock{}
			metadata := internalretry.Parse(429, map[string][]string{"Retry-After": {"120"}}, base, 0)
			var tokenCalls, stsCalls int
			var waits []time.Duration
			token := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
				tokenCalls++
				if tokenCalls == 1 {
					return nil, sdkerrors.WithRetryMetadata(sdkerrors.NewOAuth2Error(429, "Limit", "", "", nil), metadata)
				}
				return renewalResult("fresh", base), nil
			}, enums.StaleValueBehaviorBlock).WithClock(wall).WithTokenPolicy(enums.FailureModeStrict).WithSafeBackoffDiagnostics()
			controlRenewal(token, mono, 0)
			if _, err := token.Get(); !sdkerrors.IsThrottling(err) {
				t.Fatal(err)
			}
			sts := NewCachedResultSupplier(func(ctx context.Context) (*RefreshResult[string], error) {
				stsCalls++
				return token.GetWithContext(ctx)
			}, enums.StaleValueBehaviorBlock).WithClock(wall).WithColdStartThrottlingRetry(true).WithSafeBackoffDiagnostics().WithRetrySleeper(func(_ context.Context, d time.Duration) error {
				waits = append(waits, d)
				mono.set(mono.now() + d)
				return nil
			})
			controlRenewal(sts, mono, 0)
			mono.set(tc.entry)
			if tc.entry == 10*time.Second {
				for _, at := range []time.Duration{tc.entry, 50 * time.Second, 60*time.Second - time.Millisecond} {
					mono.set(at)
					if _, err := sts.Get(); retry.FromError(err) != metadata || sts.serverRetryAt != time.Minute || tokenCalls != 1 || stsCalls != 1 || len(waits) != 0 {
						t.Fatalf("deadline moved or hint lost at %v: %v server=%v waits=%v", at, err, sts.serverRetryAt, waits)
					}
				}
				mono.set(time.Minute)
			}
			got, err := sts.Get()
			if err != nil || got == nil || got.Value != "fresh" || tokenCalls != 2 || stsCalls != 2 || mono.now() != time.Minute {
				t.Fatalf("failed to recover at 60s: %v calls=%d/%d waits=%v", err, tokenCalls, stsCalls, waits)
			}
			if tc.entry == 59*time.Second && (len(waits) != 1 || waits[0] != time.Second) {
				t.Fatal(waits)
			}
		})
	}
}

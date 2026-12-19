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

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/tokenrefresh"
)

type parityClock struct{ nanos int64 }

func (c *parityClock) Now() time.Time  { return time.Unix(0, atomic.LoadInt64(&c.nanos)) }
func (c *parityClock) set(v time.Time) { atomic.StoreInt64(&c.nanos, v.UnixNano()) }
func TestTokenPolicyWindowsAndFailureModes(t *testing.T) {
	start := time.Unix(1700000000, 0)
	failure := errors.New("IdP unavailable")
	for _, mode := range []enums.FailureMode{enums.FailureModeStrict, enums.FailureModeLenient} {
		for _, stage := range []string{"fresh", "prefetch", "waiting", "equal-expiry", "expired"} {
			for _, fail := range []bool{false, true} {
				t.Run(string(mode)+stage+map[bool]string{true: "fail", false: "success"}[fail], func(t *testing.T) {
					clock := &parityClock{}
					clock.set(start)
					ctx, cancel := context.WithTimeout(context.Background(), time.Second)
					defer cancel()
					allowPrefetch := make(chan struct{})
					var calls int32
					s := NewCachedResultSupplier(func(refreshCtx context.Context) (*RefreshResult[string], error) {
						atomic.AddInt32(&calls, 1)
						if stage == "prefetch" {
							select {
							case <-allowPrefetch:
							case <-refreshCtx.Done():
								return nil, refreshCtx.Err()
							}
						}
						if fail {
							return nil, failure
						}
						return &RefreshResult[string]{Value: "new", PrefetchTime: start.Add(50 * time.Second), StaleTime: start.Add(80 * time.Second), ExpiresAt: start.Add(100 * time.Second)}, nil
					}, enums.StaleValueBehaviorAllow).WithClock(clock).WithTokenPolicy(mode).WithBaseContext(ctx)
					old := &RefreshResult[string]{Value: "old", PrefetchTime: start.Add(2 * time.Second), StaleTime: start.Add(4 * time.Second), ExpiresAt: start.Add(6 * time.Second)}
					s.cachedResult = old
					offset := map[string]time.Duration{"fresh": time.Second, "prefetch": 2 * time.Second, "waiting": 4 * time.Second, "equal-expiry": 6 * time.Second, "expired": 7 * time.Second}[stage]
					clock.set(start.Add(offset))
					got, err := s.GetWithContext(ctx)
					wantErr := fail && stage != "fresh" && stage != "prefetch" && (mode == enums.FailureModeStrict || stage == "equal-expiry" || stage == "expired")
					if (err != nil) != wantErr {
						t.Fatalf("result=%v error=%v wantErr=%v", got, err, wantErr)
					}
					if wantErr && got != nil {
						t.Fatal("error exposed credential")
					}
					if !wantErr {
						want := "new"
						if stage == "fresh" || stage == "prefetch" || fail {
							want = "old"
						}
						if got == nil || got.Value != want {
							t.Fatalf("got %v want %s", got, want)
						}
					}
					if stage == "prefetch" {
						// The first read must finish while refresh is pending. Then verify
						// the token delivered after the background refresh settles.
						s.mu.RLock()
						refresh := s.ongoingRefresh
						s.mu.RUnlock()
						if refresh == nil {
							t.Fatal("prefetch not started")
						}
						close(allowPrefetch)
						select {
						case <-refresh.done:
						case <-ctx.Done():
							t.Fatal("prefetch did not finish")
						}
						after, err := s.GetWithContext(ctx)
						want := "new"
						if fail {
							want = "old"
						}
						if err != nil || after == nil || after.Value != want {
							t.Fatalf("after prefetch: got %v, error %v, want %s", after, err, want)
						}
					}
					if fail && stage == "waiting" {
						again, e := s.Get()
						if mode == enums.FailureModeStrict && (again != nil || e != ErrRefreshInBackoff) {
							t.Fatal("strict backoff", again, e)
						}
						if mode == enums.FailureModeLenient && (e != nil || again.Value != "old") {
							t.Fatal("lenient backoff", again, e)
						}
						if atomic.LoadInt32(&calls) != 1 {
							t.Fatal("backoff called IdP")
						}
					}
				})
			}
		}
	}
}
func TestTokenPolicySingleflightAndWaitTimeout(t *testing.T) {
	for _, mode := range []enums.FailureMode{enums.FailureModeStrict, enums.FailureModeLenient} {
		for _, valid := range []bool{false, true} {
			t.Run(string(mode)+map[bool]string{true: "valid", false: "expired"}[valid], func(t *testing.T) {
				now := time.Now()
				entered := make(chan struct{})
				release := make(chan struct{})
				var calls int32
				s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
					if atomic.AddInt32(&calls, 1) == 1 {
						close(entered)
					}
					<-release
					return &RefreshResult[string]{Value: "new", PrefetchTime: now.Add(time.Minute), StaleTime: now.Add(2 * time.Minute), ExpiresAt: now.Add(time.Hour)}, nil
				}, enums.StaleValueBehaviorRefresh).WithTokenPolicy(mode)
				s.refreshLockWait = 5 * time.Millisecond
				expiry := now.Add(-time.Second)
				if valid {
					expiry = now.Add(time.Minute)
				}
				s.cachedResult = &RefreshResult[string]{Value: "old", StaleTime: now.Add(-time.Second), ExpiresAt: expiry}
				leader := make(chan error, 1)
				go func() { _, err := s.Get(); leader <- err }()
				<-entered
				got, err := s.Get()
				if valid && mode == enums.FailureModeLenient {
					if err != nil || got.Value != "old" {
						t.Fatal(got, err)
					}
				} else if err != ErrRefreshWaitTimeout || got != nil {
					t.Fatal(got, err)
				}
				if atomic.LoadInt32(&calls) != 1 {
					t.Fatal("refresh not merged")
				}
				close(release)
				if err := <-leader; err != nil {
					t.Fatal(err)
				}
				if got, err := s.Get(); err != nil || got.Value != "new" || atomic.LoadInt32(&calls) != 1 {
					t.Fatal("waiter timeout interfered with shared refresh", err)
				}
			})
		}
	}
	// Cold callers all receive one shared result, cancellation affects only waiter.
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls int32
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[int], error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			close(entered)
		}
		<-release
		return &RefreshResult[int]{Value: 42, PrefetchTime: time.Now().Add(30 * time.Minute), StaleTime: time.Now().Add(40 * time.Minute), ExpiresAt: time.Now().Add(time.Hour)}, nil
	}, enums.StaleValueBehaviorBlock).WithTokenPolicy(enums.FailureModeStrict)
	var wg sync.WaitGroup
	wg.Add(20)
	for i := 0; i < 20; i++ {
		go func() {
			defer wg.Done()
			r, e := s.Get()
			if e != nil || r.Value != 42 {
				t.Errorf("%v %v", r, e)
			}
		}()
	}
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r, e := s.GetWithContext(ctx); e == nil || r != nil {
		t.Fatal("canceled accepted")
	}
	close(release)
	wg.Wait()
	if calls != 1 {
		t.Fatal(calls)
	}
}
func TestTokenPolicyDeliveryRecheck(t *testing.T) {
	now := time.Unix(1700000000, 0)
	clock := &parityClock{}
	clock.set(now)
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		clock.set(now.Add(time.Second))
		return &RefreshResult[string]{Value: "expired", ExpiresAt: now.Add(time.Second)}, nil
	}, enums.StaleValueBehaviorAllow).WithClock(clock).WithTokenPolicy(enums.FailureModeLenient)
	if r, e := s.Get(); e == nil || r != nil {
		t.Fatal("deadline equality at delivery accepted")
	}
	if r, e := s.tokenDelivery(nil, nil, false, false); r != nil || e != ErrNilRefreshResult {
		t.Fatal(r, e)
	}
}

func TestTokenPolicyAsyncRejectionInvalidatesSnapshots(t *testing.T) {
	start := time.Unix(1700000000, 0)
	clock := &parityClock{}
	clock.set(start)
	denial := sdkerrors.NewOAuth2Error(401, "invalid_grant", "federation refused", "", nil)
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls int32
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			close(entered)
			<-release
			return nil, tokenrefresh.Rejection{Cause: denial}
		}
		return &RefreshResult[string]{Value: "new", ExpiresAt: start.Add(time.Hour)}, nil
	}, enums.StaleValueBehaviorAllow).WithClock(clock).WithTokenPolicy(enums.FailureModeLenient)
	old := &RefreshResult[string]{
		Value: "old", PrefetchTime: start, StaleTime: start.Add(time.Minute), ExpiresAt: start.Add(2 * time.Minute),
	}
	s.cachedResult = old
	s.successRevision = 1 // Simulate a previously committed token.
	got, err := s.Get()
	if got != old || err != nil {
		close(release)
		t.Fatal("valid value was unavailable while prefetch was pending", err)
	}
	<-entered
	s.mu.RLock()
	call := s.ongoingRefresh
	s.mu.RUnlock()
	close(release)
	<-call.done

	if got, err := s.Get(); got != nil || !sdkerrors.HasCode(err, "invalid_grant") || err == denial {
		t.Fatal("backoff did not return an independent safe refusal", err)
	}
	if got, err := s.tokenDelivery(old, nil, false, false); got != nil || !sdkerrors.HasCode(err, "invalid_grant") {
		t.Fatal("an earlier snapshot bypassed the committed refusal", err)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatal("retried during backoff")
	}
	s.monotonicNow = func() time.Duration { return s.retryAt }
	if got, err := s.Get(); got == nil || got.Value != "new" || err != nil {
		t.Fatal("did not recover after the backoff", err)
	}
	if got, err := s.tokenDelivery(old, nil, false, false); got == nil || got.Value != "new" || err != nil {
		t.Fatal("an earlier snapshot bypassed the successful refresh", err)
	}
	s.Invalidate()
	if got, err := s.tokenDelivery(old, nil, false, false); got != nil || err != ErrRefreshInvalidated {
		t.Fatal("an earlier snapshot bypassed invalidation", err)
	}
}
func TestTokenRefreshWindowOrdering(t *testing.T) {
	now := time.Now()
	for _, ttl := range []int64{1, 2, 10, 30, 60, 300, 900, 3600, 86400} {
		for i := 0; i < 100; i++ {
			r, e := NewRefreshResult("token", now, ttl)
			if e != nil || !r.PrefetchTime.Before(r.StaleTime) || !r.StaleTime.Before(r.ExpiresAt) {
				t.Fatalf("ttl=%d result=%v err=%v", ttl, r, e)
			}
		}
	}
}

func TestTokenBackoffDiagnosticPreservesLegacySentinel(t *testing.T) {
	now := time.Now()
	failure := errors.New("refresh failed")
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) { return nil, failure }, enums.StaleValueBehaviorRefresh).WithTokenPolicy(enums.FailureModeStrict)
	s.cachedResult = &RefreshResult[string]{Value: "old", StaleTime: now.Add(-time.Minute), ExpiresAt: now.Add(-time.Second)}
	if _, err := s.Get(); err != failure {
		t.Fatal(err)
	}
	if _, err := s.Get(); err != ErrRefreshInBackoff {
		t.Fatalf("旧接口的退避哨兵已改变：%v", err)
	}
	if result, err := s.GetWithContextAndCause(context.Background()); result != nil || !errors.Is(err, ErrRefreshInBackoff) || errors.Is(err, failure) {
		t.Fatalf("冷却错误应保留哨兵并丢弃未知可变来源：%v", err)
	}
}

func TestCredentialBackoffReturnsDetachedSafeDiagnostics(t *testing.T) {
	now := time.Now()
	const secret = "offline-secret-marker"
	const requestID = "request-42"
	failure := sdkerrors.NewHttpError(constants.ReadTimeOut, "access_token="+secret, 504,
		fmt.Errorf("secret=%s: %w", secret, context.DeadlineExceeded)).WithRequestId(requestID)
	failure.RawBody = secret
	var refreshes int
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		refreshes++
		return nil, failure
	}, enums.StaleValueBehaviorRefresh).WithTokenPolicy(enums.FailureModeStrict).WithSafeBackoffDiagnostics()
	s.cachedResult = &RefreshResult[string]{Value: "old", StaleTime: now.Add(-time.Minute), ExpiresAt: now.Add(-time.Second)}

	if _, err := s.Get(); err != failure {
		t.Fatalf("first refresh changed its original error: %v", err)
	}
	failure.Code = "modified-by-caller"
	for i := 0; i < 2; i++ {
		_, err := s.Get()
		var cause *sdkerrors.HttpError
		if !errors.Is(err, ErrRefreshInBackoff) || !errors.Is(err, context.DeadlineExceeded) ||
			!errors.As(err, &cause) || cause.Code != constants.ReadTimeOut || cause.RequestId() != requestID ||
			cause.StatusCode != 504 || cause.RawBody != "" {
			t.Fatalf("backoff diagnostics are incomplete: %v", err)
		}
		for _, formatted := range []string{fmt.Sprintf("%v", err), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
			if strings.Contains(formatted, secret) {
				t.Fatal("backoff exposed sensitive source diagnostics")
			}
		}
		cause.Code = "modified-backoff-copy"
	}
	if refreshes != 1 {
		t.Fatalf("backoff issued %d refreshes", refreshes)
	}
	s.Invalidate()
	if s.lastBackoffDetails != nil {
		t.Fatal("invalidation kept diagnostics from an old refresh")
	}
}

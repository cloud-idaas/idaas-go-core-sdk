package cache

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"
)

type inlinePrefetch struct{}

func (inlinePrefetch) Prefetch(f func()) { f() }
func (inlinePrefetch) Close() error      { return nil }

func TestRetainedSuccessTimeline(t *testing.T) {
	for _, policy := range []string{"STRICT", "LENIENT", "STS"} {
		for _, sample := range []float64{0, 1} {
			t.Run(policy, func(t *testing.T) {
				base := time.Unix(1700000000, 0)
				clock := NewMockClock(base)
				mono := &renewalClock{}
				var calls int32
				original := &RefreshResult[string]{Value: "old", PrefetchTime: base.Add(60 * time.Second), StaleTime: base.Add(70 * time.Second), ExpiresAt: base.Add(100 * time.Second)}
				s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
					n := atomic.AddInt32(&calls, 1)
					if n == 1 {
						return original, nil
					}
					if !clock.Now().Before(original.ExpiresAt) {
						return renewalResult("rescued", clock.Now()), nil
					}
					return &RefreshResult[string]{Value: "short", ExpiresAt: original.ExpiresAt.Add(-time.Millisecond)}, nil
				}, enums.StaleValueBehaviorRefresh).WithClock(clock)
				switch policy {
				case "STRICT":
					s.WithTokenPolicy(enums.FailureModeStrict)
				case "LENIENT":
					s.WithTokenPolicy(enums.FailureModeLenient).WithColdStartThrottlingRetry(true)
				default:
					s.WithColdStartThrottlingRetry(true)
				}
				controlRenewal(s, mono, sample)
				check := func(want string, count int32) {
					t.Helper()
					var wg sync.WaitGroup
					for i := 0; i < 20; i++ {
						wg.Add(1)
						go func() {
							defer wg.Done()
							r, err := s.Get()
							if err != nil || r == nil || r.Value != want || (want == "old" && r != original) {
								t.Errorf("incorrect delivery %v: %v", r, err)
							}
						}()
					}
					wg.Wait()
					if got := atomic.LoadInt32(&calls); got != count || s.consecutiveFailures != 0 || s.degraded {
						t.Fatalf("at %v calls=%d want=%d, failures=%d degraded=%v", mono.now(), got, count, s.consecutiveFailures, s.degraded)
					}
				}
				check("old", 1)
				next := 70 * time.Second
				for i, seconds := range []time.Duration{1, 2, 4, 8, 10, 10} {
					if next >= 100*time.Second {
						break
					}
					clock.SetTime(base.Add(next))
					mono.set(next)
					check("old", int32(i+2))
					next += seconds*time.Second + time.Duration(sample)*seconds*200*time.Millisecond
					if s.retained.until != next {
						t.Fatalf("wrong deadline %v want %v", s.retained.until, next)
					}
					end := next
					if end > 100*time.Second {
						end = 100 * time.Second
					}
					mono.set(end - time.Nanosecond)
					check("old", int32(i+2))
				}
				before := atomic.LoadInt32(&calls)
				clock.SetTime(original.ExpiresAt)
				mono.set(100 * time.Second)
				check("rescued", before+1)
				if s.retained.count != 0 {
					t.Fatal("hard expiry did not reset the interval")
				}
			})
		}
	}
}

func TestRetainedSuccessPhaseAndRecovery(t *testing.T) {
	base := time.Unix(1700000000, 0)
	clock := NewMockClock(base)
	mono := &renewalClock{}
	old := &RefreshResult[string]{Value: "old", PrefetchTime: base, StaleTime: base.Add(time.Second), ExpiresAt: base.Add(time.Hour)}
	calls := 0
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		calls++
		switch calls {
		case 1:
			return old, nil
		case 2:
			clock.Advance(time.Second) // prefetch completes after the stale transition
		case 4:
			return &RefreshResult[string]{Value: "long", PrefetchTime: base, StaleTime: base, ExpiresAt: base.Add(2 * time.Hour)}, nil
		case 6:
			return &RefreshResult[string]{Value: "equal", PrefetchTime: base, StaleTime: base, ExpiresAt: base.Add(2 * time.Hour)}, nil
		}
		return &RefreshResult[string]{Value: "short", ExpiresAt: base.Add(30 * time.Minute)}, nil
	}, enums.StaleValueBehaviorRefresh).WithClock(clock).WithTokenPolicy(enums.FailureModeStrict).WithPrefetchStrategy(inlinePrefetch{})
	controlRenewal(s, mono, 0)
	check := func(want string, n int) {
		t.Helper()
		if v, err := s.Get(); err != nil || v.Value != want || calls != n {
			t.Fatalf("got %v, err=%v, calls=%d (want %s at %d)", v, err, calls, want, n)
		}
	}
	check("old", 1)
	check("old", 2)
	check("old", 3)
	for i := 0; i < 10; i++ {
		check("old", 3)
	}
	mono.set(2*time.Second - time.Nanosecond)
	check("old", 3)
	mono.set(2 * time.Second)
	check("long", 4)
	check("long", 5)
	check("long", 5)
	mono.set(3 * time.Second)
	check("equal", 6)
}

func TestRetainedSuccessFailureIsolation(t *testing.T) {
	for _, mode := range []enums.FailureMode{enums.FailureModeStrict, enums.FailureModeLenient} {
		t.Run(string(mode), func(t *testing.T) {
			base := time.Unix(1700000000, 0)
			clock := NewMockClock(base)
			mono := &renewalClock{}
			calls := 0
			failure := sdkerrors.NewServerError("service_unavailable", "", 503, nil)
			s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
				calls++
				switch calls {
				case 1:
					return &RefreshResult[string]{Value: "old", PrefetchTime: base, StaleTime: base.Add(time.Second), ExpiresAt: base.Add(60 * time.Second)}, nil
				case 2, 4, 5:
					return &RefreshResult[string]{Value: "short", ExpiresAt: base.Add(30 * time.Second)}, nil
				case 6:
					return nil, sdkerrors.WithRetryMetadata(failure, internalretry.Parse(503, map[string][]string{"Retry-After": {"4"}}, clock.Now(), mono.now()))
				case 7:
					return renewalResult("rescued", clock.Now()), nil
				}
				return nil, failure
			}, enums.StaleValueBehaviorRefresh).WithClock(clock).WithTokenPolicy(mode).WithColdStartThrottlingRetry(true).WithPrefetchStrategy(inlinePrefetch{})
			controlRenewal(s, mono, 0)
			check := func(n int, fail bool) {
				t.Helper()
				v, err := s.Get()
				deny := fail && (mode == enums.FailureModeStrict || !clock.Now().Before(base.Add(60*time.Second)))
				if calls != n || deny != (err != nil) || deny != (v == nil) || (!deny && ((n < 7 && v.Value != "old") || (n == 7 && v.Value != "rescued"))) {
					t.Fatalf("at %v got %v err=%v calls=%d expected %d", mono.now(), v, err, calls, n)
				}
			}
			check(1, false)
			check(2, false)
			mono.set(time.Second)
			check(3, false) // prefetch failure
			clock.Advance(time.Second)
			check(3, true) // stale must not bypass a real failure
			mono.set(2 * time.Second)
			check(4, false)
			if s.consecutiveFailures != 0 || s.retained.count != 1 {
				t.Fatal("real failure did not interrupt the success streak")
			}
			mono.set(3 * time.Second)
			check(5, false)
			mono.set(5 * time.Second)
			check(6, true)
			if s.consecutiveFailures != 1 || s.retained.count != 0 {
				t.Fatal("retained success was counted as a failure")
			}
			clock.Advance(time.Minute)
			mono.set(9*time.Second - time.Nanosecond)
			check(6, true)
			mono.set(9 * time.Second)
			check(7, false)
		})
	}
}

func TestGenericExpiryPreservesCooldown(t *testing.T) {
	base := time.Unix(1700000000, 0)
	clock := NewMockClock(base)
	mono := &renewalClock{}
	calls := 0
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		calls++
		return nil, errors.New("ordinary failure")
	}, enums.StaleValueBehaviorRefresh).WithClock(clock)
	s.cachedResult = &RefreshResult[string]{Value: "old", StaleTime: base, ExpiresAt: base.Add(time.Second)}
	controlRenewal(s, mono, 0)
	if r, err := s.Get(); err != nil || r.Value != "old" || calls != 1 {
		t.Fatal("generic renewal", r, err, calls)
	}
	clock.Advance(time.Second)
	if _, err := s.Get(); err == nil || calls != 1 {
		t.Fatal("wall clock bypassed generic backoff", err, calls)
	}
	mono.set(time.Second)
	if _, err := s.Get(); err == nil || calls != 2 || s.consecutiveFailures != 2 {
		t.Fatal("lost generic failure sequence", err, calls)
	}
}

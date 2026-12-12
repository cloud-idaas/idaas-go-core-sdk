package cache

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
)

func recordTokenEvents(t *testing.T) func() []RefreshEventKind {
	t.Helper()
	var mu sync.Mutex
	var events []RefreshEventKind
	SetRefreshObserverHook(func(ev RefreshEvent) {
		if ev.Scope == t.Name() {
			mu.Lock()
			events = append(events, ev.Kind)
			mu.Unlock()
		}
	})
	t.Cleanup(func() { SetRefreshObserverHook(nil) })
	return func() []RefreshEventKind {
		mu.Lock()
		defer mu.Unlock()
		return append([]RefreshEventKind(nil), events...)
	}
}

func TestTokenPolicyDegradationRequiresFallback(t *testing.T) {
	for _, tc := range []struct {
		name         string
		mode         enums.FailureMode
		cold         bool
		offset       time.Duration
		expireOnFail bool
		wantFallback bool
	}{
		{"cold-strict", enums.FailureModeStrict, true, 0, false, false},
		{"cold-lenient", enums.FailureModeLenient, true, 0, false, false},
		{"waiting-strict", enums.FailureModeStrict, false, 20 * time.Second, false, false},
		{"waiting-lenient", enums.FailureModeLenient, false, 20 * time.Second, false, true},
		{"expiry-equality", enums.FailureModeLenient, false, 30 * time.Second, false, false},
		{"expired-lenient", enums.FailureModeLenient, false, 31 * time.Second, false, false},
		{"expires-during-refresh", enums.FailureModeLenient, false, 20 * time.Second, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := recordTokenEvents(t)
			start := time.Unix(1700000000, 0)
			clock := &parityClock{}
			clock.set(start.Add(tc.offset))
			failure := errors.New("synthetic refresh failure")
			s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
				if tc.expireOnFail {
					clock.set(start.Add(30 * time.Second))
				}
				return nil, failure
			}, enums.StaleValueBehaviorRefresh).WithClock(clock).WithTokenPolicy(tc.mode).WithScope(t.Name())
			if !tc.cold {
				s.cachedResult = &RefreshResult[string]{Value: "old", PrefetchTime: start.Add(10 * time.Second), StaleTime: start.Add(20 * time.Second), ExpiresAt: start.Add(30 * time.Second)}
			}
			value, err := s.Get()
			wantEvents := []RefreshEventKind{RefreshEventRefreshFailed}
			if tc.wantFallback {
				if err != nil || value == nil || value.Value != "old" {
					t.Fatalf("fallback = %v, %v", value, err)
				}
				wantEvents = append(wantEvents, RefreshEventDegradationEntered)
				// Concurrent reads in the retry backoff must not repeat the transition.
				var wg sync.WaitGroup
				for i := 0; i < 10; i++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						if v, e := s.Get(); e != nil || v == nil || v.Value != "old" {
							t.Errorf("backoff fallback = %v, %v", v, e)
						}
					}()
				}
				wg.Wait()
			} else if value != nil || !errors.Is(err, failure) {
				t.Fatalf("failed acquisition = %v, %v", value, err)
			}
			if got := events(); !reflect.DeepEqual(got, wantEvents) {
				t.Fatalf("events = %v, want %v", got, wantEvents)
			}
		})
	}
}

func TestTokenPolicyDegradationRecovery(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       enums.FailureMode
		invalidate bool
	}{
		{"strict", enums.FailureModeStrict, false},
		{"lenient", enums.FailureModeLenient, false},
		{"invalidated", enums.FailureModeLenient, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := recordTokenEvents(t)
			now := time.Unix(1700000000, 0)
			clock := &parityClock{}
			clock.set(now)
			var mu sync.Mutex
			recovered := false
			s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
				mu.Lock()
				defer mu.Unlock()
				if !recovered {
					return nil, errors.New("synthetic refresh failure")
				}
				return &RefreshResult[string]{Value: "new", PrefetchTime: now.Add(time.Hour), StaleTime: now.Add(2 * time.Hour), ExpiresAt: now.Add(3 * time.Hour)}, nil
			}, enums.StaleValueBehaviorRefresh).WithClock(clock).WithTokenPolicy(tc.mode).WithScope(t.Name())
			s.cachedResult = &RefreshResult[string]{Value: "old", StaleTime: now, ExpiresAt: now.Add(time.Minute)}
			_, _ = s.Get()
			s.monotonicNow = func() time.Duration { return s.retryAt }
			mu.Lock()
			recovered = true
			mu.Unlock()
			if tc.invalidate {
				s.Invalidate()
			}
			if value, err := s.Get(); err != nil || value == nil || value.Value != "new" {
				t.Fatalf("recovery = %v, %v", value, err)
			}
			want := []RefreshEventKind{RefreshEventRefreshFailed}
			if tc.mode == enums.FailureModeLenient {
				want = append(want, RefreshEventDegradationEntered)
				if !tc.invalidate {
					want = append(want, RefreshEventDegradationExited)
				}
			}
			want = append(want, RefreshEventRefreshed)
			if got := events(); !reflect.DeepEqual(got, want) {
				t.Fatalf("events = %v, want %v", got, want)
			}
		})
	}
}

func TestTokenPolicyPrefetchFailureWaitsForFallbackDelivery(t *testing.T) {
	for _, mode := range []enums.FailureMode{enums.FailureModeStrict, enums.FailureModeLenient} {
		t.Run(string(mode), func(t *testing.T) {
			events := recordTokenEvents(t)
			now := time.Unix(1700000000, 0)
			clock := &parityClock{}
			clock.set(now)
			release := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			t.Cleanup(unblock)
			s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
				<-release
				return nil, errors.New("synthetic prefetch failure")
			}, enums.StaleValueBehaviorRefresh).WithClock(clock).WithTokenPolicy(mode).WithScope(t.Name())
			s.cachedResult = &RefreshResult[string]{Value: "old", PrefetchTime: now, StaleTime: now.Add(time.Minute), ExpiresAt: now.Add(2 * time.Minute)}
			if value, err := s.Get(); err != nil || value == nil || value.Value != "old" {
				t.Fatalf("prefetch delivery = %v, %v", value, err)
			}
			s.mu.RLock()
			call := s.ongoingRefresh
			s.mu.RUnlock()
			if call == nil {
				t.Fatal("prefetch was not started")
			}
			unblock()
			select {
			case <-call.done:
			case <-time.After(time.Second):
				t.Fatal("prefetch did not complete")
			}
			if got := events(); !reflect.DeepEqual(got, []RefreshEventKind{RefreshEventRefreshFailed}) {
				t.Fatalf("failure before fallback emitted %v", got)
			}
			if value, err := s.Get(); err != nil || value == nil || value.Value != "old" {
				t.Fatalf("fallback delivery = %v, %v", value, err)
			}
			if got := events(); !reflect.DeepEqual(got, []RefreshEventKind{RefreshEventRefreshFailed, RefreshEventDegradationEntered}) {
				t.Fatalf("fallback events = %v", got)
			}
		})
	}
}

func TestTokenPolicyWaitTimeoutDegradation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mode  enums.FailureMode
		valid bool
	}{
		{"strict-valid", enums.FailureModeStrict, true},
		{"strict-expired", enums.FailureModeStrict, false},
		{"lenient-valid", enums.FailureModeLenient, true},
		{"lenient-expired", enums.FailureModeLenient, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := recordTokenEvents(t)
			now := time.Unix(1700000000, 0)
			clock := &parityClock{}
			clock.set(now)
			started := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			t.Cleanup(unblock)
			s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
				close(started)
				<-release
				return &RefreshResult[string]{Value: "new", PrefetchTime: now.Add(time.Hour), StaleTime: now.Add(2 * time.Hour), ExpiresAt: now.Add(3 * time.Hour)}, nil
			}, enums.StaleValueBehaviorRefresh).WithClock(clock).WithTokenPolicy(tc.mode).WithScope(t.Name())
			expiry := now
			if tc.valid {
				expiry = now.Add(time.Minute)
			}
			s.cachedResult = &RefreshResult[string]{Value: "old", StaleTime: now, ExpiresAt: expiry}
			s.refreshLockWait = time.Millisecond
			leader := make(chan error, 1)
			go func() {
				value, err := s.Get()
				if err == nil && (value == nil || value.Value != "new") {
					err = errors.New("leader did not receive refreshed credential")
				}
				leader <- err
			}()
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("shared refresh did not start")
			}
			value, err := s.Get()
			wantFallback := tc.valid && tc.mode == enums.FailureModeLenient
			var want []RefreshEventKind
			if wantFallback {
				if err != nil || value == nil || value.Value != "old" {
					t.Fatalf("timeout fallback = %v, %v", value, err)
				}
				want = append(want, RefreshEventDegradationEntered)
			} else if value != nil || err != ErrRefreshWaitTimeout {
				t.Fatalf("timeout without fallback = %v, %v", value, err)
			}
			if got := events(); !reflect.DeepEqual(got, want) {
				t.Fatalf("timeout events = %v, want %v", got, want)
			}
			unblock()
			select {
			case err := <-leader:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("shared refresh did not complete")
			}
			if wantFallback {
				want = append(want, RefreshEventDegradationExited)
			}
			want = append(want, RefreshEventRefreshed)
			if got := events(); !reflect.DeepEqual(got, want) {
				t.Fatalf("recovery events = %v, want %v", got, want)
			}
		})
	}
}

func TestGenericCacheRetainsFailureEvents(t *testing.T) {
	events := recordTokenEvents(t)
	var calls int
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		calls++
		if calls == 1 {
			return nil, errors.New("synthetic refresh failure")
		}
		return &RefreshResult[string]{Value: "new", ExpiresAt: time.Now().Add(time.Hour)}, nil
	}, enums.StaleValueBehaviorBlock).WithScope(t.Name())
	if value, err := s.Get(); value != nil || err == nil {
		t.Fatalf("initial failure = %v, %v", value, err)
	}
	s.monotonicNow = func() time.Duration { return s.retryAt }
	if value, err := s.Get(); err != nil || value == nil || value.Value != "new" {
		t.Fatalf("recovery = %v, %v", value, err)
	}
	want := []RefreshEventKind{RefreshEventRefreshFailed, RefreshEventDegradationEntered, RefreshEventDegradationExited, RefreshEventRefreshed}
	if got := events(); !reflect.DeepEqual(got, want) {
		t.Fatalf("generic events = %v, want %v", got, want)
	}
}

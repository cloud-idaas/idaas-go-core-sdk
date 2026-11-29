package cache

import (
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

func TestRefreshResultWithExpirationUsesEffectiveLifetime(t *testing.T) {
	received := time.Date(2026, 11, 28, 12, 0, 0, 500000000, time.UTC)
	for _, lifetime := range []time.Duration{200 * time.Millisecond, time.Minute, time.Hour} {
		t.Run(lifetime.String(), func(t *testing.T) {
			expiry := received.Add(lifetime)
			for i := 0; i < 100; i++ {
				result, err := NewRefreshResultWithExpiration("synthetic", received, expiry)
				if err != nil {
					t.Fatal(err)
				}
				if result.Value != "synthetic" || !result.ExpiresAt.Equal(expiry) {
					t.Fatal("value or hard deadline changed")
				}
				if !result.PrefetchTime.After(received) || !result.StaleTime.After(result.PrefetchTime) || !expiry.After(result.StaleTime) {
					t.Fatal("refresh windows must remain ordered within the effective lifetime")
				}
			}
		})
	}
}

func TestRefreshResultWithExpirationKeepsOriginalReceipt(t *testing.T) {
	received := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	previous := GetClock()
	clock := NewMockClock(received.Add(50 * time.Minute))
	SetClock(clock)
	t.Cleanup(func() { SetClock(previous) })
	expiry := received.Add(time.Hour)
	result, err := NewRefreshResultWithExpiration("synthetic", received, expiry)
	if err != nil || !result.ExpiresAt.Equal(expiry) || !result.ShouldPrefetch() {
		t.Fatal("cached token acquired a new lifetime or refresh window")
	}
	clock.Advance(11 * time.Minute)
	if !result.IsExpired() {
		t.Fatal("original deadline was extended")
	}
	result, err = NewRefreshResultWithExpiration("synthetic", time.Time{}, clock.Now().Add(time.Minute))
	if err != nil || !result.PrefetchTime.After(clock.Now()) {
		t.Fatal("zero receipt time did not use the injected clock")
	}
	for _, expiry := range []time.Time{time.Time{}, received, received.Add(-time.Second)} {
		_, err := NewRefreshResultWithExpiration("synthetic", received, expiry)
		if !sdkerrors.HasCode(err, constants.InvalidExpiresAt) {
			t.Fatal("nonpositive effective lifetime must be rejected")
		}
	}
}

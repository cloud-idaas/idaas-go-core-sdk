//go:build integration

package integration

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

// TestLiveNaturalFailureAcrossExpiry uses the server's unchanged token lifetime
// and the real cache clock. Run each mode in a separate process: factory state is
// process-global. Faults replace only test request authentication; the real IDaaS
// endpoint still supplies every success and rejection response.
func TestLiveNaturalFailureAcrossExpiry(t *testing.T) {
	skipIfIntegrationDisabled(t)
	mode := enums.FailureMode(os.Getenv("IDAAS_IT_NATURAL_FAILURE"))
	if mode != enums.FailureModeStrict && mode != enums.FailureModeLenient {
		t.Skip("set IDAAS_IT_NATURAL_FAILURE to STRICT or LENIENT for a natural-time live run")
	}
	cfg := loadConfig(t, "client_secret_basic")
	ensureCredentials(t, cfg)
	cfg.FailureMode, cfg.StaleValueBehavior = mode, ""
	factory.Reset()
	t.Cleanup(factory.Reset)
	client := &liveFaultClient{HttpClient: newHttpClientFromConfig(cfg)}
	factory.GetInstance().WithHttpClient(client) //nolint:staticcheck // Public transport injection is exposed on the instance.
	if factory.InitWithConfig(cfg) != nil {
		t.Fatal("live natural-failure initialization failed; raw error withheld")
	}
	p, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal("initialized provider unavailable")
	}
	initial, err := p.GetCredential()
	first, ok := initial.(*credential.IDaaSTokenResponse)
	if err != nil || !ok {
		t.Fatal("initial live token unavailable")
	}
	expiry := first.ExpirationTime()
	if ttl := time.Until(expiry); ttl < time.Minute || ttl > 25*time.Minute {
		t.Fatal("live TTL is outside the natural-time test budget")
	}
	client.fault(true, nil, nil)
	t.Logf("NATURAL_STAGE=initial mode=%s remaining_seconds=%d", mode, int(time.Until(expiry).Seconds()))
	ctx, cancel := context.WithDeadline(context.Background(), expiry.Add(90*time.Second))
	defer cancel()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	observedPolicy := false
	for time.Now().Before(expiry.Add(2 * time.Second)) {
		select {
		case <-ctx.Done():
			t.Fatal("natural expiry wait exceeded its budget")
		case <-tick.C:
		}
		got, getErr := p.GetCredentialWithContext(ctx)
		now := time.Now()
		if got != nil {
			response, valid := got.(*credential.IDaaSTokenResponse)
			if !valid || !now.Before(response.ExpirationTime()) || got.GetAccessToken() != first.GetAccessToken() {
				t.Fatal("faulted provider delivered an expired or unexpected token")
			}
		}
		if now.Before(expiry) && now.After(expiry.Add(-20*time.Second)) {
			if mode == enums.FailureModeStrict {
				var oauth *sdkerrors.OAuth2Error
				isRejection := errors.As(getErr, &oauth) && oauth.HTTPStatus >= 400 && oauth.HTTPStatus < 500
				if got != nil || (!isRejection && !errors.Is(getErr, cache.ErrRefreshInBackoff)) {
					t.Fatal("STRICT did not return OAuth rejection or the documented failure backoff")
				}
			} else if got == nil || getErr != nil {
				t.Fatal("LENIENT failed to retain a still-valid token")
			}
			if !observedPolicy {
				observedPolicy = true
				t.Log("NATURAL_STAGE=valid_old_token_policy_verified")
			}
		}
	}
	if !observedPolicy || client.rejectionCount() == 0 {
		t.Fatal("did not observe a real failed refresh before expiry")
	}
	got, err := p.GetCredentialWithContext(ctx)
	var oauth *sdkerrors.OAuth2Error
	isRejection := errors.As(err, &oauth) && oauth.HTTPStatus >= 400 && oauth.HTTPStatus < 500
	if got != nil || (!isRejection && !errors.Is(err, cache.ErrRefreshInBackoff)) {
		t.Fatal("hard expiry delivered a credential or lost the failure classification")
	}
	// Start the burst immediately after a real rejection, so it cannot straddle
	// the end of a previous ten-second backoff window.
	for !isRejection {
		select {
		case <-ctx.Done():
			t.Fatal("real rejection was not observed again after natural expiry")
		case <-tick.C:
		}
		got, err = p.GetCredentialWithContext(ctx)
		isRejection = errors.As(err, &oauth) && oauth.HTTPStatus >= 400 && oauth.HTTPStatus < 500
		if got != nil || (!isRejection && !errors.Is(err, cache.ErrRefreshInBackoff)) {
			t.Fatal("expired provider returned an unexpected result during backoff")
		}
	}
	// Immediate callers must reuse the failure backoff, not create a storm.
	requests := client.count()
	for i := 0; i < 16; i++ {
		if value, e := p.GetCredentialWithContext(ctx); value != nil || e == nil {
			t.Fatal("expired token escaped during failure backoff")
		}
	}
	if client.count() != requests {
		t.Fatal("immediate expired callers bypassed failure backoff")
	}
	t.Logf("NATURAL_STAGE=crossed_hard_expiry requests=%d", requests)
	client.fault(false, nil, nil)
	for {
		select {
		case <-ctx.Done():
			t.Fatal("same provider did not recover within the natural-time budget")
		case <-tick.C:
		}
		value, e := p.GetCredentialWithContext(ctx)
		if e != nil {
			continue
		}
		response, valid := value.(*credential.IDaaSTokenResponse)
		if !valid || !time.Now().Before(response.ExpirationTime()) || value.GetAccessToken() == first.GetAccessToken() {
			t.Fatal("recovery delivered an invalid or original token")
		}
		again, e := factory.GetIDaaSCredentialProvider()
		if e != nil || again != p {
			t.Fatal("recovery replaced the original provider")
		}
		t.Logf("NATURAL_STAGE=recovered_same_provider requests=%d", client.count())
		return
	}
}

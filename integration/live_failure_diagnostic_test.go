//go:build integration

package integration

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

// Opt-in diagnostic preserves types and codes, never upstream error text.
func TestLiveFailureBackoffErrorMetadata(t *testing.T) {
	if os.Getenv("IDAAS_IT_FAILURE_DIAGNOSTIC") != "on" {
		t.Skip("explicit live failure diagnostic required")
	}
	_, client, p, first, clock := initLiveFaultFactory(t, enums.FailureModeStrict)
	client.fault(true, nil, nil)
	clock.set(first.ExpirationTime().Add(-10 * time.Second))
	for i := 0; i < 5; i++ {
		got, err := p.GetCredential()
		var oauth *sdkerrors.OAuth2Error
		code, status := "", 0
		if errors.As(err, &oauth) {
			code, status = oauth.OAuthCode, oauth.HTTPStatus
		}
		t.Logf("DIAGNOSTIC sample=%d value_present=%t error_type=%T oauth_code=%s http_status=%d requests=%d", i, got != nil, err, code, status, client.count())
		if got != nil || err == nil {
			t.Fatal("STRICT delivered a token during refresh failure")
		}
		time.Sleep(time.Second)
	}
}

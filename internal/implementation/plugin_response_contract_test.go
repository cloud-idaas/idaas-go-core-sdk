package implementation

import (
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

type wrappedPluginResponse struct{ *credential.IDaaSTokenResponse }

func TestPluginNormalizationRequiresStandardResponse(t *testing.T) {
	now := time.Now()
	deadline := now.Add(time.Minute).Unix()
	wrapped := &wrappedPluginResponse{&credential.IDaaSTokenResponse{
		AccessToken: "synthetic", TokenType: "Bearer", ExpiresIn: 60, ExpiresAt: &deadline,
	}}
	if got, err := normalizeCredential(wrapped, now); got != nil || !sdkerrors.HasCode(err, constants.InvalidTokenResponse) {
		t.Fatalf("opaque wrapper must be rejected at the response boundary: %v", err)
	}
	got, err := normalizeCredential(wrapped.IDaaSTokenResponse, now)
	if err != nil || got.GetExpiresAt() != deadline {
		t.Fatalf("explicitly unwrapped response must remain valid: %v", err)
	}
}

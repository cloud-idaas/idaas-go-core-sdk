package errors

import (
	"strings"
	"testing"
)

func TestReviewRedactQuotedCredentialAssignments(t *testing.T) {
	for _, value := range []string{
		`{"client_secret":"synthetic secret value"}`,
		`{"nested":{"actor_token":"synthetic secret value"}}`,
		`failed: subject_token='synthetic secret value'`,
		`{"clientSecret":"synthetic secret value"}`,
		`{"private_key":"synthetic secret value"}`,
		`{"Authorization":"Bearer synthetic secret value"}`,
		`{"client_assertion":"synthetic secret value\"tail"}`,
	} {
		redacted := RedactDescription(value)
		if strings.Contains(redacted, "synthetic") || !strings.Contains(redacted, "***") {
			t.Fatal("quoted credential was not masked")
		}
	}
}

func TestReviewOAuthServerSummaryPreservesStructuredCode(t *testing.T) {
	const secret = "synthetic secret in untrusted code"
	inner := NewOAuth2Error(503, secret, secret, secret, nil)
	err := NewServerError(secret, "OAuth2 server error", 503, inner)
	if strings.Contains(err.Error(), secret) {
		t.Fatal("untrusted code reached the error summary")
	}
	if err.ErrorCode() != secret || inner.ErrorCode() != secret || inner.FullDescription() != secret {
		t.Fatal("explicit diagnostic contract changed")
	}
	for _, code := range []string{"temporarily_unavailable", "Throttling.User", "UnauthorizedOperation"} {
		known := NewOAuth2Error(503, code, secret, "", nil)
		if !strings.Contains(NewServerError(known.OAuthCode, "OAuth2 server error", 503, known).Error(), known.OAuthCode) {
			t.Fatalf("bounded protocol code %q was lost", code)
		}
	}
}

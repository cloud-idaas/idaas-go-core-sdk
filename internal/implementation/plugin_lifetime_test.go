package implementation

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
)

func TestPluginLifetimeCannotMovePastInvocationStart(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	startedAt := now.Add(-5 * time.Second)
	for _, normalized := range []bool{false, true} {
		for _, ttl := range []int64{2, 60} {
			source := &credential.IDaaSTokenResponse{AccessToken: "synthetic", TokenType: "bearer", ExpiresIn: ttl, ReceivedAt: now}
			if normalized {
				if err := source.Normalize(now, now); err != nil {
					t.Fatal(err)
				}
			}
			originalExpiry := source.GetExpiresAt()
			result, err := normalizeCredential(source, startedAt)
			if ttl == 2 {
				if err == nil {
					t.Fatalf("expired invocation accepted (normalized=%v)", normalized)
				}
			} else if err != nil || result.GetExpiresAt() != startedAt.Add(time.Minute).Unix() {
				t.Fatalf("invocation deadline lost (normalized=%v): %v, %v", normalized, result, err)
			}
			if source.GetExpiresAt() != originalExpiry || !source.ReceivedAt.Equal(now) {
				t.Fatal("plugin-owned response was mutated")
			}
		}
	}
}

func TestPluginJSONAndEarlierDeadline(t *testing.T) {
	startedAt := time.Now().Add(-5 * time.Second)
	var decoded credential.IDaaSTokenResponse
	if err := json.Unmarshal([]byte(`{"access_token":"synthetic","token_type":"Bearer","expires_in":2}`), &decoded); err != nil {
		t.Fatal(err)
	}
	if _, err := normalizeCredential(&decoded, startedAt); err == nil {
		t.Fatal("JSON reception time renewed an expired invocation")
	}
	deadline := time.Now().Add(20 * time.Second).Unix()
	decoded.ExpiresIn, decoded.ExpiresAt = 60, &deadline
	result, err := normalizeCredential(&decoded, startedAt)
	if err != nil || result.GetExpiresAt() != deadline {
		t.Fatalf("earlier absolute deadline lost: %v, %v", result, err)
	}
	// Non-plugin HTTP results retain their independently normalized request time.
	if _, err := normalizeCredential(result, time.Time{}); err != nil {
		t.Fatal(err)
	}
}

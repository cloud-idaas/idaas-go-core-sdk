package credential

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestTokenResponseFormattingDoesNotExposeCredentials(t *testing.T) {
	r := IDaaSTokenResponse{AccessToken: "synthetic-access-opaque", RefreshToken: "synthetic-refresh-opaque", IdToken: "synthetic-id-opaque", TokenType: "Bearer"}
	for _, value := range []interface{}{r, &r} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			out := fmt.Sprintf(format, value)
			for _, secret := range []string{r.AccessToken, r.RefreshToken, r.IdToken} {
				if strings.Contains(out, secret) {
					t.Errorf("credential leaked with format %s", format)
				}
			}
		}
	}
}

func TestTokenResponseClonePreservesDeadlineAndOwnership(t *testing.T) {
	var empty *IDaaSTokenResponse
	if empty.Clone() != nil {
		t.Fatal("nil response did not stay nil")
	}
	plain := &IDaaSTokenResponse{AccessToken: "synthetic"}
	if clone := plain.Clone(); clone == plain || clone.ExpiresAt != nil {
		t.Fatal("plain response was not copied")
	}
	now := time.Now().Truncate(time.Second)
	source := &IDaaSTokenResponse{AccessToken: "synthetic", TokenType: "Bearer", ExpiresIn: 3600, RefreshToken: "synthetic-refresh", IdToken: "synthetic-id", Scope: "a|read", ReceivedAt: now}
	if err := source.Normalize(now, now); err != nil {
		t.Fatal(err)
	}
	clone := source.Clone()
	if clone.ExpiresAt == source.ExpiresAt || clone.ExpirationTime() != source.ExpirationTime() || clone.RefreshToken != source.RefreshToken || clone.IdToken != source.IdToken || clone.Scope != source.Scope {
		t.Fatal("clone lost data or shared its deadline")
	}
	if err := clone.Normalize(now.Add(time.Hour), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if clone.ExpirationTime() != source.ExpirationTime() {
		t.Fatal("clone renewed an already normalized lifetime")
	}
	*clone.ExpiresAt = 1
	if source.ExpirationTime().Unix() == 1 {
		t.Fatal("clone mutation changed the original deadline")
	}
}

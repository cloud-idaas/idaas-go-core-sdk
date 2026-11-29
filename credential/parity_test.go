package credential

import (
	"encoding/json"
	"math"
	"testing"
	"time"
)

func TestParityTokenJSONValidation(t *testing.T) {
	for _, body := range []string{
		`{"access_token":"x","token_type":"Bearer"}`, `{"access_token":"x","token_type":"Bearer","expires_in":null}`,
		`{"access_token":"x","token_type":"Bearer","expires_in":0}`, `{"access_token":"x","token_type":"Bearer","expires_in":-1}`,
		`{"access_token":"x","token_type":"Bearer","expires_in":1.5}`, `{"access_token":"x","token_type":"Bearer","expires_in":"60"}`,
		`{"access_token":"x","token_type":"Bearer","expires_in":9223372036854775808}`, `{"access_token":"x","token_type":"Bearer","expires_in":NaN}`,
		`{"access_token":" ","token_type":"Bearer","expires_in":60}`, `{"access_token":"x","expires_in":60}`,
		`{"access_token":"x","token_type":"DPoP","expires_in":60}`, `{"access_token":"x","token_type":"Bearer","expires_in":60,"expires_at":null}`,
		`{"access_token":"x","token_type":"Bearer","expires_in":60,"expires_at":0}`, `{"access_token":"x","token_type":"Bearer","expires_in":60,"expires_at":"100"}`,
		`{"access_token":"x","token_type":"Bearer","expires_in":60,"expires_at":1.2}`, `null`,
	} {
		t.Run(body, func(t *testing.T) {
			var r IDaaSTokenResponse
			err := json.Unmarshal([]byte(body), &r)
			if err == nil {
				err = r.Normalize(time.Now(), time.Now())
			}
			if err == nil {
				t.Fatal("invalid token accepted")
			}
		})
	}
}
func TestParityTokenDeadlineAndRoundTrip(t *testing.T) {
	start := time.Unix(1700000000, 300000000)
	received := start.Add(2500 * time.Millisecond)
	for _, tt := range []struct {
		name     string
		absolute *int64
		want     int64
	}{
		{"relative", nil, 1700000060}, {"earlier", int64ptr(1700000030), 1700000030}, {"later", int64ptr(1700001000), 1700000060},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := IDaaSTokenResponse{AccessToken: "token", TokenType: "bEaReR", ExpiresIn: 60, ExpiresAt: tt.absolute, IssuedTokenType: "issued", Scope: "scope", RefreshToken: "refresh", IdToken: "id"}
			if err := r.Normalize(start, received); err != nil {
				t.Fatal(err)
			}
			if r.GetExpiresAt() != tt.want || r.TokenType != "Bearer" || r.ExpiresIn != 60 || !r.ReceivedAt.Equal(received) {
				t.Fatalf("wrong normalized result: %#v", r)
			}
			if err := r.Normalize(received.Add(time.Second), received.Add(time.Second)); err != nil || r.GetExpiresAt() != tt.want {
				t.Fatal("normalization extended deadline", err)
			}
			if err := r.Normalize(start, time.Unix(tt.want, 0)); err == nil {
				t.Fatal("equal deadline accepted")
			}
			b, e := json.Marshal(&r)
			if e != nil {
				t.Fatal(e)
			}
			var snapshot IDaaSTokenResponse
			if e = json.Unmarshal(b, &snapshot); e != nil {
				t.Fatal(e)
			}
			if snapshot.IssuedTokenType != "issued" || snapshot.IdToken != "id" || snapshot.GetExpiresAt() != tt.want {
				t.Fatal("lost response fields")
			}
		})
	}
	if (*IDaaSTokenResponse)(nil).Normalize(start, received) == nil {
		t.Fatal("nil accepted")
	}
	r := IDaaSTokenResponse{AccessToken: "x", TokenType: "Bearer", ExpiresIn: 1}
	if r.Normalize(start, received) == nil {
		t.Fatal("expired in transit accepted")
	}
	r = IDaaSTokenResponse{AccessToken: "x", TokenType: "Bearer", ExpiresIn: math.MaxInt64}
	if err := r.Normalize(start, received); err != nil {
		t.Fatal(err)
	}
	if !r.ExpirationTime().After(received) {
		t.Fatal("TTL overflow")
	}
	r = IDaaSTokenResponse{AccessToken: "x", TokenType: "Bearer", ExpiresIn: 60, ReceivedAt: time.Now()}
	if r.GetExpiresAt() != 0 || r.GetIssuedTokenType() != "" || r.WillSoonExpire(0) {
		t.Fatal("legacy response regression")
	}
	if err := json.Unmarshal([]byte(`{"access_token":"new","token_type":"Bearer","expires_in":60}`), &r); err != nil || r.ExpiresAt != nil {
		t.Fatal("reused response kept stale fields")
	}
}
func int64ptr(v int64) *int64 { return &v }

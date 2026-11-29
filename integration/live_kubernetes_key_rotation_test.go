//go:build integration && localk8s

package integration

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	"github.com/golang-jwt/jwt/v4"
)

// The coordinator changes the signer of a dedicated, loopback-only API server.
// Tokens must come from its TokenRequest API. IDaaS uses a dedicated static JWKS
// binding: this test does not claim dynamic JWKS fetching or network recovery.
func TestLiveKubernetesSigningKeyRotation(t *testing.T) {
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_K8S_KEY_ROTATION") != "on" {
		t.Skip("requires an isolated API server and real IDaaS trust coordinator")
	}
	dir := os.Getenv("IDAAS_IT_K8S_KEY_ROTATION_DIR")
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatal("protected key rotation control directory required")
	}
	cfg, err := config.NewConfigReader().LoadFromFile(filepath.Join(dir, "client.json"))
	if err != nil || cfg.AuthnConfiguration == nil || cfg.FailureMode != enums.FailureModeStrict ||
		cfg.AuthnConfiguration.AuthnMethod != enums.TokenAuthnMethodOidc ||
		cfg.AuthnConfiguration.ClientDeployEnvironment != enums.ClientDeployEnvironmentKubernetes {
		t.Fatal("dedicated strict Kubernetes OIDC configuration required")
	}
	u, err := url.Parse(cfg.TokenEndpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" ||
		u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || cfg.AllowInsecureEndpoint ||
		(cfg.HttpConfiguration != nil && cfg.HttpConfiguration.UnsafeIgnoreSSLCert) {
		t.Fatal("real remote IDaaS HTTPS endpoint with certificate verification required")
	}
	var expected struct{ Issuer, Audience, Subject string }
	proof, err := os.ReadFile(filepath.Join(dir, "source-proof.json"))
	if err != nil || json.Unmarshal(proof, &expected) != nil || expected.Issuer == "" || expected.Audience == "" || expected.Subject == "" {
		t.Fatal("independent source claim contract required")
	}
	verifySource := func(name, publicKey string) (string, string) {
		t.Helper()
		data, readErr := os.ReadFile(filepath.Join(dir, name))
		pem, keyErr := os.ReadFile(filepath.Join(dir, publicKey))
		if readErr != nil || keyErr != nil {
			t.Fatal("protected API-server token or public key unavailable")
		}
		key, keyErr := jwt.ParseRSAPublicKeyFromPEM(pem)
		if keyErr != nil {
			t.Fatal("source verification public key invalid")
		}
		claims := &jwt.RegisteredClaims{}
		token, parseErr := jwt.ParseWithClaims(string(data), claims, func(*jwt.Token) (interface{}, error) {
			return key, nil
		}, jwt.WithValidMethods([]string{"RS256"}))
		if parseErr != nil || token == nil || !token.Valid || claims.ExpiresAt == nil ||
			!claims.VerifyIssuer(expected.Issuer, true) || !claims.VerifyAudience(expected.Audience, true) || claims.Subject != expected.Subject {
			t.Fatal("API-server token failed independent signature or claim verification")
		}
		kid, valid := token.Header["kid"].(string)
		if !valid || kid == "" {
			t.Fatal("API-server token must identify its signing key")
		}
		return string(data), kid
	}
	replace := func(name string) {
		t.Helper()
		data, readErr := os.ReadFile(filepath.Join(dir, name))
		next := cfg.AuthnConfiguration.OidcTokenFilePath + ".next"
		if readErr != nil || os.WriteFile(next, data, 0o600) != nil || os.Rename(next, cfg.AuthnConfiguration.OidcTokenFilePath) != nil {
			t.Fatal("cannot atomically replace the dedicated SA assertion")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	wait := func(name string) {
		t.Helper()
		deadline := time.NewTimer(3 * time.Minute)
		defer deadline.Stop()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			if _, readErr := os.Stat(filepath.Join(dir, name)); readErr == nil {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatal("key rotation context expired")
			case <-deadline.C:
				t.Fatal("key rotation coordinator deadline exceeded")
			case <-ticker.C:
			}
		}
	}
	a, kidA := verifySource("a.jwt", "key-a.pub.pem")
	replace("a.jwt")
	observer, err := initLiveKubernetes(t, cfg)
	if err != nil {
		t.Fatal("real IDaaS initial A-key authentication failed; diagnostics withheld")
	}
	p := requireLiveKubernetesProvider(t)
	initial := liveKubernetesCredential(t, p, cfg.Scope)
	cached := liveKubernetesCredential(t, p, cfg.Scope)
	requests, accepted, hash := observer.snapshot()
	if requests != 1 || accepted != 1 || hash != sha256.Sum256([]byte(a)) || cached.GetAccessToken() != initial.GetAccessToken() {
		t.Fatal("initial A-key source or successful cache contract failed")
	}
	invalidator, ok := p.(interface{ Invalidate() })
	if !ok {
		t.Fatal("provider does not expose cache invalidation")
	}
	if err := writeCoordinationStage(dir, "initial.ready"); err != nil {
		t.Fatal("could not signal initial A-key authentication")
	}
	t.Log("K8S_KEY_STAGE=a_authenticated")
	wait("overlap.ready")
	b, kidB := verifySource("b.jwt", "key-b.pub.pem")
	if kidB == kidA || a == b {
		t.Fatal("API server did not change its actual signing key")
	}
	replace("b.jwt")
	invalidator.Invalidate()
	rotated := liveKubernetesCredential(t, p, cfg.Scope)
	_, _, hash = observer.snapshot()
	if hash != sha256.Sum256([]byte(b)) || rotated.GetAccessToken() == initial.GetAccessToken() {
		t.Fatal("same provider did not authenticate the new B-key assertion")
	}
	if err := writeCoordinationStage(dir, "new.ready"); err != nil {
		t.Fatal("could not signal new B-key authentication")
	}
	t.Log("K8S_KEY_STAGE=b_authenticated")
	wait("retired.ready")
	// A is still cryptographically valid and unexpired; rejection must be caused
	// by removal from this dedicated IDaaS trust, not expiry or a damaged token.
	verifySource("a.jwt", "key-a.pub.pem")
	replace("a.jwt")
	invalidator.Invalidate()
	value, rejection := p.GetCredentialWithContext(ctx)
	var oauth *sdkerrors.OAuth2Error
	if value != nil || !errors.As(rejection, &oauth) || oauth.HTTPStatus != 400 || oauth.OAuthCode != "invalid_client_assertion" {
		t.Fatal("retired A-key assertion did not receive the exact real OAuth rejection")
	}
	t.Log("K8S_KEY_STAGE=retired_a_rejected")
	b2, kidB2 := verifySource("b-fresh.jwt", "key-b.pub.pem")
	if kidB2 != kidB || b2 == b {
		t.Fatal("fresh API-server assertion did not retain the new B signer")
	}
	replace("b-fresh.jwt")
	invalidator.Invalidate()
	recovered := liveKubernetesCredential(t, p, cfg.Scope)
	again, err := factory.GetIDaaSCredentialProvider()
	_, _, hash = observer.snapshot()
	if err != nil || again != p || hash != sha256.Sum256([]byte(b2)) {
		t.Fatal("same provider failed to recover using the fresh B-key source")
	}
	if remaining := time.Until(recovered.ExpirationTime()); remaining < time.Minute || remaining > 6*time.Minute {
		t.Fatal("real credential lifetime is outside the natural test budget")
	}
	t.Log("K8S_KEY_STAGE=same_provider_recovered_with_b")
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	refreshed, progress := false, time.Now()
	for {
		current := liveKubernetesCredential(t, p, cfg.Scope)
		if current.GetAccessToken() != recovered.GetAccessToken() && !refreshed {
			if !time.Now().Before(recovered.ExpirationTime()) {
				t.Fatal("B-key natural refresh happened only after original expiry")
			}
			refreshed = true
			t.Log("K8S_KEY_STAGE=b_naturally_refreshed")
		}
		if !time.Now().Before(recovered.ExpirationTime().Add(2 * time.Second)) {
			requests, accepted, finalHash := observer.snapshot()
			if !refreshed || requests < 5 || accepted < 4 || finalHash != sha256.Sum256([]byte(b2)) {
				t.Fatal("B-key provider did not survive a complete natural credential lifetime")
			}
			t.Logf("K8S_KEY_STAGE=crossed_original_b_credential_expiry requests=%d accepted=%d", requests, accepted)
			return
		}
		if time.Since(progress) >= 30*time.Second {
			t.Log("K8S_KEY_PROGRESS=waiting_for_natural_expiry")
			progress = time.Now()
		}
		select {
		case <-ctx.Done():
			t.Fatal("natural B-key renewal exceeded the test deadline")
		case <-ticker.C:
		}
	}
}

//go:build integration

package integration

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

// A management coordinator registers dedicated URI/discovery trust sources and
// verifies their fetched public keys. The SDK only supplies a fresh assertion;
// fetching or caching remote JWKS is a server responsibility.
func TestLiveDynamicJWKSOIDCAuthentication(t *testing.T) {
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_DYNAMIC_JWKS") != "on" {
		t.Skip("requires dedicated dynamic JWKS trust and a fresh real signed assertion")
	}
	dir := os.Getenv("IDAAS_IT_DYNAMIC_JWKS_DIR")
	for _, mode := range []string{"uri", "issuer"} {
		t.Run(mode, func(t *testing.T) {
			cfg, err := config.NewConfigReader().LoadFromFile(filepath.Join(dir, mode+".json"))
			if err != nil || cfg.AuthnConfiguration == nil || cfg.AuthnConfiguration.AuthnMethod != enums.TokenAuthnMethodOidc || cfg.FailureMode != enums.FailureModeStrict {
				t.Fatal("dedicated strict OIDC configuration required")
			}
			factory.Reset()
			t.Cleanup(factory.Reset)
			observer := &liveRequestObserver{HttpClient: newHttpClientFromConfig(cfg), validUA: true}
			t.Cleanup(observer.CloseIdleConnections)
			factory.GetInstance().WithHttpClient(observer) //nolint:staticcheck // Observe the production transport via the public factory.
			if factory.InitWithConfig(cfg) != nil {
				t.Fatal("dynamic JWKS authentication failed; raw diagnostics withheld")
			}
			p, err := factory.GetIDaaSCredentialProvider()
			if err != nil {
				t.Fatal("OIDC factory provider unavailable")
			}
			first, err := p.GetCredential()
			initial, ok := first.(*credential.IDaaSTokenResponse)
			if err != nil || !ok || initial.GetAccessToken() == "" || !time.Now().Before(initial.ExpirationTime()) || !grantedScopeMatches(cfg.Scope, initial.GetScope()) {
				t.Fatal("dynamic JWKS did not issue a valid scoped credential")
			}
			second, err := p.GetCredential()
			observer.mu.Lock()
			requests, validUA := observer.requests, observer.validUA
			observer.mu.Unlock()
			if err != nil || second == nil || second.GetAccessToken() != first.GetAccessToken() || requests != 1 || !validUA {
				t.Fatal("dynamic JWKS credential cache or UA contract failed")
			}
			t.Log("DYNAMIC_JWKS_STAGE=" + mode + "_real_authentication_and_cache")
			// A signature-only negative variant uses the exact same source claims.
			original, err := os.ReadFile(cfg.AuthnConfiguration.OidcTokenFilePath)
			parts := strings.Split(strings.TrimSpace(string(original)), ".")
			if err != nil || len(parts) != 3 || parts[2] == "" {
				t.Fatal("fresh signed assertion unavailable")
			}
			replacement := "A"
			if strings.HasPrefix(parts[2], replacement) {
				replacement = "B"
			}
			parts[2] = replacement + parts[2][1:]
			bad := filepath.Join(t.TempDir(), "tampered.jwt")
			if os.WriteFile(bad, []byte(strings.Join(parts, ".")), 0o600) != nil {
				t.Fatal("cannot prepare signature-only variant")
			}
			factory.Reset()
			cfg = cfg.Clone()
			cfg.AuthnConfiguration.OidcTokenFilePath = bad
			err = factory.InitWithConfig(cfg)
			var oauth *sdkerrors.OAuth2Error
			if !errors.As(err, &oauth) || oauth.HTTPStatus != 400 || oauth.OAuthCode != "invalid_client_assertion" {
				t.Fatal("signature-only variant did not receive the exact real assertion rejection")
			}
			t.Log("DYNAMIC_JWKS_STAGE=" + mode + "_tampered_signature_rejected")
		})
	}
}

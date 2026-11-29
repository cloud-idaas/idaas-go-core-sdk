//go:build integration

package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

// The coordinator independently validates the real source JWTs and prepares a
// self-signed JWT whose key is absent from the server-managed dynamic JWKS. It
// reads management refresh timestamps between the two negative requests.
func TestLiveDynamicJWKSUnknownKeyRecovery(t *testing.T) {
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_DYNAMIC_RECOVERY") != "on" {
		t.Skip("requires fresh assertions and a dedicated management coordinator")
	}
	dir := os.Getenv("IDAAS_IT_DYNAMIC_RECOVERY_DIR")
	for _, mode := range []string{"uri", "issuer"} {
		t.Run(mode, func(t *testing.T) {
			cfg, err := config.NewConfigReader().LoadFromFile(filepath.Join(dir, mode+".json"))
			if err != nil || cfg.AuthnConfiguration == nil || cfg.FailureMode != enums.FailureModeStrict {
				t.Fatal("dedicated strict OIDC configuration required")
			}
			factory.Reset()
			t.Cleanup(factory.Reset)
			observer := &liveRequestObserver{HttpClient: newHttpClientFromConfig(cfg), validUA: true}
			t.Cleanup(observer.CloseIdleConnections)
			factory.GetInstance().WithHttpClient(observer) //nolint:staticcheck // Observe the production public factory path.
			if factory.InitWithConfig(cfg) != nil {
				t.Fatal("initial dynamic JWKS authentication failed; raw diagnostics withheld")
			}
			p, err := factory.GetIDaaSCredentialProvider()
			if err != nil {
				t.Fatal("initialized provider unavailable")
			}
			invalidator, ok := p.(interface{ Invalidate() })
			if !ok {
				t.Fatal("provider cannot invalidate cached credentials")
			}
			initial, err := p.GetCredential()
			if err != nil || initial == nil || initial.GetAccessToken() == "" {
				t.Fatal("initial credential unavailable")
			}
			replaceSource := func(name string) {
				t.Helper()
				data, e := os.ReadFile(filepath.Join(dir, name))
				if e != nil || len(data) == 0 {
					t.Fatal("source assertion fixture unavailable")
				}
				next := cfg.AuthnConfiguration.OidcTokenFilePath + ".next"
				if os.WriteFile(next, data, 0o600) != nil || os.Rename(next, cfg.AuthnConfiguration.OidcTokenFilePath) != nil {
					t.Fatal("cannot atomically replace dedicated assertion")
				}
				invalidator.Invalidate()
			}
			for _, attempt := range []string{"first", "cooldown"} {
				replaceSource("unknown.jwt")
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				value, e := p.GetCredentialWithContext(ctx)
				cancel()
				var oauth *sdkerrors.OAuth2Error
				if value != nil || !errors.As(e, &oauth) || oauth.HTTPStatus != 400 || oauth.OAuthCode != "invalid_client_assertion" {
					t.Fatal("untrusted key did not receive exact real assertion rejection")
				}
				if err := writeCoordinationStage(dir, mode+"-"+attempt+".rejected.ready"); err != nil {
					t.Fatal("could not signal rejected assertion")
				}
				t.Log("JWKS_RECOVERY_STAGE=" + mode + "_" + attempt + "_rejected")
				// The coordinator takes a read-only timestamp snapshot before the
				// next request. A missing acknowledgement fails the test.
				ack := filepath.Join(dir, mode+"-"+attempt+".checked")
				deadline := time.Now().Add(30 * time.Second)
				for {
					if _, e := os.Stat(ack); e == nil {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("management observation acknowledgement timed out")
					}
					time.Sleep(100 * time.Millisecond)
				}
			}
			replaceSource("recovery.jwt")
			value, err := p.GetCredential()
			response, ok := value.(*credential.IDaaSTokenResponse)
			if err != nil || !ok || response.GetAccessToken() == "" || response.GetAccessToken() == initial.GetAccessToken() || !time.Now().Before(response.ExpirationTime()) || !grantedScopeMatches(cfg.Scope, response.GetScope()) {
				t.Fatal("same provider did not authenticate the restored current source")
			}
			again, err := factory.GetIDaaSCredentialProvider()
			cached, cacheErr := p.GetCredential()
			observer.mu.Lock()
			requests, validUA := observer.requests, observer.validUA
			observer.mu.Unlock()
			if err != nil || again != p || cacheErr != nil || cached == nil || cached.GetAccessToken() != response.GetAccessToken() || requests != 4 || !validUA {
				t.Fatal("provider identity, successful cache, request count or UA contract failed")
			}
			t.Log("JWKS_RECOVERY_STAGE=" + mode + "_same_provider_recovered_and_cached")
		})
	}
}

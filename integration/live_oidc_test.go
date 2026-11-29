//go:build integration

package integration

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	"github.com/golang-jwt/jwt/v4"
)

type liveOIDCSource struct {
	token string
	calls int32
}

func (s *liveOIDCSource) GetOidcToken() (string, error) {
	return s.GetOidcTokenWithContext(context.Background())
}
func (s *liveOIDCSource) GetOidcTokenWithContext(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	atomic.AddInt32(&s.calls, 1)
	return s.token, nil
}

func liveOIDCConfig(t *testing.T) *config.IDaaSClientConfig {
	t.Helper()
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_CUSTOM_OIDC") != "on" {
		t.Skip("requires a dedicated static-JWKS test trust and protected signing material")
	}
	cfg := loadConfig(t, "oidc_live")
	for _, name := range []string{"IDAAS_IT_OIDC_SIGNING_KEY", "IDAAS_IT_OIDC_ISSUER", "IDAAS_IT_OIDC_AUDIENCE", "IDAAS_IT_OIDC_SUBJECT"} {
		if os.Getenv(name) == "" {
			t.Fatal("dedicated OIDC test configuration is incomplete")
		}
	}
	return cfg
}
func signedLiveOIDC(t *testing.T, variant string) string {
	t.Helper()
	path := os.Getenv("IDAAS_IT_OIDC_SIGNING_KEY")
	stat, err := os.Stat(path)
	if err != nil || stat.Mode().Perm()&0o077 != 0 {
		t.Fatal("signing key must be a protected external file")
	}
	material, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("signing material unavailable")
	}
	block, _ := pem.Decode(material)
	if block == nil {
		t.Fatal("invalid signing key encoding")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal("invalid signing key")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		t.Fatal("OIDC test requires an RSA signing key")
	}
	now := time.Now()
	audience := os.Getenv("IDAAS_IT_OIDC_AUDIENCE")
	subject := os.Getenv("IDAAS_IT_OIDC_SUBJECT")
	expiry := now.Add(5 * time.Minute)
	if variant == "expired" {
		expiry = now.Add(-time.Minute)
	}
	if variant == "wrong-audience" {
		audience = "unauthorized-sdk-audience"
	}
	if variant == "wrong-subject" {
		subject = "unauthorized-sdk-subject"
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{Issuer: os.Getenv("IDAAS_IT_OIDC_ISSUER"), Subject: subject, Audience: jwt.ClaimStrings{audience}, IssuedAt: jwt.NewNumericDate(now.Add(-2 * time.Minute)), NotBefore: jwt.NewNumericDate(now.Add(-2 * time.Minute)), ExpiresAt: jwt.NewNumericDate(expiry), ID: now.Format(time.RFC3339Nano)})
	token.Header["kid"] = os.Getenv("IDAAS_IT_OIDC_SUBJECT")
	result, err := token.SignedString(key)
	if err != nil {
		t.Fatal("could not sign test OIDC token")
	}
	if variant == "bad-signature" {
		// Change a signed payload byte, preserving a parseable JWT and its original signature.
		claims := jwt.MapClaims{"iss": os.Getenv("IDAAS_IT_OIDC_ISSUER"), "sub": subject, "aud": audience, "exp": expiry.Unix(), "iat": now.Unix(), "tampered": true}
		altered := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		altered.Header["kid"] = os.Getenv("IDAAS_IT_OIDC_SUBJECT")
		unsigned, signErr := altered.SigningString()
		if signErr != nil {
			t.Fatal("could not prepare tampered test token")
		}
		for i := len(result) - 1; i >= 0; i-- {
			if result[i] == '.' {
				result = unsigned + result[i:]
				break
			}
		}
	}
	return result
}

func TestLiveCustomOIDCSourceAndRejections(t *testing.T) {
	base := liveOIDCConfig(t)
	for _, variant := range []string{"valid", "expired", "wrong-audience", "wrong-subject", "bad-signature"} {
		t.Run(variant, func(t *testing.T) {
			factory.Reset()
			t.Cleanup(factory.Reset)
			cfg := base.Clone()
			cfg.AuthnConfiguration.OidcTokenFilePath = ""
			source := &liveOIDCSource{token: signedLiveOIDC(t, variant)}
			factory.GetInstance().WithOidcTokenProvider(source) //nolint:staticcheck // Public source injection is exposed on the instance.
			err := factory.InitWithConfig(cfg)
			if variant != "valid" {
				var oauth *sdkerrors.OAuth2Error
				if err == nil || !errors.As(err, &oauth) || oauth.HTTPStatus < 400 || oauth.HTTPStatus >= 500 {
					t.Fatal("invalid OIDC assertion did not receive a real OAuth rejection")
				}
				if _, e := factory.GetIDaaSCredentialProvider(); e == nil {
					t.Fatal("rejected OIDC assertion exposed an initialized provider")
				}
			} else {
				if err != nil {
					t.Fatal("real custom OIDC authentication failed; raw diagnostics withheld")
				}
				p, e := factory.GetIDaaSCredentialProvider()
				if e != nil {
					t.Fatal("custom OIDC provider unavailable")
				}
				first, e := p.GetCredential()
				if e != nil || first == nil || !grantedScopeMatches(cfg.Scope, first.GetScope()) {
					t.Fatal("custom OIDC grant was invalid")
				}
				second, e := p.GetCredential()
				if e != nil || second == nil || second.GetAccessToken() != first.GetAccessToken() {
					t.Fatal("custom OIDC token was not cached")
				}
			}
			if atomic.LoadInt32(&source.calls) != 1 {
				t.Fatal("custom source was not used exactly once during warmup")
			}
		})
	}
}

func TestLiveOIDCFileReplacement(t *testing.T) {
	cfg := liveOIDCConfig(t)
	path := cfg.AuthnConfiguration.OidcTokenFilePath
	if path == "" {
		t.Fatal("dedicated OIDC token file is required")
	}
	write := func() {
		t.Helper()
		next := path + ".next"
		if os.WriteFile(next, []byte(signedLiveOIDC(t, "valid")), 0o600) != nil {
			t.Fatal("could not write protected OIDC token file")
		}
		if os.Rename(next, path) != nil {
			t.Fatal("could not replace OIDC token file")
		}
	}
	write()
	factory.Reset()
	t.Cleanup(factory.Reset)
	if err := factory.InitWithConfig(cfg); err != nil {
		t.Fatal("real file-backed OIDC authentication failed")
	}
	p, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal("file-backed provider unavailable")
	}
	first, err := p.GetCredential()
	if err != nil || first == nil {
		t.Fatal("file-backed initial token unavailable")
	}
	write()
	invalidator, ok := p.(interface{ Invalidate() })
	if !ok {
		t.Fatal("file-backed provider cannot be invalidated")
	}
	invalidator.Invalidate()
	next, err := p.GetCredential()
	if err != nil || next == nil || next.GetAccessToken() == first.GetAccessToken() {
		t.Fatal("same provider did not reauthenticate after token file replacement")
	}
}

func TestLiveOIDCExplicitKubernetesFile(t *testing.T) {
	cfg := liveOIDCConfig(t)
	cfg.AuthnConfiguration.ClientDeployEnvironment = enums.ClientDeployEnvironmentKubernetes
	if os.WriteFile(cfg.AuthnConfiguration.OidcTokenFilePath, []byte(signedLiveOIDC(t, "valid")), 0o600) != nil {
		t.Fatal("could not prepare protected OIDC file")
	}
	factory.Reset()
	t.Cleanup(factory.Reset)
	if err := factory.InitWithConfig(cfg); err != nil {
		t.Fatal("Kubernetes explicit file path authentication failed")
	}
	// This checks the SDK's Kubernetes file-selection path against real EIAM,
	// not a genuine Kubernetes-issued ServiceAccount token or in-cluster runtime.
	p, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal("Kubernetes file provider unavailable")
	}
	got, err := p.GetCredential()
	if err != nil || got == nil {
		t.Fatal("Kubernetes file provider did not deliver a credential")
	}
}

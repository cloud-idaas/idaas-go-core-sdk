package factory_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
	"github.com/cloud-idaas/idaas-go-core-sdk/oauth2"
)

const diagnosticMarker = "synthetic-sensitive-diagnostic"

type expiryHTTPClient struct {
	calls       int64
	ttl         int
	absoluteTTL int
	errorCode   string
}

func (c *expiryHTTPClient) Execute(r *domain.HttpRequest) (*domain.HttpResponse, error) {
	return c.ExecuteContext(context.Background(), r)
}

func (c *expiryHTTPClient) ExecuteContext(ctx context.Context, _ *domain.HttpRequest) (*domain.HttpResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	atomic.AddInt64(&c.calls, 1)
	if c.errorCode != "" {
		body, _ := json.Marshal(map[string]string{"error": c.errorCode, "error_description": diagnosticMarker})
		return &domain.HttpResponse{StatusCode: 503, Body: body}, nil
	}
	response := map[string]interface{}{
		"access_token": "synthetic-access", "refresh_token": "synthetic-refresh",
		"token_type": "Bearer", "expires_in": c.ttl,
	}
	if c.absoluteTTL != 0 {
		response["expires_at"] = time.Now().Add(time.Duration(c.absoluteTTL) * time.Second).Unix()
	}
	body, _ := json.Marshal(response)
	return &domain.HttpResponse{StatusCode: 200, Body: body}, nil
}

func (c *expiryHTTPClient) Get(string, map[string]string) (*domain.HttpResponse, error) {
	return nil, errors.New("unexpected HTTP helper")
}

func (c *expiryHTTPClient) Post(string, map[string]string, interface{}) (*domain.HttpResponse, error) {
	return nil, errors.New("unexpected HTTP helper")
}

func expiryConfig() *config.IDaaSClientConfig {
	return &config.IDaaSClientConfig{
		InstanceId: "idaas_example", ClientId: "app_example",
		IssuerEndpoint: "https://example.test/oauth2", TokenEndpoint: "https://example.test/oauth2/token",
		Scope: "api://example.test|read",
		AuthnConfiguration: &config.IdentityAuthenticationConfiguration{
			IdentityType: enums.AuthenticationIdentityClient, AuthnMethod: enums.TokenAuthnMethodClientSecretPost,
			ClientSecretEnvVarName: "CORE_EXPIRY_TEST_SECRET",
		},
	}
}

func initExpiryFactory(t *testing.T, client *expiryHTTPClient, cfg *config.IDaaSClientConfig) error {
	t.Helper()
	previous := logger.Default()
	logger.SetDefault(logger.Nop())
	t.Cleanup(func() { logger.SetDefault(previous) })
	factory.Reset()
	t.Cleanup(factory.Reset)
	t.Setenv("CORE_EXPIRY_TEST_SECRET", "synthetic-secret")
	factory.GetInstance().WithHttpClient(client)
	return factory.InitWithConfig(cfg)
}

func TestPrivateKeyInitializationDoesNotRetainMalformedMaterial(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("generate synthetic key failed")
	}
	der := x509.MarshalPKCS1PrivateKey(key)
	for _, valid := range []bool{false, true} {
		t.Run(fmt.Sprintf("valid_%v", valid), func(t *testing.T) {
			raw := base64.RawURLEncoding.EncodeToString(der)
			if valid {
				raw = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}))
			}
			t.Setenv("CORE_EXPIRY_TEST_PRIVATE_KEY", raw)
			cfg := expiryConfig()
			cfg.AuthnConfiguration.AuthnMethod = enums.TokenAuthnMethodPrivateKeyJwt
			cfg.AuthnConfiguration.PrivateKeyEnvVarName = "CORE_EXPIRY_TEST_PRIVATE_KEY"
			client := &expiryHTTPClient{ttl: 60}
			err := initExpiryFactory(t, client, cfg)
			if valid {
				if err != nil || atomic.LoadInt64(&client.calls) != 1 {
					t.Fatal("valid PEM did not obtain a token")
				}
				return
			}
			if !sdkerrors.HasCode(err, constants.PrivateKeyInvalid) || !errors.Is(err, syscall.ENAMETOOLONG) {
				t.Fatal("malformed key must preserve safe error classification")
			}
			for cause := err; cause != nil; cause = errors.Unwrap(cause) {
				for _, format := range []string{"%v", "%+v", "%#v"} {
					if strings.Contains(fmt.Sprintf(format, cause), raw) {
						t.Error("error chain retained malformed private key material")
					}
				}
			}
			if atomic.LoadInt64(&client.calls) != 0 {
				t.Fatal("malformed key reached HTTP")
			}
		})
	}
}

func TestTokenCacheReusesEarlierAbsoluteExpiry(t *testing.T) {
	for _, human := range []bool{false, true} {
		for _, ttl := range []int{60, 3600} {
			t.Run(fmt.Sprintf("human_%v_ttl_%d", human, ttl), func(t *testing.T) {
				cfg := expiryConfig()
				if human {
					cfg.AuthnConfiguration.IdentityType = enums.AuthenticationIdentityHuman
					cfg.AuthnConfiguration.AuthnMethod = ""
					cfg.AuthnConfiguration.HumanAuthenticateClientId = "human-example"
					cfg.DeviceAuthorizationEndpoint = "https://example.test/device"
					path := filepath.Join(t.TempDir(), "human.json")
					if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
						t.Fatal(err)
					}
					past := time.Now().Add(-time.Hour).Unix()
					data, err := json.Marshal(map[string]interface{}{
						"instance_id": cfg.InstanceId, "client_id": "human-example",
						"token_endpoint": cfg.TokenEndpoint, "device_authorization_endpoint": cfg.DeviceAuthorizationEndpoint, "requested_scope": cfg.Scope,
						"token": map[string]interface{}{
							"access_token": "expired-synthetic", "refresh_token": "synthetic-refresh",
							"token_type": "Bearer", "expires_in": 1, "expires_at": past, "received_at": past,
						},
					})
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, data, 0o600); err != nil {
						t.Fatal(err)
					}
					t.Setenv(constants.EnvHumanCredentialCachePathKey, path)
				}
				client := &expiryHTTPClient{ttl: ttl, absoluteTTL: 60}
				if err := initExpiryFactory(t, client, cfg); err != nil {
					t.Fatal(err)
				}
				p, err := factory.GetIDaaSCredentialProvider()
				if err != nil {
					t.Fatal(err)
				}
				for i := 0; i < 5; i++ {
					if _, err := p.GetCredential(); err != nil {
						t.Fatal(err)
					}
				}
				if got := atomic.LoadInt64(&client.calls); got != 1 {
					t.Errorf("valid token caused repeated refresh: want 1 HTTP request, got %d", got)
				}
			})
		}
	}
}

func TestOAuthServerErrorFormattingOmitsDiagnostics(t *testing.T) {
	const unboundedCode = "synthetic sensitive diagnostic"
	for _, tc := range []struct {
		code     string
		wantCode string
	}{
		{"server_error", "server_error"},
		{"UnauthorizedOperation", "UnauthorizedOperation"},
		{unboundedCode, constants.OAuth2Failed},
	} {
		t.Run(tc.code, func(t *testing.T) {
			client := &expiryHTTPClient{errorCode: tc.code}
			_, err := oauth2.NewOAuth2TokenUtil(client).GetTokenByClientCredentials(
				"https://example.test/token", "example", "synthetic-secret", "api://example.test|read")
			var serverError *sdkerrors.ServerError
			if !errors.As(err, &serverError) || serverError.ErrorCode() != tc.wantCode {
				t.Fatalf("expected ServerError with code %q, got %v", tc.wantCode, err)
			}
			for _, value := range []interface{}{serverError, *serverError} {
				for _, format := range []string{"%v", "%+v", "%#v"} {
					formatted := fmt.Sprintf(format, value)
					if strings.Contains(formatted, diagnosticMarker) || strings.Contains(formatted, unboundedCode) {
						t.Errorf("%T %s exposed upstream diagnostics: %s", value, format, formatted)
					}
				}
			}
		})
	}
}

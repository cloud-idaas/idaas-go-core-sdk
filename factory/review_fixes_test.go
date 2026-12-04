package factory

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

type reviewClock struct {
	mu sync.RWMutex
	at time.Time
}

func (c *reviewClock) Now() time.Time   { c.mu.RLock(); defer c.mu.RUnlock(); return c.at }
func (c *reviewClock) set(at time.Time) { c.mu.Lock(); c.at = at; c.mu.Unlock() }

type reviewHTTPClient struct {
	sdkhttp.HttpClient
	calls  int32
	status int
}

func (c *reviewHTTPClient) ExecuteContext(context.Context, *domain.HttpRequest) (*domain.HttpResponse, error) {
	atomic.AddInt32(&c.calls, 1)
	body := `{"access_token":"synthetic-access","token_type":"Bearer","expires_in":3600}`
	if c.status >= 400 {
		body = `{"error":"temporarily_unavailable"}`
	}
	return &domain.HttpResponse{StatusCode: c.status, Body: []byte(body)}, nil
}

func setupReviewHuman(t *testing.T, mode enums.FailureMode, expiry time.Duration) (provider.IDaaSCredentialProvider, *reviewClock, *reviewHTTPClient) {
	t.Helper()
	Reset()
	t.Cleanup(Reset)
	start := time.Now().Truncate(time.Second)
	clk := &reviewClock{at: start}
	previous := cache.GetClock()
	cache.SetClock(clk)
	t.Cleanup(func() { cache.SetClock(previous) })
	path := filepath.Join(t.TempDir(), "human.json")
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(constants.EnvHumanCredentialCachePathKey, path)
	deadline := start.Add(expiry).Unix()
	cfg := validTestConfig()
	cfg.AuthnConfiguration.IdentityType = enums.AuthenticationIdentityHuman
	cfg.AuthnConfiguration.AuthnMethod = ""
	cfg.DeviceAuthorizationEndpoint = "https://test.example.com/device"
	cfg.FailureMode = mode
	seed := &credential.IDaaSTokenResponse{AccessToken: "synthetic-human", TokenType: "Bearer", ExpiresIn: 3600, RefreshToken: "synthetic-refresh", ReceivedAt: start, ExpiresAt: &deadline}
	data, err := json.Marshal(map[string]interface{}{
		"instance_id": cfg.InstanceId, "client_id": constants.DefaultHumanAuthenticateClientId,
		"token_endpoint": cfg.TokenEndpoint, "device_authorization_endpoint": cfg.DeviceAuthorizationEndpoint, "requested_scope": cfg.Scope, "token": seed,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	client := &reviewHTTPClient{status: 503}
	GetInstance().WithHttpClient(client)
	if err := InitWithConfig(cfg); err != nil {
		t.Fatal(err)
	}
	p, err := GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetCredential(); err != nil {
		t.Fatal(err)
	}
	return p, clk, client
}

func TestReviewHumanFailureModesAndHardExpiry(t *testing.T) {
	for _, mode := range []enums.FailureMode{enums.FailureModeStrict, enums.FailureModeLenient} {
		t.Run(string(mode), func(t *testing.T) {
			p, clk, client := setupReviewHuman(t, mode, time.Hour)
			expiry := clk.Now().Add(time.Hour)
			clk.set(expiry.Add(-time.Nanosecond))
			value, err := p.GetCredential()
			if atomic.LoadInt32(&client.calls) != 1 {
				t.Fatal("expected one failed refresh")
			}
			if mode == enums.FailureModeStrict {
				if value != nil || err == nil {
					t.Fatal("STRICT returned a fallback after refresh failed")
				}
			} else if value == nil || err != nil || value.GetAccessToken() != "synthetic-human" {
				t.Fatalf("LENIENT failed to retain a valid token: %v", err)
			}
			clk.set(expiry)
			if value, err := p.GetCredential(); value != nil || err == nil {
				t.Fatal("delivered a token at hard expiry")
			}
		})
	}
}

func TestReviewHumanHonorsExplicitExpiryAndCancellation(t *testing.T) {
	p, clk, client := setupReviewHuman(t, enums.FailureModeLenient, 30*time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if value, err := p.GetCredentialWithContext(ctx); value != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled call returned a cached token")
	}
	clk.set(clk.Now().Add(30 * time.Minute))
	if value, err := p.GetCredential(); value != nil || err == nil {
		t.Fatal("ignored the earlier explicit expiry")
	}
	if atomic.LoadInt32(&client.calls) != 1 {
		t.Fatal("expired token did not trigger a refresh")
	}
}

func TestReviewHumanResponseOwnershipAndReset(t *testing.T) {
	p, _, client := setupReviewHuman(t, enums.FailureModeLenient, time.Hour)
	first, err := p.GetCredential()
	if err != nil {
		t.Fatal(err)
	}
	response := first.(*credential.IDaaSTokenResponse)
	expiry := *response.ExpiresAt
	response.AccessToken = "changed"
	response.RefreshToken = "changed"
	*response.ExpiresAt = 1
	next, err := p.GetCredential()
	if err != nil || next.GetAccessToken() != "synthetic-human" || next.GetRefreshToken() != "synthetic-refresh" || *next.(*credential.IDaaSTokenResponse).ExpiresAt != expiry {
		t.Fatal("human response mutation changed its cache")
	}
	Reset()
	if value, err := p.GetCredential(); value != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("retired human provider returned a token")
	}
	if atomic.LoadInt32(&client.calls) != 0 {
		t.Fatal("cache reads or retired provider made HTTP calls")
	}
}

func TestReviewCachedCredentialsHaveIndependentOwnership(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	t.Setenv("CLOUD_IDAAS_CLIENT_SECRET", "synthetic-secret")
	client := &reviewHTTPClient{status: 200}
	GetInstance().WithHttpClient(client)
	if err := InitWithConfig(validTestConfig()); err != nil {
		t.Fatal(err)
	}
	p, err := GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal(err)
	}
	first, err := p.GetCredential()
	if err != nil {
		t.Fatal(err)
	}
	response := first.(*credential.IDaaSTokenResponse)
	expiry := *response.ExpiresAt
	response.AccessToken = "changed"
	*response.ExpiresAt = 1
	next, err := p.GetCredential()
	if err != nil {
		t.Fatal(err)
	}
	if next == first || next.GetAccessToken() != "synthetic-access" || *next.(*credential.IDaaSTokenResponse).ExpiresAt != expiry {
		t.Fatal("caller mutation reached the cache")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				value, err := p.GetCredential()
				if err != nil {
					t.Error(err)
					return
				}
				r := value.(*credential.IDaaSTokenResponse)
				if r.AccessToken != "synthetic-access" || *r.ExpiresAt != expiry {
					t.Error("another caller changed this result")
					return
				}
				r.AccessToken = "caller-local"
				*r.ExpiresAt = 2
			}
		}()
	}
	wg.Wait()
	if atomic.LoadInt32(&client.calls) != 1 {
		t.Fatal("cache hits made extra HTTP requests")
	}
}

func TestReviewPrivateKeyJWTRejectsECBeforeHTTP(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			Reset()
			t.Cleanup(Reset)
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.MarshalECPrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("REVIEW_EC_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})))
			cfg := validTestConfig()
			cfg.AuthnConfiguration.AuthnMethod = enums.TokenAuthnMethodPrivateKeyJwt
			cfg.AuthnConfiguration.PrivateKeyEnvVarName = "REVIEW_EC_KEY"
			client := &reviewHTTPClient{status: 200}
			GetInstance().WithHttpClient(client)
			if err := InitWithConfig(cfg); !sdkerrors.HasCode(err, constants.UnsupportedPrivateKeyType) {
				t.Fatal("machine authentication accepted EC")
			}
			exchange, err := NewTokenExchangeProvider(cfg, client)
			if err != nil {
				t.Fatal(err)
			}
			defer exchange.Close()
			_, err = exchange.ExchangeToken(provider.TokenExchangeRequest{SubjectToken: "synthetic-subject"})
			if !sdkerrors.HasCode(err, constants.UnsupportedPrivateKeyType) {
				t.Fatal("exchange authentication accepted EC")
			}
			if atomic.LoadInt32(&client.calls) != 0 {
				t.Fatal("unsupported EC assertion reached HTTP")
			}
		})
	}
}

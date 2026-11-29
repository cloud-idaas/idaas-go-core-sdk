//go:build integration && localk8s

package integration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
	"github.com/golang-jwt/jwt/v4"
)

type localKubernetesFixture struct {
	Issuer            string `json:"issuer"`
	Audience          string `json:"audience"`
	Subject           string `json:"subject"`
	JWKSFile          string `json:"jwksFile"`
	ValidFile         string `json:"validFile"`
	RotatedFile       string `json:"rotatedFile"`
	WrongAudienceFile string `json:"wrongAudienceFile"`
	WrongSubjectFile  string `json:"wrongSubjectFile"`
}

func loadLocalKubernetesFixture(t *testing.T) localKubernetesFixture {
	t.Helper()
	path := os.Getenv("IDAAS_LOCAL_K8S_FIXTURE")
	if path == "" {
		t.Skip("requires a dedicated local Kubernetes lab")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("local Kubernetes fixture unavailable")
	}
	var fixture localKubernetesFixture
	if json.Unmarshal(data, &fixture) != nil || fixture.Issuer == "" || fixture.Audience == "" || fixture.Subject == "" {
		t.Fatal("invalid local Kubernetes fixture")
	}
	return fixture
}

type localTokenValidator struct {
	fixture  localKubernetesFixture
	keys     map[string]*rsa.PublicKey
	mu       sync.Mutex
	requests int
	accepted int
	rejected int
	lastHash [32]byte
}

func newLocalTokenValidator(t *testing.T, fixture localKubernetesFixture) (*localTokenValidator, *httptest.Server) {
	t.Helper()
	data, err := os.ReadFile(fixture.JWKSFile)
	if err != nil {
		t.Fatal("Kubernetes public JWKS unavailable")
	}
	var jwks struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if json.Unmarshal(data, &jwks) != nil {
		t.Fatal("invalid Kubernetes public JWKS")
	}
	v := &localTokenValidator{fixture: fixture, keys: make(map[string]*rsa.PublicKey)}
	for _, key := range jwks.Keys {
		if key.Kty != "RSA" {
			continue
		}
		n, e1 := base64.RawURLEncoding.DecodeString(key.N)
		e, e2 := base64.RawURLEncoding.DecodeString(key.E)
		if e1 != nil || e2 != nil || len(e) > 4 {
			t.Fatal("unsupported Kubernetes RSA public key")
		}
		exponent := 0
		for _, b := range e {
			exponent = exponent*256 + int(b)
		}
		if exponent < 3 {
			t.Fatal("invalid Kubernetes RSA exponent")
		}
		v.keys[key.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exponent}
	}
	if len(v.keys) == 0 {
		t.Fatal("Kubernetes returned no supported RSA signing key")
	}
	server := httptest.NewTLSServer(v)
	t.Cleanup(server.Close)
	// Trust only the lab certificate in this test process. Use the production
	// default HTTP transport with TLS verification enabled, without an HTTP stub.
	caPath := filepath.Join(t.TempDir(), "local-token-endpoint-ca.pem")
	if os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600) != nil {
		t.Fatal("cannot install process-local lab trust")
	}
	t.Setenv("SSL_CERT_FILE", caPath)
	return v, server
}
func (v *localTokenValidator) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	v.mu.Lock()
	v.requests++
	v.mu.Unlock()
	reject := func() {
		v.mu.Lock()
		v.rejected++
		v.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"local assertion rejected"}`))
	}
	if r.Method != http.MethodPost || r.URL.Path != "/token" {
		reject()
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if r.ParseForm() != nil || r.PostForm.Get(constants.ParamClientID) != "app_local_kubernetes" || r.PostForm.Get(constants.ParamGrantType) != constants.GrantTypeClientCredentials || r.PostForm.Get(constants.ParamClientAssertionType) != constants.AssertionTypeIdTokenBearer || r.PostForm.Get(constants.ParamApplicationFederatedCredentialName) != "local-kubernetes" || r.PostForm.Get(constants.ParamScope) != "urn:local:sdk|read" {
		reject()
		return
	}
	raw := r.PostForm.Get(constants.ParamClientAssertion)
	claims := &jwt.RegisteredClaims{}
	parsed, err := jwt.ParseWithClaims(raw, claims, func(token *jwt.Token) (interface{}, error) {
		kid, _ := token.Header["kid"].(string)
		key := v.keys[kid]
		if token.Method != jwt.SigningMethodRS256 || key == nil {
			return nil, errors.New("unsupported local signing key")
		}
		return key, nil
	}, jwt.WithValidMethods([]string{"RS256"}))
	if err != nil || !parsed.Valid || claims.ExpiresAt == nil || claims.NotBefore == nil || !claims.VerifyIssuer(v.fixture.Issuer, true) || !claims.VerifyAudience(v.fixture.Audience, true) || claims.Subject != v.fixture.Subject {
		reject()
		return
	}
	v.mu.Lock()
	v.accepted++
	v.lastHash = sha256.Sum256([]byte(raw))
	v.mu.Unlock()
	nonce := make([]byte, 24)
	if _, err = rand.Read(nonce); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(&credential.IDaaSTokenResponse{AccessToken: base64.RawURLEncoding.EncodeToString(nonce), TokenType: "Bearer", ExpiresIn: 8, Scope: "read"})
}
func (v *localTokenValidator) snapshot() (requests, accepted, rejected int, lastHash [32]byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.requests, v.accepted, v.rejected, v.lastHash
}
func localKubernetesConfig(server *httptest.Server, path, envName string) *config.IDaaSClientConfig {
	return &config.IDaaSClientConfig{ClientId: "app_local_kubernetes", InstanceId: "idaas_local_kubernetes", IssuerEndpoint: server.URL + "/issuer", TokenEndpoint: server.URL + "/token", Scope: "urn:local:sdk|read", FailureMode: enums.FailureModeStrict, AuthnConfiguration: &config.IdentityAuthenticationConfiguration{IdentityType: enums.AuthenticationIdentityClient, AuthnMethod: enums.TokenAuthnMethodOidc, ClientDeployEnvironment: enums.ClientDeployEnvironmentKubernetes, ApplicationFederatedCredentialName: "local-kubernetes", OidcTokenFilePath: path, OidcTokenFilePathEnvVarName: envName}}
}
func localKubernetesProvider(t *testing.T, cfg *config.IDaaSClientConfig) provider.IDaaSCredentialProvider {
	t.Helper()
	factory.Reset()
	t.Cleanup(factory.Reset)
	if err := factory.InitWithConfig(cfg); err != nil {
		t.Fatal("SDK initialization against local validating token endpoint failed")
	}
	p, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal("initialized local provider unavailable")
	}
	return p
}
func localReadToken(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		t.Fatal("protected Kubernetes token unavailable")
	}
	return strings.TrimSpace(string(b))
}

func TestLocalKubernetesServiceAccountContract(t *testing.T) {
	fixture := loadLocalKubernetesFixture(t)
	for _, mode := range []string{"default-projected-file", "explicit-file-precedence", "environment-file"} {
		t.Run(mode, func(t *testing.T) {
			v, server := newLocalTokenValidator(t, fixture)
			path, envName := "", ""
			switch mode {
			case "explicit-file-precedence":
				path = fixture.ValidFile
				envName = "IDAAS_LOCAL_SOURCE_FILE"
				t.Setenv(envName, fixture.WrongSubjectFile)
			case "environment-file":
				envName = "IDAAS_LOCAL_SOURCE_FILE"
				t.Setenv(envName, fixture.ValidFile)
			}
			if mode == "default-projected-file" {
				if info, err := os.Lstat(constants.K8sServiceAccountTokenPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
					t.Fatal("default source is not a real kubelet projected token symlink")
				}
			}
			p := localKubernetesProvider(t, localKubernetesConfig(server, path, envName))
			first, err := p.GetCredential()
			if err != nil || first == nil || first.GetAccessToken() == "" {
				t.Fatal("local Kubernetes authentication returned no credential")
			}
			second, err := p.GetCredential()
			if err != nil || second == nil || second.GetAccessToken() != first.GetAccessToken() {
				t.Fatal("local credential was not cached")
			}
			requests, accepted, _, _ := v.snapshot()
			if requests != 1 || accepted != 1 {
				t.Fatal("expected exactly one signed SA assertion exchange")
			}
		})
	}
	for _, mode := range []string{"missing-file", "empty-file", "unset-configured-environment", "wrong-audience", "wrong-subject", "tampered-signature"} {
		t.Run(mode, func(t *testing.T) {
			v, server := newLocalTokenValidator(t, fixture)
			path := filepath.Join(t.TempDir(), "token")
			envName := ""
			wantRequests := 0
			switch mode {
			case "empty-file":
				if os.WriteFile(path, nil, 0o600) != nil {
					t.Fatal("cannot create empty token fixture")
				}
			case "unset-configured-environment":
				path = ""
				envName = "IDAAS_LOCAL_MISSING_SOURCE_FILE"
				t.Setenv(envName, "")
			case "wrong-audience":
				path = fixture.WrongAudienceFile
				wantRequests = 1
			case "wrong-subject":
				path = fixture.WrongSubjectFile
				wantRequests = 1
			case "tampered-signature":
				raw := localReadToken(t, fixture.ValidFile)
				parts := strings.Split(raw, ".")
				payload, err := base64.RawURLEncoding.DecodeString(parts[1])
				if err != nil {
					t.Fatal("invalid fixture payload")
				}
				payload = append(payload[:len(payload)-1], []byte(`,"tampered":true}`)...)
				parts[1] = base64.RawURLEncoding.EncodeToString(payload)
				if os.WriteFile(path, []byte(strings.Join(parts, ".")), 0o600) != nil {
					t.Fatal("cannot create tampered token fixture")
				}
				wantRequests = 1
			}
			factory.Reset()
			t.Cleanup(factory.Reset)
			err := factory.InitWithConfig(localKubernetesConfig(server, path, envName))
			if err == nil {
				t.Fatal("invalid or unavailable SA source was accepted")
			}
			if wantRequests == 1 {
				var oauth *sdkerrors.OAuth2Error
				if !errors.As(err, &oauth) || oauth.HTTPStatus != http.StatusUnauthorized {
					t.Fatal("source did not receive the local verifier's OAuth rejection")
				}
			}
			if _, e := factory.GetIDaaSCredentialProvider(); e == nil {
				t.Fatal("failed warmup exposed a ready provider")
			}
			requests, accepted, _, _ := v.snapshot()
			if requests != wantRequests || accepted != 0 {
				t.Fatal("invalid source reached an unexpected transport or accepted state")
			}
		})
	}
	t.Run("atomic-file-replacement-same-provider", func(t *testing.T) {
		v, server := newLocalTokenValidator(t, fixture)
		path := filepath.Join(t.TempDir(), "token")
		first := localReadToken(t, fixture.ValidFile)
		next := localReadToken(t, fixture.RotatedFile)
		if first == next {
			t.Fatal("rotation fixture requires distinct API-server-issued SA tokens")
		}
		if os.WriteFile(path, []byte(first), 0o600) != nil {
			t.Fatal("cannot initialize rotation fixture")
		}
		p := localKubernetesProvider(t, localKubernetesConfig(server, path, ""))
		tmp := path + ".next"
		if os.WriteFile(tmp, []byte(next), 0o600) != nil || os.Rename(tmp, path) != nil {
			t.Fatal("cannot atomically replace SA token file")
		}
		invalidator, ok := p.(interface{ Invalidate() })
		if !ok {
			t.Fatal("provider does not support invalidation")
		}
		invalidator.Invalidate()
		got, err := p.GetCredential()
		if err != nil || got == nil {
			t.Fatal("same provider failed after atomic SA token replacement")
		}
		requests, accepted, _, last := v.snapshot()
		if requests != 2 || accepted != 2 || last != sha256.Sum256([]byte(next)) {
			t.Fatal("SDK did not submit the newly projected SA token")
		}
	})
}

func TestLocalKubernetesProjectedTokenRotation(t *testing.T) {
	fixture := loadLocalKubernetesFixture(t)
	if os.Getenv("IDAAS_LOCAL_K8S_ROTATION") != "on" {
		t.Skip("enable to wait for real kubelet projection rotation")
	}
	initial := localReadToken(t, constants.K8sServiceAccountTokenPath)
	claims := &jwt.RegisteredClaims{}
	if _, _, err := new(jwt.Parser).ParseUnverified(initial, claims); err != nil || claims.ExpiresAt == nil {
		t.Fatal("cannot inspect projected token deadline")
	}
	oldExpiry := claims.ExpiresAt.Time
	if remaining := time.Until(oldExpiry); remaining <= 0 || remaining > 11*time.Minute {
		t.Fatal("projection TTL is outside the local rotation test budget")
	}
	v, server := newLocalTokenValidator(t, fixture)
	p := localKubernetesProvider(t, localKubernetesConfig(server, "", ""))
	firstHash := sha256.Sum256([]byte(initial))
	changed := false
	ctx, cancel := context.WithDeadline(context.Background(), oldExpiry.Add(30*time.Second))
	defer cancel()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	started := time.Now()
	lastProgress := time.Time{}
	t.Log("LOCAL_K8S_STAGE=initial")
	for {
		select {
		case <-ctx.Done():
			t.Fatal("real kubelet rotation did not pass the old-token expiry boundary")
		case <-tick.C:
			value, err := p.GetCredentialWithContext(ctx)
			if err != nil || value == nil {
				t.Fatal("SDK failed during real projected SA rotation")
			}
			response, ok := value.(*credential.IDaaSTokenResponse)
			if !ok || !time.Now().Before(response.ExpirationTime()) {
				t.Fatal("SDK delivered an expired simulated IDaaS token")
			}
			current := localReadToken(t, constants.K8sServiceAccountTokenPath)
			hash := sha256.Sum256([]byte(current))
			if hash != firstHash && !changed {
				changed = true
				t.Log("LOCAL_K8S_STAGE=kubelet_replaced_projected_token")
			}
			if lastProgress.IsZero() || time.Since(lastProgress) > 30*time.Second {
				t.Log("LOCAL_K8S_PROGRESS_SECONDS=" + strconv.Itoa(int(time.Since(started).Seconds())))
				lastProgress = time.Now()
			}
			if time.Now().After(oldExpiry.Add(2 * time.Second)) {
				_, accepted, rejected, last := v.snapshot()
				if !changed || last == firstHash || accepted < 3 || rejected != 0 {
					t.Fatal("SDK did not continue exchanging the rotated SA token across old expiry")
				}
				t.Log("LOCAL_K8S_STAGE=crossed_old_sa_expiry")
				factory.Reset()
				expiredPath := filepath.Join(t.TempDir(), "expired-original-sa")
				if os.WriteFile(expiredPath, []byte(initial), 0o600) != nil {
					t.Fatal("cannot prepare expired original SA assertion")
				}
				err = factory.InitWithConfig(localKubernetesConfig(server, expiredPath, ""))
				var oauth *sdkerrors.OAuth2Error
				if err == nil || !errors.As(err, &oauth) || oauth.HTTPStatus != http.StatusUnauthorized {
					t.Fatal("expired API-server-signed SA token was accepted")
				}
				t.Log("LOCAL_K8S_STAGE=expired_original_sa_rejected")
				return
			}
		}
	}
}

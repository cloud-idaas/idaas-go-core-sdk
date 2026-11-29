//go:build integration && localk8s

package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/url"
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
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
	"github.com/golang-jwt/jwt/v4"
)

type liveKubernetesFixture struct {
	localKubernetesFixture
	ClientConfig *config.IDaaSClientConfig `json:"clientConfig"`
}

func loadLiveKubernetesFixture(t *testing.T) liveKubernetesFixture {
	t.Helper()
	if os.Getenv("IDAAS_LIVE_K8S") != "on" {
		t.Skip("requires explicit local Kubernetes to real IDaaS opt-in")
	}
	base := loadLocalKubernetesFixture(t)
	data, err := os.ReadFile(os.Getenv("IDAAS_LOCAL_K8S_FIXTURE"))
	var f liveKubernetesFixture
	if err != nil || json.Unmarshal(data, &f) != nil || f.ClientConfig == nil || f.ClientConfig.AuthnConfiguration == nil {
		t.Fatal("live Kubernetes fixture configuration is incomplete")
	}
	f.localKubernetesFixture = base
	cfg := f.ClientConfig
	u, err := url.Parse(cfg.TokenEndpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.User != nil || cfg.AllowInsecureEndpoint || (cfg.HttpConfiguration != nil && cfg.HttpConfiguration.UnsafeIgnoreSSLCert) {
		t.Fatal("real IDaaS requires a remote HTTPS endpoint with TLS verification")
	}
	if cfg.AuthnConfiguration.AuthnMethod != enums.TokenAuthnMethodOidc || cfg.AuthnConfiguration.ClientDeployEnvironment != enums.ClientDeployEnvironmentKubernetes || cfg.FailureMode != enums.FailureModeStrict {
		t.Fatal("live Kubernetes fixture must use strict Kubernetes OIDC authentication")
	}
	return f
}

// Observe a real transport without replacing requests or responses. Only hashes
// of the outgoing SA assertion and counters are retained; no credential is logged.
type liveKubernetesObserver struct {
	sdkhttp.HttpClient
	cfg       *config.IDaaSClientConfig
	mu        sync.Mutex
	requests  int
	accepted  int
	lastHash  [32]byte
	lastHTTP  int
	challenge bool
}

func (o *liveKubernetesObserver) Execute(r *domain.HttpRequest) (*domain.HttpResponse, error) {
	return o.ExecuteContext(context.Background(), r)
}

func (o *liveKubernetesObserver) ExecuteContext(ctx context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
	body, ok := r.Body.(string)
	form, err := url.ParseQuery(body)
	if !ok || err != nil || r.URL != o.cfg.TokenEndpoint || r.Method != enums.HttpMethodPost || form.Get(constants.ParamClientID) != o.cfg.ClientId || form.Get(constants.ParamGrantType) != constants.GrantTypeClientCredentials || form.Get(constants.ParamClientAssertionType) != constants.AssertionTypeIdTokenBearer || form.Get(constants.ParamApplicationFederatedCredentialName) != o.cfg.AuthnConfiguration.ApplicationFederatedCredentialName || form.Get(constants.ParamScope) != o.cfg.Scope || form.Get(constants.ParamClientAssertion) == "" {
		return nil, errors.New("live Kubernetes outgoing request contract mismatch")
	}
	hash := sha256.Sum256([]byte(form.Get(constants.ParamClientAssertion)))
	o.mu.Lock()
	o.requests++
	o.mu.Unlock()
	response, err := o.HttpClient.ExecuteContext(ctx, r)
	if response != nil {
		o.mu.Lock()
		o.lastHTTP = response.StatusCode
		o.challenge = bytes.Contains(response.Body, []byte("bixi.alicdn.com")) && bytes.Contains(response.Body, []byte("punish"))
		o.mu.Unlock()
	}
	if err == nil && response != nil && response.IsSuccess() {
		o.mu.Lock()
		o.accepted++
		o.lastHash = hash
		o.mu.Unlock()
	}
	return response, err
}

func (o *liveKubernetesObserver) snapshot() (requests, accepted int, hash [32]byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.requests, o.accepted, o.lastHash
}

func initLiveKubernetes(t *testing.T, cfg *config.IDaaSClientConfig) (*liveKubernetesObserver, error) {
	t.Helper()
	factory.Reset()
	o := &liveKubernetesObserver{HttpClient: newHttpClientFromConfig(cfg), cfg: cfg}
	t.Cleanup(func() {
		factory.Reset()
		if closer, ok := o.HttpClient.(sdkhttp.ResourceCloser); ok {
			closer.CloseIdleConnections()
		}
	})
	factory.GetInstance().WithHttpClient(o) //nolint:staticcheck // Public factory injection observes the production transport.
	err := factory.InitWithConfig(cfg)
	if err != nil {
		o.mu.Lock()
		t.Logf("LOCAL_K8S_HTTP_STATUS=%d", o.lastHTTP)
		t.Logf("LOCAL_K8S_ERROR_TYPE=%T", err)
		if o.challenge {
			t.Log("LOCAL_K8S_STAGE=real_idaas_access_challenge")
		}
		o.mu.Unlock()
	}
	return o, err
}

func liveKubernetesCredential(t *testing.T, p provider.IDaaSCredentialProvider, scope string) *credential.IDaaSTokenResponse {
	t.Helper()
	value, err := p.GetCredential()
	if err != nil || value == nil {
		t.Fatal("real IDaaS credential unavailable; raw diagnostics withheld")
	}
	r, ok := value.(*credential.IDaaSTokenResponse)
	if !ok || r.GetAccessToken() == "" || !time.Now().Before(r.ExpirationTime()) || !grantedScopeMatches(scope, r.GetScope()) {
		t.Fatal("real IDaaS returned an invalid credential or granted scope")
	}
	return r
}

func requireLiveKubernetesProvider(t *testing.T) provider.IDaaSCredentialProvider {
	t.Helper()
	p, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal("live Kubernetes provider unavailable")
	}
	return p
}

func TestLiveKubernetesServiceAccountContract(t *testing.T) {
	f := loadLiveKubernetesFixture(t)
	for _, mode := range []string{"default-projected-file", "explicit-file-precedence", "environment-file"} {
		t.Run(mode, func(t *testing.T) {
			cfg := f.ClientConfig.Clone()
			source := constants.K8sServiceAccountTokenPath
			switch mode {
			case "explicit-file-precedence":
				source = f.ValidFile
				cfg.AuthnConfiguration.OidcTokenFilePath = source
				cfg.AuthnConfiguration.OidcTokenFilePathEnvVarName = "IDAAS_LIVE_SOURCE_FILE"
				t.Setenv("IDAAS_LIVE_SOURCE_FILE", f.WrongSubjectFile)
			case "environment-file":
				source = f.ValidFile
				cfg.AuthnConfiguration.OidcTokenFilePathEnvVarName = "IDAAS_LIVE_SOURCE_FILE"
				t.Setenv("IDAAS_LIVE_SOURCE_FILE", source)
			default:
				info, err := os.Lstat(source)
				if err != nil || info.Mode()&os.ModeSymlink == 0 {
					t.Fatal("default source must be a real kubelet projection")
				}
			}
			o, err := initLiveKubernetes(t, cfg)
			if err != nil {
				t.Fatal("real IDaaS rejected valid Kubernetes SA; raw diagnostics withheld")
			}
			p := requireLiveKubernetesProvider(t)
			first := liveKubernetesCredential(t, p, cfg.Scope)
			second := liveKubernetesCredential(t, p, cfg.Scope)
			requests, accepted, hash := o.snapshot()
			if requests != 1 || accepted != 1 || hash != sha256.Sum256([]byte(localReadToken(t, source))) || first.GetAccessToken() != second.GetAccessToken() {
				t.Fatal("real SA source selection or IDaaS credential caching failed")
			}
		})
	}
	for _, mode := range []string{"missing-file", "empty-file", "unset-configured-environment", "wrong-audience", "wrong-subject", "tampered-signature"} {
		t.Run(mode, func(t *testing.T) {
			cfg := f.ClientConfig.Clone()
			path := filepath.Join(t.TempDir(), "assertion")
			cfg.AuthnConfiguration.OidcTokenFilePath = path
			localFailure := true
			switch mode {
			case "empty-file":
				if os.WriteFile(path, nil, 0o600) != nil {
					t.Fatal("cannot prepare empty source")
				}
			case "unset-configured-environment":
				cfg.AuthnConfiguration.OidcTokenFilePath = ""
				cfg.AuthnConfiguration.OidcTokenFilePathEnvVarName = "IDAAS_LIVE_UNSET_SOURCE"
				t.Setenv("IDAAS_LIVE_UNSET_SOURCE", "")
			case "wrong-audience":
				cfg.AuthnConfiguration.OidcTokenFilePath = f.WrongAudienceFile
				localFailure = false
			case "wrong-subject":
				cfg.AuthnConfiguration.OidcTokenFilePath = f.WrongSubjectFile
				localFailure = false
			case "tampered-signature":
				parts := strings.Split(localReadToken(t, f.ValidFile), ".")
				if len(parts) != 3 {
					t.Fatal("invalid API-server-issued test fixture")
				}
				replacement := "A"
				if strings.HasPrefix(parts[2], replacement) {
					replacement = "B"
				}
				parts[2] = replacement + parts[2][1:]
				if os.WriteFile(path, []byte(strings.Join(parts, ".")), 0o600) != nil {
					t.Fatal("cannot prepare modified signature")
				}
				localFailure = false
			}
			o, err := initLiveKubernetes(t, cfg)
			if err == nil {
				t.Fatal("invalid SA unexpectedly initialized the SDK")
			}
			requests, accepted, _ := o.snapshot()
			if localFailure {
				if requests != 0 {
					t.Fatal("invalid source made an HTTP authentication request")
				}
			} else {
				var oauth *sdkerrors.OAuth2Error
				if requests != 1 || accepted != 0 || !errors.As(err, &oauth) || oauth.HTTPStatus < 400 || oauth.HTTPStatus >= 500 {
					t.Fatal("invalid SA did not receive a real IDaaS OAuth rejection")
				}
			}
			if _, e := factory.GetIDaaSCredentialProvider(); e == nil {
				t.Fatal("failed SA authentication exposed a ready factory")
			}
		})
	}
	t.Run("atomic-file-replacement-same-provider", func(t *testing.T) {
		cfg := f.ClientConfig.Clone()
		path := filepath.Join(t.TempDir(), "active-sa")
		write := func(source string) {
			t.Helper()
			if os.WriteFile(path+".next", []byte(localReadToken(t, source)), 0o600) != nil || os.Rename(path+".next", path) != nil {
				t.Fatal("cannot atomically replace protected SA file")
			}
		}
		write(f.ValidFile)
		cfg.AuthnConfiguration.OidcTokenFilePath = path
		o, err := initLiveKubernetes(t, cfg)
		if err != nil {
			t.Fatal("initial file-backed SA authentication failed")
		}
		p := requireLiveKubernetesProvider(t)
		first := liveKubernetesCredential(t, p, cfg.Scope)
		write(f.RotatedFile)
		invalidator, ok := p.(interface{ Invalidate() })
		if !ok {
			t.Fatal("provider does not expose invalidation")
		}
		invalidator.Invalidate()
		next := liveKubernetesCredential(t, p, cfg.Scope)
		requests, accepted, hash := o.snapshot()
		if requests != 2 || accepted != 2 || hash != sha256.Sum256([]byte(localReadToken(t, f.RotatedFile))) || next.GetAccessToken() == first.GetAccessToken() {
			t.Fatal("same provider did not use the replaced SA for a real IDaaS exchange")
		}
	})
}

func TestLiveKubernetesNaturalRotation(t *testing.T) {
	f := loadLiveKubernetesFixture(t)
	if os.Getenv("IDAAS_LOCAL_K8S_ROTATION") != "on" {
		t.Skip("enable natural-time real IDaaS and kubelet rotation")
	}
	initialSA := localReadToken(t, constants.K8sServiceAccountTokenPath)
	claims := &jwt.RegisteredClaims{}
	if _, _, err := new(jwt.Parser).ParseUnverified(initialSA, claims); err != nil || claims.ExpiresAt == nil {
		t.Fatal("cannot inspect original projected SA expiry")
	}
	o, err := initLiveKubernetes(t, f.ClientConfig.Clone())
	if err != nil {
		t.Fatal("real IDaaS initial Kubernetes authentication failed")
	}
	p := requireLiveKubernetesProvider(t)
	first := liveKubernetesCredential(t, p, f.ClientConfig.Scope)
	oldExpiry := first.ExpirationTime()
	if remaining := time.Until(oldExpiry); remaining <= 0 || remaining > 25*time.Minute || claims.ExpiresAt.Time.After(oldExpiry) {
		t.Fatal("natural rotation deadlines are outside the test budget")
	}
	initialHash := sha256.Sum256([]byte(initialSA))
	changed, refreshed := false, false
	started, lastProgress := time.Now(), time.Time{}
	ctx, cancel := context.WithDeadline(context.Background(), oldExpiry.Add(30*time.Second))
	defer cancel()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	t.Log("LOCAL_K8S_STAGE=real_idaas_initial")
	for {
		select {
		case <-ctx.Done():
			t.Fatal("real IDaaS natural rotation timed out")
		case <-ticker.C:
			current := liveKubernetesCredential(t, p, f.ClientConfig.Scope)
			if !changed && localReadToken(t, constants.K8sServiceAccountTokenPath) != initialSA {
				changed = true
				t.Log("LOCAL_K8S_STAGE=kubelet_replaced_projected_token")
			}
			_, accepted, hash := o.snapshot()
			if current.GetAccessToken() != first.GetAccessToken() && !refreshed {
				if !changed || accepted < 2 || hash == initialHash || !time.Now().Before(oldExpiry) {
					t.Fatal("real IDaaS refresh did not use a new SA before old credential expiry")
				}
				refreshed = true
				t.Log("LOCAL_K8S_STAGE=real_idaas_refreshed_with_rotated_sa")
			}
			if lastProgress.IsZero() || time.Since(lastProgress) >= 30*time.Second {
				t.Log("LOCAL_K8S_PROGRESS_SECONDS=" + strconv.Itoa(int(time.Since(started).Seconds())))
				lastProgress = time.Now()
			}
			if time.Now().After(oldExpiry.Add(2 * time.Second)) {
				if !changed || !refreshed {
					t.Fatal("real IDaaS and kubelet rotation did not cross the original credential expiry")
				}
				t.Log("LOCAL_K8S_STAGE=crossed_real_idaas_and_original_sa_expiry")
				expiredPath := filepath.Join(t.TempDir(), "expired-original-sa")
				if os.WriteFile(expiredPath, []byte(initialSA), 0o600) != nil {
					t.Fatal("cannot prepare expired original SA")
				}
				cfg := f.ClientConfig.Clone()
				cfg.AuthnConfiguration.OidcTokenFilePath = expiredPath
				expiredObserver, rejectErr := initLiveKubernetes(t, cfg)
				var oauth *sdkerrors.OAuth2Error
				requests, accepted, _ := expiredObserver.snapshot()
				if requests != 1 || accepted != 0 || !errors.As(rejectErr, &oauth) || oauth.HTTPStatus < 400 || oauth.HTTPStatus >= 500 {
					t.Fatal("real IDaaS did not reject the expired API-server-signed original SA")
				}
				t.Log("LOCAL_K8S_STAGE=real_idaas_rejected_expired_original_sa")
				return
			}
		}
	}
}

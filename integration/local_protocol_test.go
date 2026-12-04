//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/implementation"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/implementation/authentication"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
)

// These are real loopback HTTP/file/timer tests with synthetic protocol peers,
// not real IDaaS or an interactive IdP. No external credentials are loaded.
func requireLocalProtocol(t *testing.T) {
	t.Helper()
	if os.Getenv("IDAAS_IT_LOCAL_PROTOCOL") != "on" {
		t.Skip("requires explicit local synthetic-protocol opt-in")
	}
}

type localProtocolLogger struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *localProtocolLogger) record(msg string, kv []interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintln(&l.text, msg, kv)
}
func (l *localProtocolLogger) Debug(_ context.Context, m string, kv ...interface{}) { l.record(m, kv) }
func (l *localProtocolLogger) Info(_ context.Context, m string, kv ...interface{})  { l.record(m, kv) }
func (l *localProtocolLogger) Warn(_ context.Context, m string, kv ...interface{})  { l.record(m, kv) }
func (l *localProtocolLogger) Error(_ context.Context, m string, kv ...interface{}) { l.record(m, kv) }
func (l *localProtocolLogger) contains(value string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Contains(l.text.String(), value)
}
func captureLocalProtocolLogs(t *testing.T) *localProtocolLogger {
	t.Helper()
	l := &localProtocolLogger{}
	old := logger.Default()
	logger.SetDefault(l)
	t.Cleanup(func() { logger.SetDefault(old) })
	return l
}

func localProtocolJSON(w http.ResponseWriter, status int, value interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func localHumanProvider(t *testing.T, server *httptest.Server, cacheFile string, base context.Context, handler func(string, string)) *authentication.HumanFederatedOidcTokenProvider {
	t.Helper()
	t.Setenv(constants.EnvHumanCredentialCachePathKey, cacheFile)
	client := sdkhttp.NewDefaultHttpClient(1000, 1500)
	t.Cleanup(client.CloseIdleConnections)
	p := authentication.NewHumanFederatedOidcTokenProvider("local-instance", "local-client", server.URL+"/token", server.URL+"/device", enums.StaleValueBehaviorBlock, "openid offline_access", client).
		WithFailureMode(enums.FailureModeStrict).WithBaseContext(base).WithUserCodeHandler(handler)
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestLocalProtocolHumanRefreshAndFallback(t *testing.T) {
	requireLocalProtocol(t)
	for _, mode := range []string{"refresh-success-omits-refresh-token", "invalid-grant-fallback", "invalid-client-no-fallback", "server-error-no-fallback"} {
		t.Run(mode, func(t *testing.T) {
			logs := captureLocalProtocolLogs(t)
			const refreshSecret = "opaque-local-renewal-value-7G2J93Q5"
			const shortCode = "LOCAL-SHORT-CODE-9287"
			var devices, refreshes, callbacks int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.ParseForm() != nil || r.Form.Get("client_id") != "local-client" {
					localProtocolJSON(w, 400, map[string]string{"error": "invalid_request"})
					return
				}
				if r.URL.Path == "/device" {
					n := atomic.AddInt32(&devices, 1)
					if r.Form.Get("scope") != "openid offline_access" {
						t.Error("device authorization did not preserve requested scope")
					}
					localProtocolJSON(w, 200, map[string]interface{}{"device_code": fmt.Sprintf("device-%d", n), "user_code": shortCode, "verification_uri": "https://local-device.invalid/verify", "verification_uri_complete": "https://local-device.invalid/verify?user_code=" + shortCode, "expires_in": 20, "interval": 1})
					return
				}
				if r.URL.Path != "/token" {
					w.WriteHeader(404)
					return
				}
				if r.Form.Get("grant_type") == "refresh_token" {
					atomic.AddInt32(&refreshes, 1)
					if r.Form.Get("refresh_token") != refreshSecret {
						t.Error("refresh request did not retain the granted refresh token")
					}
					switch mode {
					case "invalid-grant-fallback":
						localProtocolJSON(w, 400, map[string]string{"error": "invalid_grant", "error_description": "upstream rejected " + refreshSecret})
					case "invalid-client-no-fallback":
						localProtocolJSON(w, 401, map[string]string{"error": "invalid_client", "error_description": "upstream rejected " + refreshSecret})
					case "server-error-no-fallback":
						localProtocolJSON(w, 503, map[string]string{"error": "temporarily_unavailable", "error_description": "upstream rejected " + refreshSecret})
					default:
						localProtocolJSON(w, 200, map[string]interface{}{"access_token": "local-human-refreshed", "expires_in": 3600, "token_type": "Bearer", "scope": "openid offline_access"})
					}
					return
				}
				if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" || !strings.HasPrefix(r.Form.Get("device_code"), "device-") {
					t.Error("invalid device polling form")
				}
				token, ttl := "local-human-initial", 6
				if atomic.LoadInt32(&devices) > 1 {
					token, ttl = "local-human-fallback", 3600
				}
				localProtocolJSON(w, 200, map[string]interface{}{"access_token": token, "refresh_token": refreshSecret, "expires_in": ttl, "token_type": "Bearer", "scope": "openid offline_access"})
			}))
			t.Cleanup(server.Close)
			cacheDir := filepath.Join(t.TempDir(), "private")
			if err := os.Mkdir(cacheDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cacheFile := filepath.Join(cacheDir, "human.json")
			p := localHumanProvider(t, server, cacheFile, context.Background(), func(uri, code string) {
				if !strings.Contains(uri, shortCode) || code != shortCode {
					t.Error("user-code handler did not receive the complete verification URI")
				}
				atomic.AddInt32(&callbacks, 1)
			})
			first, err := p.GetCredential()
			if err != nil || first == nil || first.GetAccessToken() != "local-human-initial" {
				t.Fatal("local device flow did not issue the initial credential")
			}
			info, err := os.Stat(cacheFile)
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatal("human cache was not written with private permissions")
			}
			deadline := time.Now().Add(12 * time.Second)
			for {
				value, getErr := p.GetCredential()
				if mode == "invalid-client-no-fallback" || mode == "server-error-no-fallback" {
					if getErr != nil {
						if value != nil || atomic.LoadInt32(&devices) != 1 || atomic.LoadInt32(&callbacks) != 1 || atomic.LoadInt32(&refreshes) != 1 {
							t.Fatal("transient or client-auth error unexpectedly repeated device authorization")
						}
						break
					}
				} else if value != nil && value.GetAccessToken() != first.GetAccessToken() {
					if getErr != nil || value.GetRefreshToken() != refreshSecret || atomic.LoadInt32(&refreshes) != 1 {
						t.Fatal("natural refresh lost its refresh token or repeated the refresh grant")
					}
					expectedDevices := int32(1)
					if mode == "invalid-grant-fallback" {
						expectedDevices = 2
					}
					if atomic.LoadInt32(&devices) != expectedDevices || atomic.LoadInt32(&callbacks) != expectedDevices {
						t.Fatal("invalid_grant fallback did not match its device authorization contract")
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("natural-time human refresh did not complete")
				}
				time.Sleep(20 * time.Millisecond)
			}
			if logs.contains(refreshSecret) || logs.contains(shortCode) {
				t.Fatal("device short code or opaque refresh credential appeared in automatic logs")
			}
			_ = p.Close()
			if mode == "refresh-success-omits-refresh-token" || mode == "invalid-grant-fallback" {
				before := atomic.LoadInt32(&devices) + atomic.LoadInt32(&refreshes)
				restarted := localHumanProvider(t, server, cacheFile, context.Background(), func(string, string) { t.Error("valid disk cache unexpectedly prompted for authorization") })
				value, e := restarted.GetCredential()
				if e != nil || value == nil || value.GetRefreshToken() != refreshSecret || atomic.LoadInt32(&devices)+atomic.LoadInt32(&refreshes) != before {
					t.Fatal("a fresh provider did not reuse the bound human disk cache")
				}
			}
		})
	}
}

func TestLocalProtocolDevicePolling(t *testing.T) {
	requireLocalProtocol(t)
	for _, mode := range []string{"pending-and-slow-down", "access-denied", "expired-token", "cancel-lifecycle"} {
		t.Run(mode, func(t *testing.T) {
			logs := captureLocalProtocolLogs(t)
			var polls int32
			var mu sync.Mutex
			var times []time.Time
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ParseForm() != nil {
					w.WriteHeader(400)
					return
				}
				if r.URL.Path == "/device" {
					localProtocolJSON(w, 200, map[string]interface{}{"device_code": "local-device", "user_code": "LOCAL-POLL-CODE", "verification_uri": "https://local-device.invalid/verify", "expires_in": 20, "interval": 1})
					return
				}
				mu.Lock()
				times = append(times, time.Now())
				mu.Unlock()
				n := atomic.AddInt32(&polls, 1)
				if mode == "pending-and-slow-down" && n == 3 {
					localProtocolJSON(w, 200, map[string]interface{}{"access_token": "local-polled", "refresh_token": "local-polled-refresh", "expires_in": 3600, "token_type": "Bearer"})
					return
				}
				code := "authorization_pending"
				switch mode {
				case "access-denied":
					code = "access_denied"
				case "expired-token":
					code = "expired_token"
				case "pending-and-slow-down":
					if n == 2 {
						code = "slow_down"
					}
				}
				localProtocolJSON(w, 400, map[string]string{"error": code})
			}))
			t.Cleanup(server.Close)
			base, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			shown := make(chan struct{}, 1)
			p := localHumanProvider(t, server, filepath.Join(t.TempDir(), "human.json"), base, func(string, string) { shown <- struct{}{} })
			if mode == "cancel-lifecycle" {
				go func() {
					select {
					case <-shown:
						cancel()
					case <-base.Done():
					}
				}()
			}
			value, err := p.GetCredentialWithContext(base)
			switch mode {
			case "pending-and-slow-down":
				mu.Lock()
				validTiming := len(times) == 3 && times[2].Sub(times[1]) >= 5500*time.Millisecond
				mu.Unlock()
				if err != nil || value == nil || value.GetAccessToken() != "local-polled" || !validTiming {
					t.Fatal("slow_down did not extend the real polling interval")
				}
			case "cancel-lifecycle":
				if value != nil || !errors.Is(err, context.Canceled) || atomic.LoadInt32(&polls) != 0 {
					t.Fatal("lifecycle cancellation did not stop pending device authorization")
				}
			default:
				var oauth *sdkerrors.OAuth2Error
				if value != nil || !errors.As(err, &oauth) || atomic.LoadInt32(&polls) != 1 {
					t.Fatal("denied or expired device authorization did not terminate polling")
				}
			}
			if logs.contains("LOCAL-POLL-CODE") || logs.contains("local-device&") {
				t.Fatal("device authorization material appeared in automatic logs")
			}
		})
	}
}

func TestLocalProtocolOIDCFilePermissions(t *testing.T) {
	requireLocalProtocol(t)
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX file permission semantics")
	}
	for _, permission := range []os.FileMode{0o600, 0o644, 0o000} {
		t.Run(fmt.Sprintf("mode-%04o", permission), func(t *testing.T) {
			if permission == 0 && os.Geteuid() == 0 {
				t.Skip("root bypasses ordinary file read permissions")
			}
			logs := captureLocalProtocolLogs(t)
			const source = "opaque-local-file-value-X9287"
			path := filepath.Join(t.TempDir(), "source")
			if os.WriteFile(path, []byte(source), 0o600) != nil || os.Chmod(path, permission) != nil {
				t.Fatal("cannot prepare protected file permission fixture")
			}
			p := authentication.NewFileOidcTokenProvider(path)
			value, err := p.GetOidcToken()
			if permission == 0 {
				if err == nil || value != "" || !errors.Is(err, os.ErrPermission) {
					t.Fatal("an unreadable credential file did not fail with a permission cause")
				}
			} else {
				if err != nil || value != source || logs.contains("insecure_permission") != (permission == 0o644) {
					t.Fatal("OIDC file permission warning contract was not preserved")
				}
			}
			if logs.contains(source) {
				t.Fatal("credential file contents appeared in automatic logs")
			}
		})
	}
}

func TestLocalProtocolMachineNaturalFailureRecovery(t *testing.T) {
	requireLocalProtocol(t)
	for _, mode := range []enums.FailureMode{enums.FailureModeStrict, enums.FailureModeLenient} {
		t.Run(string(mode), func(t *testing.T) {
			captureLocalProtocolLogs(t)
			var failure, calls, rejected int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := atomic.AddInt32(&calls, 1)
				id, secret, ok := r.BasicAuth()
				if !ok || id != "local-machine" || secret != "local-machine-secret" {
					t.Error("machine authentication changed on the real HTTP wire")
				}
				if atomic.LoadInt32(&failure) != 0 {
					atomic.AddInt32(&rejected, 1)
					localProtocolJSON(w, 401, map[string]string{"error": "invalid_client"})
					return
				}
				localProtocolJSON(w, 200, map[string]interface{}{"access_token": fmt.Sprintf("local-machine-%d", n), "expires_in": 6, "token_type": "Bearer", "scope": "read"})
			}))
			t.Cleanup(server.Close)
			t.Setenv("IDAAS_LOCAL_MACHINE_SECRET", "local-machine-secret")
			cfg := &config.IDaaSClientConfig{ClientId: "local-machine", InstanceId: "local-instance", TokenEndpoint: server.URL + "/token", Scope: "urn:local:protocol|read", FailureMode: mode, AuthnConfiguration: &config.IdentityAuthenticationConfiguration{IdentityType: enums.AuthenticationIdentityClient, AuthnMethod: enums.TokenAuthnMethodClientSecretBasic, ClientSecretEnvVarName: "IDAAS_LOCAL_MACHINE_SECRET"}}
			client := sdkhttp.NewDefaultHttpClient(1000, 1500)
			t.Cleanup(client.CloseIdleConnections)
			p := implementation.NewIDaaSMachineCredentialProvider(cfg, enums.StaleValueBehaviorRefresh, client)
			t.Cleanup(func() { _ = p.Close() })
			first, err := p.GetCredential()
			if err != nil || first == nil {
				t.Fatal("local machine warmup failed")
			}
			response := first.(*credential.IDaaSTokenResponse)
			atomic.StoreInt32(&failure, 1)
			sawStrictFailure := false
			for time.Now().Before(response.ExpirationTime().Add(100 * time.Millisecond)) {
				value, e := p.GetCredential()
				if value != nil && !time.Now().Before(response.ExpirationTime()) {
					t.Fatal("machine provider delivered an expired credential")
				}
				if e != nil && time.Now().Before(response.ExpirationTime()) {
					if mode == enums.FailureModeLenient {
						t.Fatal("LENIENT discarded a still-valid cached credential")
					}
					sawStrictFailure = true
				}
				time.Sleep(20 * time.Millisecond)
			}
			if value, e := p.GetCredential(); value != nil || e == nil || atomic.LoadInt32(&rejected) == 0 || (mode == enums.FailureModeStrict && !sawStrictFailure) {
				t.Fatal("natural hard expiry or STRICT refresh failure policy was not enforced")
			}
			count := atomic.LoadInt32(&calls)
			for i := 0; i < 3; i++ {
				_, _ = p.GetCredential()
			}
			if atomic.LoadInt32(&calls) != count {
				t.Fatal("failure backoff generated duplicate wire requests")
			}
			atomic.StoreInt32(&failure, 0)
			deadline := time.Now().Add(16 * time.Second)
			for {
				value, e := p.GetCredential()
				if e == nil && value != nil && value.GetAccessToken() != first.GetAccessToken() {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("same machine provider did not recover after natural failure backoff")
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
}

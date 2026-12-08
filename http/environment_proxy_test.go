package http

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
)

type proxyWarnCapture struct {
	mu   sync.Mutex
	msgs []string
}

func (c *proxyWarnCapture) Debug(context.Context, string, ...interface{}) {}
func (c *proxyWarnCapture) Info(context.Context, string, ...interface{})  {}
func (c *proxyWarnCapture) Error(context.Context, string, ...interface{}) {}
func (c *proxyWarnCapture) Warn(_ context.Context, msg string, _ ...interface{}) {
	c.mu.Lock()
	c.msgs = append(c.msgs, msg)
	c.mu.Unlock()
}

func boolPtr(v bool) *bool {
	return &v
}

func strPtr(v string) *string {
	return &v
}

func unsetProxyEnv(t *testing.T, key string) {
	t.Helper()
	prev, had := os.LookupEnv(key)
	t.Cleanup(func() {
		if had {
			_ = os.Setenv(key, prev)
		} else {
			_ = os.Unsetenv(key)
		}
	})
	_ = os.Unsetenv(key)
}

func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"IDAAS_USE_HTTPS_PROXY", "idaas_use_https_proxy",
		"IDAAS_HTTPS_PROXY", "idaas_https_proxy",
		"IDAAS_NO_PROXY", "idaas_no_proxy",
		"USE_HTTPS_PROXY", "use_https_proxy",
		"HTTPS_PROXY", "https_proxy",
		"HTTP_PROXY", "http_proxy",
		"NO_PROXY", "no_proxy",
	} {
		unsetProxyEnv(t, key)
	}
}

func TestEnvironmentProxy_OptInAndCasePrecedence(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("HTTPS_PROXY", "http://upper-proxy.invalid:3128")
	t.Setenv("https_proxy", "http://lower-proxy.invalid:3130")
	t.Setenv("IDAAS_HTTPS_PROXY", "http://ignored-idaas-proxy.invalid:3129")
	t.Setenv("HTTP_PROXY", "http://ignored-http.invalid:3128")
	t.Setenv("IDAAS_NO_PROXY", "*")
	t.Setenv("NO_PROXY", "*")
	t.Setenv("no_proxy", "*")

	// Without IDAAS_USE_HTTPS_PROXY or UseEnvProxy, HTTPS_PROXY stays direct.
	defaultClient := NewDefaultHttpClientWithConfig(&config.HttpConfiguration{})
	defer defaultClient.CloseIdleConnections()
	if defaultClient.client.Transport.(*stdhttp.Transport).Proxy != nil {
		t.Fatal("proxy must remain disabled when neither switch nor UseEnvProxy is enabled")
	}

	disabled := newTestProxyClient(&config.HttpConfiguration{}, &config.ProxyConfiguration{UseEnvProxy: boolPtr(false)})
	defer disabled.CloseIdleConnections()
	if disabled.client.Transport.(*stdhttp.Transport).Proxy != nil {
		t.Fatal("proxy must remain disabled when UseEnvProxy is false")
	}

	enabled := newTestProxyClient(&config.HttpConfiguration{
		ConnectTimeout: 2000,
		ReadTimeout:    3000,
	}, &config.ProxyConfiguration{UseEnvProxy: boolPtr(true)})
	defer enabled.CloseIdleConnections()

	// Snapshot at client creation: later mutations do not change routing.
	t.Setenv("HTTPS_PROXY", "http://later-proxy.invalid:9999")

	proxyFn := enabled.client.Transport.(*stdhttp.Transport).Proxy
	if proxyFn == nil {
		t.Fatal("expected proxy function when UseEnvProxy is true")
	}

	for _, tc := range []struct {
		rawURL   string
		wantHost string
	}{
		{"https://token.example.invalid/token", "upper-proxy.invalid:3128"},
		{"https://token.example.invalid:443/token", "upper-proxy.invalid:3128"},
		{"https://pam.example.invalid/sts", "upper-proxy.invalid:3128"},
		{"http://service.example.invalid/path", ""},
	} {
		req, err := stdhttp.NewRequest(stdhttp.MethodGet, tc.rawURL, stdhttp.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		got, err := proxyFn(req)
		if err != nil {
			t.Fatalf("%s: unexpected proxy error: %v", tc.rawURL, err)
		}
		gotHost := ""
		if got != nil {
			gotHost = got.Host
		}
		if gotHost != tc.wantHost {
			t.Errorf("%s: proxy host = %q, want %q", tc.rawURL, gotHost, tc.wantHost)
		}
	}
}

func TestEnvironmentProxy_IgnoredVarsAndLowercaseFallback(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("USE_HTTPS_PROXY", "true")
	t.Setenv("IDAAS_HTTPS_PROXY", "http://ignored-idaas-proxy.invalid:3129")
	t.Setenv("HTTP_PROXY", "http://ignored-http.invalid:3128")
	t.Setenv("http_proxy", "http://ignored-http-lower.invalid:3128")
	t.Setenv("IDAAS_NO_PROXY", "*")
	t.Setenv("NO_PROXY", "*")
	t.Setenv("no_proxy", "*")

	unprefixedSwitch, err := NewDefaultHttpClientWithConfigE(nil)
	if err != nil {
		t.Fatalf("unexpected error with unprefixed USE_HTTPS_PROXY: %v", err)
	}
	defer unprefixedSwitch.CloseIdleConnections()
	if unprefixedSwitch.client.Transport.(*stdhttp.Transport).Proxy != nil {
		t.Fatal("unprefixed USE_HTTPS_PROXY must be ignored when IDAAS_USE_HTTPS_PROXY is unset")
	}

	idaasAddressIgnored := newTestProxyClient(&config.HttpConfiguration{}, &config.ProxyConfiguration{UseEnvProxy: boolPtr(true)})
	defer idaasAddressIgnored.CloseIdleConnections()
	if idaasAddressIgnored.client.Transport.(*stdhttp.Transport).Proxy != nil {
		t.Fatal("IDAAS_HTTPS_PROXY must be ignored when HTTPS_PROXY and https_proxy are unset")
	}

	// Lowercase fallback works with warning.
	capture := &proxyWarnCapture{}
	prevLogger := logger.Default()
	logger.SetDefault(capture)
	t.Cleanup(func() { logger.SetDefault(prevLogger) })

	clearProxyEnv(t)
	t.Setenv("idaas_use_https_proxy", "true")
	t.Setenv("https_proxy", "http://lower-proxy.invalid:3130")
	lowerClient, err := NewDefaultHttpClientWithConfigE(nil)
	if err != nil {
		t.Fatalf("unexpected error with lowercase env vars: %v", err)
	}
	defer lowerClient.CloseIdleConnections()
	req, _ := stdhttp.NewRequest(stdhttp.MethodGet, "https://token.example.invalid/token", stdhttp.NoBody)
	got, err := lowerClient.client.Transport.(*stdhttp.Transport).Proxy(req)
	if err != nil || got == nil || got.Host != "lower-proxy.invalid:3130" {
		t.Fatalf("expected lowercase fallback proxy, got=%v err=%v", got, err)
	}
	if len(capture.msgs) < 2 {
		t.Fatalf("expected 2 lowercase warnings, got %v", capture.msgs)
	}

	// Empty uppercase overrides lowercase without warning.
	capture.msgs = nil
	t.Setenv("IDAAS_USE_HTTPS_PROXY", "")
	t.Setenv("HTTPS_PROXY", "")
	overrideClient, err := NewDefaultHttpClientWithConfigE(nil)
	if err != nil {
		t.Fatalf("unexpected error when empty uppercase overrides lowercase: %v", err)
	}
	defer overrideClient.CloseIdleConnections()
	if overrideClient.client.Transport.(*stdhttp.Transport).Proxy != nil {
		t.Fatal("empty uppercase IDAAS_USE_HTTPS_PROXY must override lowercase and stay direct")
	}
	if len(capture.msgs) != 0 {
		t.Fatalf("expected no warning when uppercase overrides lowercase, got %v", capture.msgs)
	}
}

func TestEnvironmentProxy_InstanceMetadataRemainsDirect(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("HTTP_PROXY", "http://ignored.invalid:3128")
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3129")

	client := newTestProxyClient(&config.HttpConfiguration{}, &config.ProxyConfiguration{UseEnvProxy: boolPtr(true)})
	defer client.CloseIdleConnections()
	proxyFn := client.client.Transport.(*stdhttp.Transport).Proxy

	for _, scheme := range []string{"http", "https"} {
		for _, host := range []string{
			"100.100.100.200",
			"169.254.169.254",
			"[fd00:ec2::254]",
			"[fd00:0ec2:0:0:0:0:0:0254]",
			"[fd20:ce::254]",
			"metadata.tencentyun.com",
			"METADATA.TENCENTYUN.COM.",
			"metadata.google.internal",
			"METADATA.GOOGLE.INTERNAL.",
			"169.254.0.23",
			"169.254.10.10",
		} {
			req, err := stdhttp.NewRequest(stdhttp.MethodGet, scheme+"://"+host+"/latest/meta-data/", stdhttp.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			got, err := proxyFn(req)
			if err != nil || got != nil {
				t.Errorf("%s://%s must remain direct, got=%v err=%v", scheme, host, got, err)
			}
		}
	}

	req, _ := stdhttp.NewRequest(stdhttp.MethodGet, "https://metadata.tencentyun.com.example.invalid/", stdhttp.NoBody)
	if got, err := proxyFn(req); err != nil || got == nil {
		t.Fatalf("non-metadata suffix host should use proxy, got=%v err=%v", got, err)
	}
}

func TestEnvironmentProxy_InvalidProxyConfigReturnsProxyErrorWithoutLeaks(t *testing.T) {
	const proxySecret = "proxy-secret-never-leak"
	for _, rawProxy := range []string{
		"socks5://user:" + proxySecret + "@proxy.invalid:1080",
		"://bad-url-" + proxySecret,
		"http:///missing-host-" + proxySecret,
	} {
		clearProxyEnv(t)
		t.Setenv("HTTPS_PROXY", rawProxy)

		client := newTestProxyClient(&config.HttpConfiguration{
			ConnectTimeout: 2000,
			ReadTimeout:    2000,
		}, &config.ProxyConfiguration{UseEnvProxy: boolPtr(true)})
		_, err := client.ExecuteContext(context.Background(), &domain.HttpRequest{
			Method: enums.HttpMethodGet,
			URL:    "https://token.example.invalid/token",
		})
		client.CloseIdleConnections()
		if !sdkerrors.HasCode(err, constants.ProxyError) {
			t.Fatalf("proxy %q: expected ProxyError, got %v", rawProxy, err)
		}
		if strings.Contains(err.Error(), proxySecret) {
			t.Fatalf("proxy %q: error leaked secret: %v", rawProxy, err)
		}
	}
}

func TestEnvironmentProxy_LoopbackCONNECTEndToEnd(t *testing.T) {
	const appSecret = "app-secret-e2e"
	const proxyPass = "proxy-pass-e2e"

	for _, tc := range []struct {
		name     string
		mode     string
		wantCode string
	}{
		{name: "connect_success", mode: "ok"},
		{name: "proxy_rejected_407", mode: "reject407", wantCode: constants.ProxyError},
		{name: "proxy_unreachable", mode: "unreachable", wantCode: constants.ProxyError},
		{name: "target_untrusted_cert", mode: "untrusted_cert", wantCode: constants.TlsHandshakeFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var peerCalls, proxyCalls int32
			peer := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				atomic.AddInt32(&peerCalls, 1)
				if r.Header.Get("Proxy-Authorization") != "" {
					t.Error("Proxy-Authorization leaked to target origin")
				}
				_, _ = io.WriteString(w, "ok")
			}))
			peer.Config.ErrorLog = log.New(io.Discard, "", 0)
			peer.StartTLS()
			t.Cleanup(peer.Close)

			targetAddr := peer.Listener.Addr().String()
			var mu sync.Mutex
			conns := make(map[net.Conn]struct{})
			proxy := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				atomic.AddInt32(&proxyCalls, 1)
				wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("proxy-user:"+proxyPass))
				if r.Method != stdhttp.MethodConnect || r.Host != targetAddr || r.Header.Get("Proxy-Authorization") != wantAuth {
					w.WriteHeader(stdhttp.StatusBadRequest)
					return
				}
				if tc.mode == "reject407" {
					w.WriteHeader(stdhttp.StatusProxyAuthRequired)
					return
				}
				upstream, err := net.DialTimeout("tcp", targetAddr, time.Second)
				if err != nil {
					w.WriteHeader(stdhttp.StatusBadGateway)
					return
				}
				defer upstream.Close()
				conn, brw, err := w.(stdhttp.Hijacker).Hijack()
				if err != nil {
					return
				}
				defer conn.Close()
				mu.Lock()
				conns[conn], conns[upstream] = struct{}{}, struct{}{}
				mu.Unlock()
				defer func() {
					mu.Lock()
					delete(conns, conn)
					delete(conns, upstream)
					mu.Unlock()
				}()
				_, _ = brw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
				_ = brw.Flush()
				done := make(chan struct{})
				go func() {
					defer close(done)
					_, _ = io.Copy(upstream, brw)
					_ = upstream.Close()
				}()
				_, _ = io.Copy(conn, upstream)
				_ = conn.Close()
				<-done
			}))
			t.Cleanup(func() {
				mu.Lock()
				for c := range conns {
					_ = c.Close()
				}
				mu.Unlock()
				proxy.Close()
			})

			proxyAddr := proxy.URL
			if tc.mode == "unreachable" {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				closedAddr := ln.Addr().String()
				_ = ln.Close()
				proxyAddr = "http://" + closedAddr
			}
			parsedProxy, err := url.Parse(proxyAddr)
			if err != nil {
				t.Fatal(err)
			}
			parsedProxy.User = url.UserPassword("proxy-user", proxyPass)

			clearProxyEnv(t)
			t.Setenv("HTTPS_PROXY", parsedProxy.String())

			client := newTestProxyClient(&config.HttpConfiguration{
				ConnectTimeout: 2000,
				ReadTimeout:    2000,
			}, &config.ProxyConfiguration{UseEnvProxy: boolPtr(true)})
			t.Cleanup(client.CloseIdleConnections)
			if tc.mode != "untrusted_cert" {
				roots := x509.NewCertPool()
				roots.AddCert(peer.Certificate())
				client.client.Transport.(*stdhttp.Transport).TLSClientConfig.RootCAs = roots
			}

			resp, err := client.ExecuteContext(context.Background(), &domain.HttpRequest{
				Method: enums.HttpMethodPost,
				URL:    peer.URL + "/token",
				Headers: map[string]string{
					"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("client:"+appSecret)),
				},
			})

			if tc.wantCode == "" {
				if err != nil || resp == nil || resp.StatusCode != 200 || string(resp.Body) != "ok" {
					t.Fatalf("expected 200 ok, got resp=%v err=%v", resp, err)
				}
				if atomic.LoadInt32(&peerCalls) != 1 {
					t.Fatalf("expected 1 peer call, got %d", peerCalls)
				}
				if atomic.LoadInt32(&proxyCalls) != 1 {
					t.Fatalf("proxyCalls = %d, want 1", proxyCalls)
				}
				return
			}

			if err == nil {
				t.Fatalf("expected error %s, got nil", tc.wantCode)
			}
			if !sdkerrors.HasCode(err, tc.wantCode) {
				t.Fatalf("expected code %s, got %v", tc.wantCode, err)
			}
			if strings.Contains(err.Error(), proxyPass) || strings.Contains(err.Error(), appSecret) {
				t.Fatalf("diagnostic leaked credentials: %v", err)
			}
			if tc.mode == "reject407" && atomic.LoadInt32(&proxyCalls) != 1 {
				t.Fatalf("proxy failure must not be retried, got %d proxy calls", proxyCalls)
			}
			if tc.mode != "untrusted_cert" && atomic.LoadInt32(&peerCalls) != 0 {
				t.Fatalf("unexpected direct fallback to peer: %d calls", peerCalls)
			}
			var httpErr *sdkerrors.HttpError
			if !errors.As(err, &httpErr) {
				t.Fatalf("expected *errors.HttpError in chain, got %T", err)
			}
		})
	}
}

func jsonHttpConfig(t *testing.T, payload string) *config.ProxyConfiguration {
	t.Helper()
	var cfg config.ProxyConfiguration
	if err := json.Unmarshal([]byte(payload), &cfg); err != nil {
		t.Fatalf("json.Unmarshal(%s): %v", payload, err)
	}
	return &cfg
}

func TestEnvironmentProxy_PrecedenceMatrixAndResolvedSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name              string
		cfg               *config.ProxyConfiguration
		envUseHttpsProxy  string
		wantProxyHost     string
		wantSnapshotState bool
	}{
		{
			name: "file_proxy_overrides_env_false",
			cfg: &config.ProxyConfiguration{
				UseHttpsProxy: boolPtr(true),
				HttpsProxy:    strPtr("http://file-proxy.invalid:3128"),
			},
			envUseHttpsProxy:  "false",
			wantProxyHost:     "file-proxy.invalid:3128",
			wantSnapshotState: true,
		},
		{
			name:              "programmatic_disable_overrides_env_true",
			cfg:               &config.ProxyConfiguration{UseHttpsProxy: boolPtr(false)},
			envUseHttpsProxy:  "true",
			wantProxyHost:     "",
			wantSnapshotState: false,
		},
		{
			name:              "json_file_disable_overrides_env_true_with_use_env_proxy_false",
			cfg:               jsonHttpConfig(t, `{"useHttpsProxy": false, "useEnvProxy": false}`),
			envUseHttpsProxy:  "true",
			wantSnapshotState: false,
		},
		{
			name:              "json_file_disable_overrides_explicit_url_and_environment",
			cfg:               jsonHttpConfig(t, `{"useHttpsProxy": false,"httpsProxy":"http://file-proxy.invalid:3128"}`),
			envUseHttpsProxy:  "true",
			wantProxyHost:     "",
			wantSnapshotState: false,
		},
		{
			name:             "empty_file_url_without_switch_follows_environment",
			cfg:              jsonHttpConfig(t, `{"httpsProxy":"  ","useEnvProxy":false}`),
			envUseHttpsProxy: "true", wantProxyHost: "env-proxy.invalid:3128", wantSnapshotState: true,
		}, {
			name:              "json_file_https_proxy_without_switch_falls_back_to_env_true",
			cfg:               jsonHttpConfig(t, `{"httpsProxy": "http://unused-file.invalid:3128"}`),
			envUseHttpsProxy:  "true",
			wantProxyHost:     "env-proxy.invalid:3128",
			wantSnapshotState: true,
		},
		{
			name:              "file_enable_without_proxy_url_stays_direct",
			cfg:               &config.ProxyConfiguration{UseHttpsProxy: boolPtr(true)},
			envUseHttpsProxy:  "true",
			wantProxyHost:     "",
			wantSnapshotState: false,
		},
		{
			name:              "env_switch_true_with_nil_config",
			cfg:               nil,
			envUseHttpsProxy:  "true",
			wantProxyHost:     "env-proxy.invalid:3128",
			wantSnapshotState: true,
		},
		{
			name:              "env_switch_true_when_file_has_only_timeouts",
			cfg:               &config.ProxyConfiguration{},
			envUseHttpsProxy:  "TRUE",
			wantProxyHost:     "env-proxy.invalid:3128",
			wantSnapshotState: true,
		},
		{
			name:              "env_switch_unset_defaults_direct",
			cfg:               nil,
			envUseHttpsProxy:  "",
			wantProxyHost:     "",
			wantSnapshotState: false,
		},
		{
			name:              "env_switch_false_direct",
			cfg:               nil,
			envUseHttpsProxy:  "false",
			wantProxyHost:     "",
			wantSnapshotState: false,
		},
		{
			name:              "legacy_use_env_proxy_true_overrides_unset_switch",
			cfg:               &config.ProxyConfiguration{UseEnvProxy: boolPtr(true)},
			envUseHttpsProxy:  "",
			wantProxyHost:     "env-proxy.invalid:3128",
			wantSnapshotState: true,
		},
		{
			name:              "legacy_use_env_proxy_false_overrides_env_true",
			cfg:               &config.ProxyConfiguration{UseEnvProxy: boolPtr(false)},
			envUseHttpsProxy:  "true",
			wantProxyHost:     "",
			wantSnapshotState: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearProxyEnv(t)
			if tc.envUseHttpsProxy != "" {
				t.Setenv("IDAAS_USE_HTTPS_PROXY", tc.envUseHttpsProxy)
			}
			t.Setenv("HTTPS_PROXY", "http://env-proxy.invalid:3128")
			t.Setenv("IDAAS_NO_PROXY", "*")
			t.Setenv("NO_PROXY", "*")

			client, err := NewDefaultHttpClientWithProxy(nil, tc.cfg)
			if err != nil {
				t.Fatalf("unexpected resolve error: %v", err)
			}
			defer client.CloseIdleConnections()

			snapshot := client.ResolvedProxyConfig()
			if snapshot == nil || snapshot.UseHttpsProxy == nil || *snapshot.UseHttpsProxy != tc.wantSnapshotState {
				t.Fatalf("unexpected ResolvedProxyConfig snapshot: %+v", snapshot)
			}

			proxyFn := client.client.Transport.(*stdhttp.Transport).Proxy
			checkTarget := func(rawURL string) string {
				if proxyFn == nil {
					return ""
				}
				req, _ := stdhttp.NewRequest(stdhttp.MethodGet, rawURL, stdhttp.NoBody)
				u, proxyErr := proxyFn(req)
				if proxyErr != nil {
					t.Fatalf("%s: unexpected proxy error: %v", rawURL, proxyErr)
				}
				if u == nil {
					return ""
				}
				return u.Host
			}

			if got := checkTarget("https://token.example.invalid/token"); got != tc.wantProxyHost {
				t.Errorf("token proxy host = %q, want %q", got, tc.wantProxyHost)
			}
			if got := checkTarget("https://pam.example1.invalid/sts"); got != tc.wantProxyHost {
				t.Errorf("pam proxy host = %q, want %q", got, tc.wantProxyHost)
			}

			// Passing a disabled snapshot back into another client must never fall back to env vars.
			if !tc.wantSnapshotState {
				t.Setenv("IDAAS_USE_HTTPS_PROXY", "true")
				nested, err := NewDefaultHttpClientWithProxy(nil, snapshot)
				if err != nil {
					t.Fatalf("unexpected resolve error from disabled snapshot: %v", err)
				}
				defer nested.CloseIdleConnections()
				if nested.client.Transport.(*stdhttp.Transport).Proxy != nil {
					t.Fatal("disabled ResolvedProxyConfig snapshot must stay direct even when env is later enabled")
				}
			}
		})
	}
}

func TestEnvironmentProxy_InvalidUseHttpsProxySwitchReturnsConfigError(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("IDAAS_USE_HTTPS_PROXY", "invalid")

	if _, err := NewDefaultHttpClientWithConfigE(nil); !sdkerrors.HasCode(err, constants.InvalidProxyConfiguration) {
		t.Fatalf("expected InvalidProxyConfiguration from NewDefaultHttpClientWithConfigE, got %v", err)
	}

	client := NewDefaultHttpClient(2000, 2000)
	defer client.CloseIdleConnections()
	if client.ResolvedProxyConfig() != nil {
		t.Fatal("无效代理配置不应被报告为直连")
	}
	_, err := client.ExecuteContext(context.Background(), &domain.HttpRequest{
		Method: enums.HttpMethodGet,
		URL:    "https://token.example.invalid/token",
	})
	if !sdkerrors.HasCode(err, constants.InvalidProxyConfiguration) {
		t.Fatalf("expected InvalidProxyConfiguration from ExecuteContext, got %v", err)
	}

	var nilClient *DefaultHttpClient
	if nilClient.ResolvedProxyConfig() != nil {
		t.Fatal("nil client ResolvedProxyConfig must return nil")
	}
}

func TestProxyConstructionRejectsMalformedURL(t *testing.T) {
	bad := "://invalid"
	client, err := NewDefaultHttpClientWithProxy(&config.HttpConfiguration{}, &config.ProxyConfiguration{UseHttpsProxy: boolPtr(true), HttpsProxy: &bad})
	if client != nil || !sdkerrors.HasCode(err, constants.InvalidProxyConfiguration) {
		t.Fatalf("应在构造时报告代理配置错误，实际为 %v", err)
	}
}

func TestProxyConnectPhaseTimeout(t *testing.T) {
	for _, secure := range []bool{false, true} {
		release := make(chan struct{})
		handler := stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) { <-release })
		var proxy *httptest.Server
		if secure {
			proxy = httptest.NewTLSServer(handler)
		} else {
			proxy = httptest.NewServer(handler)
		}
		func() {
			defer proxy.Close()
			defer close(release)
			client, err := NewDefaultHttpClientWithProxy(&config.HttpConfiguration{ConnectTimeout: 250, UnsafeIgnoreSSLCert: true}, &config.ProxyConfiguration{UseHttpsProxy: boolPtr(true), HttpsProxy: &proxy.URL})
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			_, err = client.Get("https://target.invalid/", nil)
			if !sdkerrors.HasCode(err, constants.ProxyConnectError) {
				t.Errorf("代理隧道等待超时分类错误，TLS=%v：%v", secure, err)
			}
		}()
	}
}

func newTestProxyClient(cfg *config.HttpConfiguration, proxy *config.ProxyConfiguration) *DefaultHttpClient {
	client, _ := newDefaultHttpClientWithConfig(cfg, proxy, false)
	return client
}

func TestEnvironmentProxyBareAddressAndInvalidSwitchBypass(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("IDAAS_USE_HTTPS_PROXY", "true")
	t.Setenv("HTTPS_PROXY", "proxy.example:3128")
	c, err := NewDefaultHttpClientWithConfigE(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	if snap := c.ResolvedProxyConfig(); snap.HttpsProxy == nil || *snap.HttpsProxy != "http://proxy.example:3128" {
		t.Fatalf("代理地址解析失败：%v", snap)
	}
	t.Setenv("IDAAS_USE_HTTPS_PROXY", "invalid")
	legacy := NewDefaultHttpClient(100, 100)
	defer legacy.CloseIdleConnections()
	route := legacy.client.Transport.(*stdhttp.Transport).Proxy
	for _, target := range []string{"http://service.invalid", "https://169.254.169.254", "https://[fd00:ec2::254]"} {
		req, err := stdhttp.NewRequest("GET", target, stdhttp.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		if proxy, err := route(req); err != nil || proxy != nil {
			t.Fatalf("直连失败：%s %v", target, err)
		}
	}
}

func TestProxyPhaseClassifiesUnwrappedNetworkErrors(t *testing.T) {
	for _, cause := range []error{x509.UnknownAuthorityError{}, &net.OpError{Op: "dial", Err: &net.DNSError{Err: "unavailable"}}} {
		if err := classifyHttpErrorWithContext(cause, true, true); !sdkerrors.HasCode(err, constants.ProxyError) {
			t.Fatalf("代理连接阶段分类错误：%v", err)
		}
	}
}

func TestHTTPSProxyCertificateError(t *testing.T) {
	proxy := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) { t.Error("证书不受信任时不应建立隧道") }))
	defer proxy.Close()
	client, err := NewDefaultHttpClientWithProxy(nil, &config.ProxyConfiguration{UseHttpsProxy: boolPtr(true), HttpsProxy: &proxy.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	_, err = client.ExecuteContext(context.Background(), &domain.HttpRequest{Method: enums.HttpMethodGet, URL: "https://target.invalid"})
	if !sdkerrors.HasCode(err, constants.ProxyError) {
		t.Fatalf("代理握手分类错误：%v", err)
	}
}

func TestUserAgentWrapperKeepsProxySnapshot(t *testing.T) {
	clearProxyEnv(t)
	addr := "http://proxy.example:8080"
	base, err := NewDefaultHttpClientWithProxy(nil, &config.ProxyConfiguration{UseHttpsProxy: boolPtr(true), HttpsProxy: &addr})
	if err != nil {
		t.Fatal(err)
	}
	defer base.CloseIdleConnections()
	var wrapped HttpClient = base
	for i := 0; i < 2; i++ {
		wrapped, err = WithUserAgentConfiguration(wrapped, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	snapshot := ProxyConfigSnapshot(wrapped)
	if snapshot == nil || snapshot.HttpsProxy == nil || *snapshot.HttpsProxy != addr {
		t.Fatal("嵌套 User-Agent 包装丢失代理快照")
	}
	*snapshot.HttpsProxy = ""
	if *ProxyConfigSnapshot(wrapped).HttpsProxy != addr {
		t.Fatal("返回的代理快照与传输共享可变字段")
	}
}

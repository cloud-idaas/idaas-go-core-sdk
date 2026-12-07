package factory

import (
	"crypto/x509"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

func startLoopbackConnectProxy(t *testing.T, targetAddr string, proxyCalls *int32, reject bool) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	conns := make(map[net.Conn]struct{})
	proxy := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		atomic.AddInt32(proxyCalls, 1)
		if r.Method != stdhttp.MethodConnect || r.Host != targetAddr {
			w.WriteHeader(stdhttp.StatusBadRequest)
			return
		}
		if reject {
			w.WriteHeader(stdhttp.StatusProxyAuthRequired)
			return
		}
		upstream, err := net.Dial("tcp", targetAddr)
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
	return proxy
}

func boolPtr(v bool) *bool {
	return &v
}

func strPtr(v string) *string {
	return &v
}

func TestFactory_UseEnvProxyPropagatesAndPreservesProxyError(t *testing.T) {
	Reset()
	t.Cleanup(Reset)

	tokenServer := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"tok-1","token_type":"Bearer","expires_in":3600,"issued_token_type":"urn:ietf:params:oauth:token-type:access_token"}`)
	}))
	defer tokenServer.Close()

	// Loopback server uses a self-signed cert; validate routing with UnsafeIgnoreSSLCert in test fixture
	// and verify ProxyError propagation end-to-end.
	var proxyCalls int32
	proxy := startLoopbackConnectProxy(t, tokenServer.Listener.Addr().String(), &proxyCalls, false)

	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("IDAAS_NO_PROXY", "127.0.0.1")
	t.Setenv("NO_PROXY", "127.0.0.1")
	t.Setenv("PROXY_PROPAGATION_SECRET", "fixture-secret")

	proxyConfig := &config.ProxyConfiguration{UseEnvProxy: boolPtr(true)}
	cfg := &config.IDaaSClientConfig{
		ClientId:       "app-1",
		InstanceId:     "inst-1",
		IssuerEndpoint: tokenServer.URL,
		TokenEndpoint:  tokenServer.URL + "/token",
		Scope:          "api.example.test|read",
		AuthnConfiguration: &config.IdentityAuthenticationConfiguration{
			IdentityType:           enums.AuthenticationIdentityClient,
			AuthnMethod:            enums.TokenAuthnMethodClientSecretPost,
			ClientSecretEnvVarName: "PROXY_PROPAGATION_SECRET",
		},
		HttpConfiguration: &config.HttpConfiguration{
			ConnectTimeout:      2000,
			ReadTimeout:         3000,
			UnsafeIgnoreSSLCert: true,
		},
	}

	if err := InitWithConfigAndProxy(cfg, proxyConfig); err != nil {
		t.Fatalf("InitWithConfig failed: %v", err)
	}
	if atomic.LoadInt32(&proxyCalls) != 1 {
		t.Fatalf("expected 1 proxy call during warmup, got %d", proxyCalls)
	}

	exchangeProvider, err := NewTokenExchangeProviderWithProxy(cfg, nil, proxyConfig)
	if err != nil {
		t.Fatalf("NewTokenExchangeProvider failed: %v", err)
	}
	defer exchangeProvider.Close()

	if _, err := exchangeProvider.ExchangeToken(provider.TokenExchangeRequest{SubjectToken: "sub-tok"}); err != nil {
		t.Fatalf("ExchangeToken over proxy failed: %v", err)
	}
	if atomic.LoadInt32(&proxyCalls) != 2 {
		t.Fatalf("expected 2 proxy calls after exchange, got %d", proxyCalls)
	}

	// Verify 407 proxy rejection surfaces ProxyError through factory initialization.
	Reset()
	var rejectCalls int32
	rejectProxy := startLoopbackConnectProxy(t, tokenServer.Listener.Addr().String(), &rejectCalls, true)
	t.Setenv("HTTPS_PROXY", rejectProxy.URL)
	cfg.HttpConfiguration.UnsafeIgnoreSSLCert = false
	_ = x509.NewCertPool()
	err = InitWithConfigAndProxy(cfg, proxyConfig)
	if !sdkerrors.HasCode(err, constants.ProxyError) {
		t.Fatalf("expected ProxyError from factory warmup, got %v", err)
	}
	if atomic.LoadInt32(&rejectCalls) != 1 {
		t.Fatalf("expected 1 proxy call without retry, got %d", rejectCalls)
	}
}

func TestFactory_FileProxyPrecedenceAndFrozenProxyConfigSnapshot(t *testing.T) {
	Reset()
	t.Cleanup(Reset)

	if GetProxyConfig() != nil {
		t.Fatal("GetProxyConfig must return nil before initialization")
	}

	tokenServer := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"tok-file","token_type":"Bearer","expires_in":3600,"issued_token_type":"urn:ietf:params:oauth:token-type:access_token"}`)
	}))
	defer tokenServer.Close()

	var fileProxyCalls, envProxyCalls int32
	fileProxy := startLoopbackConnectProxy(t, tokenServer.Listener.Addr().String(), &fileProxyCalls, false)
	envProxy := startLoopbackConnectProxy(t, tokenServer.Listener.Addr().String(), &envProxyCalls, false)

	t.Setenv("IDAAS_USE_HTTPS_PROXY", "false")
	t.Setenv("HTTPS_PROXY", envProxy.URL)
	t.Setenv("FILE_PROXY_SECRET", "fixture-secret")

	proxyConfig := &config.ProxyConfiguration{UseHttpsProxy: boolPtr(true), HttpsProxy: strPtr(fileProxy.URL)}
	cfg := &config.IDaaSClientConfig{
		ClientId:       "app-file",
		InstanceId:     "inst-file",
		IssuerEndpoint: tokenServer.URL,
		TokenEndpoint:  tokenServer.URL + "/token",
		Scope:          "api.example.test|read",
		AuthnConfiguration: &config.IdentityAuthenticationConfiguration{
			IdentityType:           enums.AuthenticationIdentityClient,
			AuthnMethod:            enums.TokenAuthnMethodClientSecretPost,
			ClientSecretEnvVarName: "FILE_PROXY_SECRET",
		},
		HttpConfiguration: &config.HttpConfiguration{
			ConnectTimeout:      2000,
			ReadTimeout:         3000,
			UnsafeIgnoreSSLCert: true,
		},
	}

	if err := InitWithConfigAndProxy(cfg, proxyConfig); err != nil {
		t.Fatalf("InitWithConfig with file proxy failed: %v", err)
	}
	if atomic.LoadInt32(&fileProxyCalls) != 1 || atomic.LoadInt32(&envProxyCalls) != 0 {
		t.Fatalf("expected file proxy=1 env proxy=0, got file=%d env=%d", fileProxyCalls, envProxyCalls)
	}

	// Mutate environment after initialization; GetProxyConfig must remain frozen.
	t.Setenv("IDAAS_USE_HTTPS_PROXY", "true")
	t.Setenv("HTTPS_PROXY", "http://mutated.invalid:9999")

	snapshot := GetProxyConfig()
	if snapshot == nil || snapshot.UseHttpsProxy == nil || !*snapshot.UseHttpsProxy ||
		snapshot.HttpsProxy == nil || *snapshot.HttpsProxy != fileProxy.URL {
		t.Fatalf("unexpected GetProxyConfig snapshot: %+v", snapshot)
	}
	*snapshot.HttpsProxy = "http://mutated.invalid:9999"
	if *GetProxyConfig().HttpsProxy != fileProxy.URL {
		t.Fatal("mutating returned GetProxyConfig must not affect factory snapshot")
	}

	// Verify IDAAS_USE_HTTPS_PROXY=true fallback when file omits proxy settings, and invalid switch rejection.
	Reset()
	t.Setenv("IDAAS_USE_HTTPS_PROXY", "true")
	t.Setenv("HTTPS_PROXY", envProxy.URL)
	proxyConfig = nil
	cfg.HttpConfiguration = &config.HttpConfiguration{
		ConnectTimeout:      2000,
		ReadTimeout:         3000,
		UnsafeIgnoreSSLCert: true,
	}
	if err := InitWithConfigAndProxy(cfg, proxyConfig); err != nil {
		t.Fatalf("InitWithConfig with IDAAS_USE_HTTPS_PROXY=true failed: %v", err)
	}
	if atomic.LoadInt32(&envProxyCalls) != 1 {
		t.Fatalf("expected 1 env proxy call, got %d", envProxyCalls)
	}

	Reset()
	t.Setenv("IDAAS_USE_HTTPS_PROXY", "invalid")
	if err := InitWithConfigAndProxy(cfg, proxyConfig); !sdkerrors.HasCode(err, constants.InvalidProxyConfiguration) {
		t.Fatalf("expected InvalidProxyConfiguration on invalid IDAAS_USE_HTTPS_PROXY, got %v", err)
	}
	if _, err := NewTokenExchangeProviderWithProxy(cfg, nil, proxyConfig); !sdkerrors.HasCode(err, constants.InvalidProxyConfiguration) {
		t.Fatalf("expected InvalidProxyConfiguration from NewTokenExchangeProvider, got %v", err)
	}
}

func TestProxyConfigClearedOnFailedInitialization(t *testing.T) {
	Reset()
	t.Cleanup(Reset)

	tokenServer := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		w.WriteHeader(stdhttp.StatusInternalServerError)
	}))
	defer tokenServer.Close()

	var proxyCalls int32
	proxyServer := startLoopbackConnectProxy(t, tokenServer.Listener.Addr().String(), &proxyCalls, true)
	t.Setenv("FAILED_INIT_SECRET", "fixture-secret")

	proxyConfig := &config.ProxyConfiguration{UseHttpsProxy: boolPtr(true), HttpsProxy: strPtr(proxyServer.URL)}
	cfg := &config.IDaaSClientConfig{
		ClientId:       "app-fail",
		InstanceId:     "inst-fail",
		IssuerEndpoint: tokenServer.URL,
		TokenEndpoint:  tokenServer.URL + "/token",
		Scope:          "api.example.test|read",
		AuthnConfiguration: &config.IdentityAuthenticationConfiguration{
			IdentityType:           enums.AuthenticationIdentityClient,
			AuthnMethod:            enums.TokenAuthnMethodClientSecretPost,
			ClientSecretEnvVarName: "FAILED_INIT_SECRET",
		},
		HttpConfiguration: &config.HttpConfiguration{
			ConnectTimeout:      2000,
			ReadTimeout:         3000,
			UnsafeIgnoreSSLCert: true,
		},
	}

	err := InitWithConfigAndProxy(cfg, proxyConfig)
	if err == nil {
		t.Fatal("expected InitWithConfig to fail when proxy rejects connection")
	}
	if GetProxyConfig() != nil {
		t.Fatalf("expected GetProxyConfig() to be nil after failed initialization, got %+v", GetProxyConfig())
	}
	if GetInstance().resolvedProxyConfig != nil {
		t.Fatalf("expected resolvedProxyConfig to be cleared after failed initialization, got %+v", GetInstance().resolvedProxyConfig)
	}
}

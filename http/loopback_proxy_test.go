package http

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

// Exercise the SDK transport over a real, loopback-only CONNECT proxy and TLS
// peer. The proxy can dial only this test's loopback peer; no general-purpose
// forwarder or external destination is exposed.
func TestLoopbackHTTPSProxyCredentialIsolation(t *testing.T) {
	for _, mode := range []string{"trusted-peer", "proxy-rejected", "untrusted-certificate", "wrong-hostname"} {
		t.Run(mode, func(t *testing.T) {
			const applicationSecret = "local-application-only-secret"
			var peerCalls, proxyCalls int32
			peer := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				atomic.AddInt32(&peerCalls, 1)
				id, secret, ok := r.BasicAuth()
				if !ok || id != "local-client" || secret != applicationSecret || r.Header.Get("Proxy-Authorization") != "" || r.TLS == nil {
					t.Error("application and proxy authentication were not isolated by TLS")
				}
				if r.ParseForm() != nil || r.Form.Get("client_secret") != applicationSecret {
					t.Error("TLS peer did not receive the expected form")
				}
				_, _ = io.WriteString(w, "local-peer-ok")
			}))
			peer.Config.ErrorLog = log.New(io.Discard, "", 0)
			peer.StartTLS()
			t.Cleanup(peer.Close)
			target := peer.Listener.Addr().String()
			var mu sync.Mutex
			connections := make(map[net.Conn]struct{})
			proxy := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				atomic.AddInt32(&proxyCalls, 1)
				wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("local-proxy:local-proxy-password"))
				if r.Method != stdhttp.MethodConnect || r.Host != target || r.Header.Get("Proxy-Authorization") != wantAuth || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || strings.Contains(r.RequestURI, applicationSecret) {
					t.Error("CONNECT proxy saw application credentials or an unexpected destination")
					w.WriteHeader(stdhttp.StatusBadRequest)
					return
				}
				if mode == "proxy-rejected" {
					w.WriteHeader(stdhttp.StatusProxyAuthRequired)
					return
				}
				upstream, err := net.DialTimeout("tcp", target, time.Second)
				if err != nil {
					t.Error("cannot connect to the local TLS peer")
					w.WriteHeader(stdhttp.StatusBadGateway)
					return
				}
				defer upstream.Close()
				client, buffered, err := w.(stdhttp.Hijacker).Hijack()
				if err != nil {
					t.Error("cannot establish the controlled CONNECT connection")
					return
				}
				defer client.Close()
				mu.Lock()
				connections[client], connections[upstream] = struct{}{}, struct{}{}
				mu.Unlock()
				defer func() {
					mu.Lock()
					delete(connections, client)
					delete(connections, upstream)
					mu.Unlock()
				}()
				if _, err = buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil || buffered.Flush() != nil {
					return
				}
				finished := make(chan struct{})
				go func() {
					defer close(finished)
					_, _ = io.Copy(upstream, buffered)
					_ = upstream.Close()
				}()
				_, _ = io.Copy(client, upstream)
				_ = client.Close()
				<-finished
			}))
			t.Cleanup(proxy.Close)
			t.Cleanup(func() {
				mu.Lock()
				defer mu.Unlock()
				for conn := range connections {
					_ = conn.Close()
				}
			})
			proxyURL, err := url.Parse(proxy.URL)
			if err != nil {
				t.Fatal("invalid local proxy address")
			}
			proxyURL.User = url.UserPassword("local-proxy", "local-proxy-password")
			client := NewDefaultHttpClient(1000, 1000)
			t.Cleanup(client.CloseIdleConnections)
			transport := client.client.Transport.(*stdhttp.Transport)
			transport.Proxy = stdhttp.ProxyURL(proxyURL)
			if mode != "untrusted-certificate" {
				roots := x509.NewCertPool()
				roots.AddCert(peer.Certificate())
				transport.TLSClientConfig.RootCAs = roots
			}
			if mode == "wrong-hostname" {
				transport.TLSClientConfig.ServerName = "wrong-peer.invalid"
			}
			auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("local-client:"+applicationSecret))
			response, err := client.ExecuteContext(context.Background(), &domain.HttpRequest{Method: enums.HttpMethodPost, URL: peer.URL + "/token", Headers: map[string]string{"Authorization": auth}, ContentType: enums.ContentTypeForm, Body: url.Values{"client_secret": {applicationSecret}}})
			if mode == "trusted-peer" {
				if err != nil || response == nil || response.StatusCode != 200 || string(response.Body) != "local-peer-ok" || atomic.LoadInt32(&peerCalls) != 1 {
					t.Fatal("verified TLS through the configured local proxy failed")
				}
			} else {
				if err == nil || response != nil || atomic.LoadInt32(&peerCalls) != 0 {
					t.Fatal("a rejected proxy or TLS peer received application credentials")
				}
				if mode != "proxy-rejected" {
					var detail *sdkerrors.HttpError
					if !errors.As(err, &detail) || detail.Code != constants.TlsHandshakeFailed {
						t.Fatal("TLS validation failure was classified incorrectly")
					}
				}
				if strings.Contains(err.Error(), applicationSecret) || strings.Contains(err.Error(), "local-proxy-password") {
					t.Fatal("proxy/TLS diagnostic leaked credentials")
				}
			}
			if atomic.LoadInt32(&proxyCalls) != 1 || transport.TLSClientConfig.InsecureSkipVerify {
				t.Fatal("proxy was bypassed or TLS verification disabled")
			}
		})
	}
}

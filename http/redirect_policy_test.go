package http

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
)

func TestRedirectChainStopsAtOriginBoundary(t *testing.T) {
	for _, target := range []string{"unrelated.example.test", "child.trusted.example.test"} {
		for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			for _, method := range []enums.HttpMethod{enums.HttpMethodPost, enums.HttpMethodGet} {
				t.Run(target+"/"+http.StatusText(status)+"/"+string(method), func(t *testing.T) {
					var targetCalls, originCalls int32
					targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						atomic.AddInt32(&targetCalls, 1)
						if r.URL.Path == "/first" {
							w.Header().Set("Location", "/final")
							w.WriteHeader(status)
							return
						}
						w.WriteHeader(http.StatusOK)
					}))
					defer targetServer.Close()
					origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						atomic.AddInt32(&originCalls, 1)
						w.Header().Set("Location", "http://"+target+"/first")
						w.WriteHeader(status)
					}))
					defer origin.Close()
					client := NewDefaultHttpClient(2000, 2000)
					defer client.CloseIdleConnections()
					transport := client.client.Transport.(*http.Transport)
					transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
						local := strings.TrimPrefix(origin.URL, "http://")
						if address != "trusted.example.test:80" {
							local = strings.TrimPrefix(targetServer.URL, "http://")
						}
						return (&net.Dialer{}).DialContext(ctx, network, local)
					}
					_, err := client.ExecuteContext(context.Background(), &domain.HttpRequest{
						Method: method, URL: "http://trusted.example.test/token", ContentType: enums.ContentTypeForm,
						Body:    "client_secret=synthetic-test-only",
						Headers: map[string]string{"Authorization": "Basic synthetic-only", "Cookie": "session=synthetic-only", "X-aws-ec2-metadata-token": "synthetic-only"},
					})
					if err == nil {
						t.Error("expected redirect policy rejection")
					}
					if atomic.LoadInt32(&originCalls) != 1 {
						t.Error("initial request did not reach origin exactly once")
					}
					if atomic.LoadInt32(&targetCalls) != 0 {
						t.Error("request reached a different origin")
					}
				})
			}
		}
	}
}

func TestSameOriginRedirectChainPreservesRequest(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&calls, 1)
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != "client_secret=synthetic-test-only" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Basic synthetic-only" {
					t.Error("same-origin request changed")
				}
				switch r.URL.Path {
				case "/token":
					w.Header().Set("Location", "/step")
					w.WriteHeader(status)
				case "/step":
					w.Header().Set("Location", "/final")
					w.WriteHeader(status)
				default:
					w.Write([]byte("ok"))
				}
			}))
			defer server.Close()
			client := NewDefaultHttpClient(2000, 2000)
			defer client.CloseIdleConnections()
			response, err := client.Execute(&domain.HttpRequest{Method: enums.HttpMethodPost, URL: server.URL + "/token", ContentType: enums.ContentTypeForm, Body: "client_secret=synthetic-test-only", Headers: map[string]string{"Authorization": "Basic synthetic-only"}})
			if err != nil {
				t.Fatal(err)
			}
			if string(response.Body) != "ok" || atomic.LoadInt32(&calls) != 3 {
				t.Fatal("same-origin chain did not complete")
			}
		})
	}
}

func TestRedirectOriginPolicy(t *testing.T) {
	cases := []struct {
		name, initial, target string
		allow                 bool
	}{
		{"same origin", "https://example.test/a", "https://example.test/b", true},
		{"https default port", "https://example.test/a", "https://example.test:443/b", true},
		{"http default port", "http://example.test:80/a", "http://example.test/b", true},
		{"case insensitive hostname", "https://EXAMPLE.test/a", "https://example.TEST/b", true},
		{"IPv6 default port", "https://[::1]/a", "https://[::1]:443/b", true},
		{"different hostname", "https://example.test/a", "https://other.test/b", false},
		{"subdomain", "https://example.test/a", "https://child.example.test/b", false},
		{"different port", "https://example.test:8443/a", "https://example.test/b", false},
		{"userinfo", "https://example.test/a", "https://synthetic:password@example.test/b", false},
		{"downgrade", "https://example.test/a", "http://example.test/b", false},
		{"upgrade", "http://example.test/a", "https://example.test/b", false},
		{"other protocol", "ftp://example.test/a", "ftp://example.test/b", false},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			original := httptest.NewRequest(http.MethodPost, tt.initial, strings.NewReader("synthetic-only"))
			target := httptest.NewRequest(http.MethodPost, tt.target, strings.NewReader("synthetic-only"))
			err := secureCheckRedirect(target, []*http.Request{original})
			if (err == nil) != tt.allow {
				t.Fatalf("allowed=%v, want %v", err == nil, tt.allow)
			}
		})
	}
	request := httptest.NewRequest(http.MethodGet, "https://example.test/a", http.NoBody)
	if err := secureCheckRedirect(request, nil); err != nil {
		t.Fatal(err)
	}
	// A later same-origin pair cannot change the chain's initial origin.
	other := httptest.NewRequest(http.MethodGet, "https://other.test/a", http.NoBody)
	if err := secureCheckRedirect(other, []*http.Request{request, other}); err == nil {
		t.Fatal("initial origin was ignored")
	}
}

func TestRedirectUserinfoNeverReplaysCredentialBody(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var replayed int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/sink" {
					atomic.AddInt32(&replayed, 1)
					_, _ = w.Write([]byte("ok"))
					return
				}
				http.Redirect(w, r, "http://synthetic:password@"+r.Host+"/sink", status)
			}))
			defer server.Close()
			client := NewDefaultHttpClient(1000, 1000)
			defer client.CloseIdleConnections()
			_, err := client.Execute(&domain.HttpRequest{Method: enums.HttpMethodPost, URL: server.URL, ContentType: enums.ContentTypeForm, Body: "client_secret=synthetic-private-body"})
			if err == nil || atomic.LoadInt32(&replayed) != 0 {
				t.Fatal("userinfo redirect replayed the credential-bearing request")
			}
			if strings.Contains(err.Error(), "password") || strings.Contains(err.Error(), "synthetic-private-body") {
				t.Fatal("redirect diagnostics disclosed sensitive values")
			}
		})
	}
}

func TestTLSRedirectRejectsHTTPDestination(t *testing.T) {
	var calls int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&calls, 1) }))
	defer destination.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", destination.URL+"/final")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	client := NewDefaultHttpClient(2000, 2000)
	defer client.CloseIdleConnections()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	client.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
	_, err := client.Execute(&domain.HttpRequest{Method: enums.HttpMethodPost, URL: origin.URL + "/token", ContentType: enums.ContentTypeForm, Body: "client_secret=synthetic-only"})
	if err == nil {
		t.Fatal("expected origin policy error")
	}
	if atomic.LoadInt32(&calls) != 0 {
		t.Fatal("HTTP destination received a request")
	}
}

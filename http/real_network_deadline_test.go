package http

import (
	"bytes"
	"crypto/x509"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

// Real loopback sockets carry synthetic data only; no real service or credential
// is used. A stalled TLS handshake belongs to the connection-phase budget.
func TestRealNetworkTLSHandshakeUsesConnectBudget(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	stop, accepted := make(chan struct{}), make(chan struct{})
	defer close(stop)
	go func() {
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		close(accepted)
		<-stop
	}()
	c := NewDefaultHttpClient(150, 1200)
	defer c.CloseIdleConnections()
	started := time.Now()
	response, err := c.Get("https://"+listener.Addr().String(), nil)
	if response != nil || !sdkerrors.HasCode(err, constants.ConnectTimeOut) {
		t.Fatalf("handshake failure code did not match connect budget: %T", err)
	}
	select {
	case <-accepted:
	default:
		t.Fatal("TCP connection did not reach the controlled handshake stall")
	}
	if elapsed := time.Since(started); elapsed < 80*time.Millisecond || elapsed > 3*time.Second {
		t.Fatalf("handshake connect budget duration outside bounds: %v", elapsed)
	}
}

func TestRealNetworkReadBudgetsAndRecovery(t *testing.T) {
	server := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		switch r.URL.Path {
		case "/slow-headers":
			<-r.Context().Done()
		case "/slow-body":
			w.Header().Set("X-Acs-Request-Id", "req-eiam-timeout")
			w.Header().Set("Content-Length", "10")
			_, _ = w.Write([]byte("a"))
			w.(stdhttp.Flusher).Flush()
			<-r.Context().Done()
		case "/truncated":
			w.Header().Set("X-Acs-Request-Id", "invalid identifier")
			w.Header().Set(constants.HeaderXRequestId, "req-truncated")
			w.Header().Set("Content-Length", "10")
			_, _ = w.Write([]byte("a"))
		case "/oversized":
			w.Header().Set(constants.HeaderXRequestIdAlt, "req-oversized")
			_, _ = w.Write(bytes.Repeat([]byte("a"), maxResponseBodySize+1))
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer server.Close()
	c := NewDefaultHttpClient(1500, 200)
	defer c.CloseIdleConnections()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	transport := c.client.Transport.(*stdhttp.Transport)
	transport.TLSClientConfig.RootCAs = pool
	if transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("TLS verification must remain enabled")
	}
	for _, tt := range []struct{ path, code, requestID string }{
		{"/slow-headers", constants.ReadTimeOut, ""},
		{"/slow-body", constants.ReadTimeOut, "req-eiam-timeout"},
		{"/truncated", constants.ResponseTruncated, "req-truncated"},
		{"/oversized", constants.ResponseTooLarge, "req-oversized"},
	} {
		t.Run(tt.path, func(t *testing.T) {
			started := time.Now()
			response, err := c.Get(server.URL+tt.path, nil)
			if response != nil || !sdkerrors.HasCode(err, tt.code) {
				t.Fatalf("unexpected controlled response failure: %T", err)
			}
			if requestID := sdkerrors.RequestIdOf(err); requestID != tt.requestID {
				t.Fatalf("request ID = %q, want %q", requestID, tt.requestID)
			}
			if tt.code == constants.ReadTimeOut {
				if elapsed := time.Since(started); elapsed < 100*time.Millisecond || elapsed > 3*time.Second {
					t.Fatalf("read budget duration outside bounds: %v", elapsed)
				}
			}
			fresh, e := c.Get(server.URL+"/fast", nil)
			if e != nil || fresh == nil || string(fresh.Body) != "ok" {
				t.Fatal("same HTTP client did not recover after the failed response")
			}
		})
	}
}

func TestRealNetworkResetBeforeResponseHeaders(t *testing.T) {
	server := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
		conn, _, err := w.(stdhttp.Hijacker).Hijack()
		if err != nil {
			t.Error("could not create the controlled reset")
			return
		}
		tcp, ok := conn.(*net.TCPConn)
		if !ok {
			_ = conn.Close()
			t.Error("loopback connection was not TCP")
			return
		}
		if tcp.SetLinger(0) != nil {
			t.Error("could not configure the controlled reset")
		}
		_ = tcp.Close()
	}))
	defer server.Close()
	c := NewDefaultHttpClient(1000, 1000)
	defer c.CloseIdleConnections()
	response, err := c.Get(server.URL, nil)
	if response != nil || !sdkerrors.HasCode(err, constants.ConnectionReset) {
		code := "unclassified"
		if classified, ok := sdkerrors.AsIDaaSError(err); ok {
			code = classified.ErrorCode()
		}
		t.Fatalf("controlled header reset code=%s; want ConnectionReset", code)
	}
}

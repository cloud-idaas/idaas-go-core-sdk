package http

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

type parityRoundTrip func(*http.Request) (*http.Response, error)

func (f parityRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestIndependentHTTPPhases(t *testing.T) {
	for _, stage := range []string{"connect", "write", "headers", "body", "success"} {
		t.Run(stage, func(t *testing.T) {
			c := NewDefaultHttpClient(30, 30)
			c.client.Transport = parityRoundTrip(func(r *http.Request) (*http.Response, error) {
				trace := httptrace.ContextClientTrace(r.Context())
				trace.GetConn("endpoint")
				if stage == "connect" {
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
				time.Sleep(15 * time.Millisecond)
				trace.GotConn(httptrace.GotConnInfo{})
				if stage == "write" {
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
				time.Sleep(15 * time.Millisecond)
				trace.WroteRequest(httptrace.WroteRequestInfo{})
				// Late/repeated hooks may not rewind the read deadline.
				trace.GotConn(httptrace.GotConnInfo{})
				trace.WroteRequest(httptrace.WroteRequestInfo{})
				if stage == "headers" {
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
				if stage == "body" {
					return &http.Response{StatusCode: 200, Header: http.Header{}, Body: &contextBody{ctx: r.Context()}}, nil
				}
				time.Sleep(15 * time.Millisecond)
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
			})
			start := time.Now()
			r, err := c.Get("https://example.test", nil)
			if stage == "success" {
				if err != nil || string(r.Body) != "ok" || time.Since(start) < 40*time.Millisecond {
					t.Fatal(r, err)
				}
				return
			}
			code := constants.ReadTimeOut
			if stage == "connect" {
				code = constants.ConnectTimeOut
			}
			if !sdkerrors.HasCode(err, code) || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("phase=%s error=%v", stage, err)
			}
		})
	}
	c := NewDefaultHttpClient(10, 10)
	if _, e := c.ExecuteContext(context.Background(), nil); e == nil {
		t.Fatal("nil request accepted")
	}
}

type contextBody struct{ ctx context.Context }

func (b *contextBody) Read([]byte) (int, error) { <-b.ctx.Done(); return 0, b.ctx.Err() }
func (*contextBody) Close() error               { return nil }
func TestPhaseTimersCloseAndOuterBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	p := newRequestPhases(cancel, time.Second, time.Second)
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.advance(1, time.Second)
			p.advance(2, time.Second)
			p.beginConnect()
			p.close()
			p.advance(2, time.Second)
		}()
	}
	wg.Wait()
	cancel()
	<-ctx.Done()
	if p.timeoutCode() != "" {
		t.Fatal("late timer fired")
	}
	c := NewDefaultHttpClient(10, 10)
	c.client.Transport = parityRoundTrip(func(r *http.Request) (*http.Response, error) {
		trace := httptrace.ContextClientTrace(r.Context())
		trace.GotConn(httptrace.GotConnInfo{})
		trace.WroteRequest(httptrace.WroteRequestInfo{})
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if _, e := c.ExecuteContext(ctx, &domain.HttpRequest{Method: "GET", URL: "https://example.test"}); e == nil {
		t.Fatal("cancellation ignored")
	}
}
func TestUserAgentConfigurationOnEveryPath(t *testing.T) {
	old := localHostname
	defer func() { localHostname = old }()
	localHostname = func() (string, error) { return "local-host", nil }
	ua, err := BuildUserAgentWithConfiguration(nil)
	if err != nil || !strings.Contains(ua, "hostname/local-host") || !strings.Contains(ua, "go/") {
		t.Fatal(ua, err)
	}
	disabled := false
	h := &config.HttpConfiguration{UserAgentHostnameEnabled: &disabled, UserAgentHostname: "alias", UserAgentApplicationName: "my app", UserAgentApplicationVersion: "2", UserAgentDeploymentEnvironment: "staging"}
	ua, err = BuildUserAgentWithConfiguration(h)
	if err != nil || strings.Contains(ua, "hostname/") || !strings.Contains(ua, "app/my%20app") || !strings.Contains(ua, "deployment/staging") {
		t.Fatal(ua, err)
	}
	h.UserAgentHostnameEnabled = nil
	ua, _ = BuildUserAgentWithConfiguration(h)
	if !strings.Contains(ua, "hostname/alias") {
		t.Fatal(ua)
	}
	localHostname = func() (string, error) { return "", errors.New("no hostname") }
	ua, _ = BuildUserAgentWithConfiguration(nil)
	if strings.Contains(ua, "hostname/") {
		t.Fatal(ua)
	}
	localHostname = func() (string, error) { return "bad\n", nil }
	ua, _ = BuildUserAgentWithConfiguration(nil)
	if strings.Contains(ua, "hostname/") {
		t.Fatal(ua)
	}
	h.UserAgentHostname = "bad\n"
	if _, e := BuildUserAgentWithConfiguration(h); e == nil {
		t.Fatal("invalid UA accepted")
	}
	delegate := &uaCapture{}
	wrapped, e := WithUserAgentConfiguration(delegate, nil)
	if e != nil {
		t.Fatal(e)
	}
	headers := map[string]string{"X": "v"}
	if _, e = wrapped.Get("https://endpoint", headers); e != nil {
		t.Fatal(e)
	}
	if headers["User-Agent"] != "" || delegate.last.Headers["User-Agent"] == "" {
		t.Fatal("headers mutated or UA missing")
	}
	wrapped.Post("https://endpoint", map[string]string{"user-agent": "explicit"}, "body")
	if delegate.last.Headers["user-agent"] != "explicit" || delegate.last.Headers["User-Agent"] != "" {
		t.Fatal("explicit UA overwritten")
	}
	wrapped.Execute(&domain.HttpRequest{URL: "endpoint"})
	wrapped.(ResourceCloser).CloseIdleConnections()
	if !delegate.closed {
		t.Fatal("closer not forwarded")
	}
	if _, e = WithUserAgentConfiguration(delegate, h); e == nil {
		t.Fatal("invalid wrapper config")
	}
}

type uaCapture struct {
	last   *domain.HttpRequest
	closed bool
}

func (c *uaCapture) Execute(r *domain.HttpRequest) (*domain.HttpResponse, error) {
	return c.ExecuteContext(context.Background(), r)
}
func (c *uaCapture) ExecuteContext(_ context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
	c.last = r
	return &domain.HttpResponse{StatusCode: 200}, nil
}
func (c *uaCapture) Get(string, map[string]string) (*domain.HttpResponse, error) {
	panic("wrapper bypass")
}
func (c *uaCapture) Post(string, map[string]string, interface{}) (*domain.HttpResponse, error) {
	panic("wrapper bypass")
}
func (c *uaCapture) CloseIdleConnections() { c.closed = true }

func TestHTTP2TimeoutDoesNotCancelAnotherStream(t *testing.T) {
	entered := make(chan struct{})
	slowProtocol := make(chan int, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			slowProtocol <- r.ProtoMajor
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			close(entered)
			<-r.Context().Done()
			return
		}
		if r.ProtoMajor != 2 {
			t.Error("fast request did not use HTTP/2")
		}
		io.WriteString(w, "fast")
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	client := NewDefaultHttpClientWithOptions(200, 60, true)
	defer client.CloseIdleConnections()
	transport := client.client.Transport.(*http.Transport)
	dial := transport.DialContext
	var connections int32
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		atomic.AddInt32(&connections, 1)
		return dial(ctx, network, address)
	}
	slow := make(chan error, 1)
	go func() { _, e := client.Get(server.URL+"/slow", nil); slow <- e }()
	<-entered
	fast, e := client.Get(server.URL+"/fast", nil)
	if e != nil || string(fast.Body) != "fast" {
		t.Fatal("other stream interrupted", fast, e)
	}
	if e = <-slow; !sdkerrors.HasCode(e, constants.ReadTimeOut) {
		t.Fatal("slow stream did not time out", e)
	}
	if protocol := <-slowProtocol; protocol != 2 {
		t.Fatal("slow request did not use HTTP/2", protocol)
	}
	if n := atomic.LoadInt32(&connections); n != 1 {
		t.Fatalf("expected multiplexed connection, got %d", n)
	}
}

func TestDisabledHostnameDoesNotLookupOnDefaultClient(t *testing.T) {
	original := localHostname
	t.Cleanup(func() { localHostname = original })
	calls := 0
	localHostname = func() (string, error) { calls++; return "host", nil }
	c := NewDefaultHttpClient(100, 100)
	c.client.Transport = parityRoundTrip(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.Header.Get("User-Agent"), "hostname/") {
			t.Error("disabled hostname sent")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})
	flag := false
	wrapped, e := WithUserAgentConfiguration(c, &config.HttpConfiguration{UserAgentHostnameEnabled: &flag})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = wrapped.Get("https://endpoint", nil); e != nil {
		t.Fatal(e)
	}
	if calls != 0 {
		t.Fatal("disabled hostname looked up", calls)
	}
}

func TestFinalUserAgentLengthAfterEscaping(t *testing.T) {
	c := &config.HttpConfiguration{UserAgentHostname: strings.Repeat(" ", 256), UserAgentApplicationName: strings.Repeat(" ", 256), UserAgentApplicationVersion: strings.Repeat(" ", 256), UserAgentDeploymentEnvironment: strings.Repeat(" ", 256)}
	if _, e := BuildUserAgentWithConfiguration(c); e == nil {
		t.Fatal("escaped UA exceeds header budget")
	}
}

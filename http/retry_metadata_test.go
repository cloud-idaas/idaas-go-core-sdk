package http

import (
	"context"
	stderrors "errors"
	"io"
	stdhttp "net/http"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

type retryRoundTripper func(*stdhttp.Request) (*stdhttp.Response, error)

func (f retryRoundTripper) RoundTrip(req *stdhttp.Request) (*stdhttp.Response, error) { return f(req) }

type retryBody struct{ read func([]byte) (int, error) }

func (b retryBody) Read(p []byte) (int, error) { return b.read(p) }
func (retryBody) Close() error                 { return nil }

func TestReceiveSnapshotSurvivesBodyClockJumpAndUserAgent(t *testing.T) {
	for _, failedBody := range []bool{false, true} {
		for _, wrap := range []bool{false, true} {
			t.Run(map[bool]string{true: "read-failure", false: "normal"}[failedBody]+"/"+map[bool]string{true: "ua", false: "direct"}[wrap], func(t *testing.T) {
				wall := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
				mono := 10 * time.Second
				date := wall.Add(120 * time.Second).Format(stdhttp.TimeFormat)
				bodyRead := false
				client := &DefaultHttpClient{wallNow: func() time.Time { return wall }, monotonicNow: func() time.Duration { return mono }}
				client.client = &stdhttp.Client{Transport: retryRoundTripper(func(req *stdhttp.Request) (*stdhttp.Response, error) {
					if wrap && req.Header.Get("User-Agent") != "fixture/1" {
						t.Error("UA missing")
					}
					return &stdhttp.Response{StatusCode: 503, Header: stdhttp.Header{"Retry-After": {date}, "X-Acs-Request-Id": {"request-1"}}, Body: retryBody{read: func(p []byte) (int, error) {
						if bodyRead {
							return 0, io.EOF
						}
						bodyRead = true
						wall = wall.Add(300 * time.Second)
						mono += time.Second
						if failedBody {
							return 0, io.ErrUnexpectedEOF
						}
						return copy(p, "broken JSON"), io.EOF
					}}}, nil
				})}
				var transport HttpClient = client
				if wrap {
					transport = &userAgentClient{delegate: client, value: "fixture/1"}
				}
				resp, m, err := ExecuteContextWithRetryMetadata(transport, context.Background(), &domain.HttpRequest{URL: "https://fixture.invalid", Method: enums.HttpMethodGet})
				deadline, valid := m.NotBefore()
				if !valid || deadline != 130*time.Second || m.HTTPStatus() != 503 {
					t.Fatalf("receive snapshot lost: %+v", m)
				}
				if failedBody {
					if resp != nil || err == nil || retry.FromError(err) != m {
						t.Fatal("read failure lost response snapshot", err)
					}
				} else if err != nil || resp == nil || string(resp.Body) != "broken JSON" {
					t.Fatal("normal response changed", err)
				}
			})
		}
	}
}

type legacyRetryClient struct {
	response *domain.HttpResponse
	err      error
}

type embeddedLegacyRetryClient struct {
	*DefaultHttpClient
	calls int
	err   error
}

func (c *embeddedLegacyRetryClient) ExecuteContext(context.Context, *domain.HttpRequest) (*domain.HttpResponse, error) {
	c.calls++
	return nil, c.err
}

func TestEmbeddedDefaultTransportKeepsLegacyDispatch(t *testing.T) {
	injected := &embeddedLegacyRetryClient{
		DefaultHttpClient: NewDefaultHttpClient(100, 100),
		err:               stderrors.New("custom transport"),
	}
	wrapped, err := WithUserAgentConfiguration(injected, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, transport := range []HttpClient{injected, wrapped} {
		_, metadata, err := ExecuteContextWithRetryMetadata(transport, context.Background(), nil)
		if err != injected.err || metadata != (retry.Metadata{}) {
			t.Fatalf("custom ExecuteContext was bypassed for %T: %v", transport, err)
		}
	}
	_, err = wrapped.ExecuteContext(context.Background(), nil)
	if err != injected.err || injected.calls != 3 {
		t.Fatalf("legacy dispatch changed: calls=%d err=%v", injected.calls, err)
	}
}

func (c legacyRetryClient) Execute(*domain.HttpRequest) (*domain.HttpResponse, error) {
	return c.response, c.err
}
func (c legacyRetryClient) ExecuteContext(context.Context, *domain.HttpRequest) (*domain.HttpResponse, error) {
	return c.response, c.err
}
func (c legacyRetryClient) Get(string, map[string]string) (*domain.HttpResponse, error) {
	return c.response, c.err
}
func (c legacyRetryClient) Post(string, map[string]string, interface{}) (*domain.HttpResponse, error) {
	return c.response, c.err
}

func TestLegacyRetryMetadataBoundaryAndOldErrorSemantics(t *testing.T) {
	legacy := legacyRetryClient{response: &domain.HttpResponse{StatusCode: 429, Headers: map[string][]string{"Retry-After": {"120"}}}}
	_, m, err := ExecuteContextWithRetryMetadata(legacy, context.Background(), nil)
	deadline, ok := m.NotBefore()
	if err != nil || !ok || deadline < 120*time.Second || m.HTTPStatus() != 429 {
		t.Fatal("legacy visible headers not sampled")
	}
	legacy.response = nil
	legacy.err = stderrors.New("transport failed before headers")
	_, m, err = ExecuteContextWithRetryMetadata(&userAgentClient{delegate: legacy}, context.Background(), nil)
	if m != (retry.Metadata{}) || err != legacy.err {
		t.Fatal("legacy error replaced")
	}
	client := NewDefaultHttpClient(100, 100)
	resp, err := client.ExecuteContext(context.Background(), nil)
	if resp != nil || err == nil || retry.FromError(err) != (retry.Metadata{}) {
		t.Fatal("old nil-request contract changed")
	}
}

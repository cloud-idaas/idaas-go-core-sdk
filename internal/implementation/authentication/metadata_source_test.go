package authentication

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

type metadataTestClock struct{ wall, mono int64 }

type hintedMetadataError struct{ metadata retry.Metadata }

func (e hintedMetadataError) Error() string                 { return "private metadata diagnostic" }
func (e hintedMetadataError) RetryMetadata() retry.Metadata { return e.metadata }

func TestMetadataFailureCopyRetainsTruncatedHints_GR16(t *testing.T) {
	m := internalretry.Parse(503, map[string][]string{"Retry-After": {"120"}}, time.Now(), 0)
	var deep error = sdkerrors.WithRetryMetadata(sdkerrors.NewHttpError("HTTP", "private metadata diagnostic", 503, nil), m)
	for i := 0; i < 16; i++ {
		deep = sdkerrors.NewCacheError("Cache", "private metadata diagnostic", deep)
	}
	for _, input := range []error{deep, hintedMetadataError{m}} {
		first, second := copyMetadataFailure(input), copyMetadataFailure(input)
		if retry.FromError(first) != m || retry.FromError(second) != m || first == second {
			t.Fatal("metadata snapshot lost hints or isolation")
		}
		if strings.Contains(fmt.Sprintf("%v %+v %#v", first, first, first), "private metadata diagnostic") {
			t.Fatal("metadata snapshot retained unsafe text")
		}
		for nodes := 0; first != nil; nodes++ {
			if nodes >= 16 {
				t.Fatal("metadata snapshot exceeded node budget")
			}
			first = errors.Unwrap(first)
		}
	}
}

// Observing Done pins each caller inside the shared wait without scheduler sleeps.
type metadataWaitingContext struct {
	context.Context
	observed chan struct{}
	once     sync.Once
}

func (c *metadataWaitingContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.observed) })
	return c.Context.Done()
}

func (c *metadataTestClock) set(seconds time.Duration) {
	atomic.StoreInt64(&c.wall, int64(seconds))
	atomic.StoreInt64(&c.mono, int64(seconds))
}
func (c *metadataTestClock) bind(s *metadataSource) {
	s.wallNow = func() time.Time { return time.Unix(1000, 0).Add(time.Duration(atomic.LoadInt64(&c.wall))) }
	s.monotonicNow = func() time.Duration { return time.Duration(atomic.LoadInt64(&c.mono)) }
	s.random = func() float64 { return 0 }
}

func metadataTestProvider(cloud string, client *ctxAwareAzureMock) (provider.OidcTokenProvider, *metadataSource) {
	if cloud == "gcp" {
		p := NewGcpVmOidcTokenProvider(client, "https://issuer.invalid")
		return p, &p.metadataSource
	}
	p := NewAzureVmOidcTokenProvider(client)
	return p, &p.metadataSource
}
func metadataTestResponse(cloud, token string, exp int64) *domain.HttpResponse {
	body := []byte(token)
	if cloud == "azure" {
		body = makeAzureImdsResponseBody(token, exp)
	}
	return &domain.HttpResponse{StatusCode: 200, Body: body}
}

func TestMetadataSourceFixedPlanAndSuccessfulMinimumInterval_GR10_GR14(t *testing.T) {
	for _, cloud := range []string{"gcp", "azure"} {
		t.Run(cloud, func(t *testing.T) {
			clock := &metadataTestClock{}
			token := makeFakeJwt(1300)
			client := &ctxAwareAzureMock{respondFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
				return metadataTestResponse(cloud, token, 1300), nil
			}}
			p, s := metadataTestProvider(cloud, client)
			defer s.Close()
			clock.bind(s)
			var wg sync.WaitGroup
			for i := 0; i < 20; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if got, err := p.GetOidcTokenWithContext(context.Background()); err != nil || got != token {
						t.Errorf("cold read: got %q, error %v", got, err)
					}
				}()
			}
			wg.Wait()
			if client.count() != 1 || s.refreshAt != 240*time.Second {
				t.Fatalf("calls=%d refreshAt=%v", client.count(), s.refreshAt)
			}
			clock.set(240 * time.Second)
			if _, err := p.GetOidcTokenWithContext(context.Background()); err != nil {
				t.Fatal(err)
			}
			clock.set(240*time.Second + 100*time.Millisecond)
			for i := 0; i < 20; i++ {
				if got, err := p.GetOidcTokenWithContext(context.Background()); err != nil || got != token {
					t.Fatalf("success-limited read got %q, %v", got, err)
				}
			}
			if client.count() != 2 || s.refreshAt != 240*time.Second || s.lastAttemptStart != 240*time.Second {
				t.Fatalf("successful reads moved plan or interval: calls=%d", client.count())
			}
			clock.set(241 * time.Second)
			for i := 0; i < 64; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if _, err := p.GetOidcTokenWithContext(context.Background()); err != nil {
						t.Error(err)
					}
				}()
			}
			wg.Wait()
			if client.count() != 3 {
				t.Fatalf("eligible concurrent calls=%d", client.count())
			}
			clock.set(300 * time.Second)
			if got, err := p.GetOidcTokenWithContext(context.Background()); err == nil || got != "" {
				t.Fatal("expired token was delivered")
			}
		})
	}
}

func TestMetadataSourceFailureCooldownDoesNotFallback_GR14(t *testing.T) {
	for _, cloud := range []string{"gcp", "azure"} {
		t.Run(cloud, func(t *testing.T) {
			clock := &metadataTestClock{}
			var failing int32
			client := &ctxAwareAzureMock{respondFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
				if atomic.LoadInt32(&failing) != 0 {
					return &domain.HttpResponse{StatusCode: 503, Body: []byte("sensitive source body")}, nil
				}
				return metadataTestResponse(cloud, makeFakeJwt(1300), 1300), nil
			}}
			p, s := metadataTestProvider(cloud, client)
			defer s.Close()
			clock.bind(s)
			if _, err := p.GetOidcTokenWithContext(context.Background()); err != nil {
				t.Fatal(err)
			}
			clock.set(240 * time.Second)
			atomic.StoreInt32(&failing, 1)
			_, first := p.GetOidcTokenWithContext(context.Background())
			if first == nil || s.failures != 1 || s.retryAt != 241*time.Second {
				t.Fatalf("first failure=%v count=%d retryAt=%v", first, s.failures, s.retryAt)
			}
			first.(*sdkerrors.HttpError).StatusCode = 401
			clock.set(240*time.Second + 100*time.Millisecond)
			_, second := p.GetOidcTokenWithContext(context.Background())
			if second == nil || second == first || second.(*sdkerrors.HttpError).StatusCode != 503 || client.count() != 2 {
				t.Fatalf("failed read must return independent safe error: %v, calls=%d", second, client.count())
			}
			// A wall-clock jump to E cannot bypass the monotonic cooldown.
			atomic.StoreInt64(&clock.wall, int64(300*time.Second))
			if got, err := p.GetOidcTokenWithContext(context.Background()); err == nil || got != "" || client.count() != 2 {
				t.Fatal("expiry bypassed cooldown")
			}
			clock.set(241 * time.Second)
			if _, err := p.GetOidcTokenWithContext(context.Background()); err == nil || client.count() != 3 || s.failures != 2 || s.retryAt != 243*time.Second {
				t.Fatal("cooldown completion cleared failure without a real success")
			}
			clock.set(243 * time.Second)
			atomic.StoreInt32(&failing, 0)
			if _, err := p.GetOidcTokenWithContext(context.Background()); err != nil || s.failures != 0 {
				t.Fatalf("recovery=%v failures=%d", err, s.failures)
			}
		})
	}
}

func TestMetadataSourceRotationAndUnknownExpiration_GR11_GR12(t *testing.T) {
	for _, cloud := range []string{"gcp", "azure"} {
		t.Run(cloud, func(t *testing.T) {
			clock := &metadataTestClock{}
			var version int32
			client := &ctxAwareAzureMock{respondFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
				switch atomic.LoadInt32(&version) {
				case 0:
					return metadataTestResponse(cloud, makeFakeJwt(1300), 1300), nil
				case 1:
					return metadataTestResponse(cloud, makeFakeJwt(1300)+"rotated", 1300), nil
				case 2:
					return metadataTestResponse(cloud, makeFakeJwt(1301), 1301), nil
				default:
					return metadataTestResponse(cloud, "opaque", 0), nil
				}
			}}
			p, s := metadataTestProvider(cloud, client)
			defer s.Close()
			clock.bind(s)
			if _, err := p.GetOidcTokenWithContext(context.Background()); err != nil {
				t.Fatal(err)
			}
			clock.set(240 * time.Second)
			atomic.StoreInt32(&version, 1)
			if _, err := p.GetOidcTokenWithContext(context.Background()); err != nil || s.refreshAt != 288*time.Second {
				t.Fatalf("rotated plan=%v, error=%v", s.refreshAt, err)
			}
			clock.set(288 * time.Second)
			atomic.StoreInt32(&version, 2)
			if _, err := p.GetOidcTokenWithContext(context.Background()); err != nil || s.refreshAt != 298400*time.Millisecond {
				t.Fatalf("extended plan=%v, error=%v", s.refreshAt, err)
			}
			clock.set(299 * time.Second)
			atomic.StoreInt32(&version, 3)
			for i := 0; i < 3; i++ {
				if got, err := p.GetOidcTokenWithContext(context.Background()); err != nil || got != "opaque" {
					t.Fatalf("unknown E=%q,%v", got, err)
				}
			}
			if client.count() != 6 || s.cachedToken != "" || s.expiresAt != 0 {
				t.Fatalf("unknown expiration was cached: calls=%d", client.count())
			}
		})
	}
}

func TestMetadataSourceCancelledWaiterAndClosedOwner_GR06(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	client := &ctxAwareAzureMock{respondFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
		close(started)
		<-release
		return metadataTestResponse("gcp", makeFakeJwt(1300), 1300), nil
	}}
	p, s := metadataTestProvider("gcp", client)
	(&metadataTestClock{}).bind(s)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { _, err := p.GetOidcTokenWithContext(ctx); result <- err }()
	<-started
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("caller cancellation=%v", err)
	}
	// Close must reject late work even if the custom transport ignores cancel.
	s.mu.Lock()
	flight := s.inflight
	s.mu.Unlock()
	_ = s.Close()
	close(release)
	<-flight.done
	if got, err := p.GetOidcTokenWithContext(context.Background()); err == nil || got != "" {
		t.Fatal("closed owner accepted a read")
	}
	if client.count() != 1 || s.failures != 0 {
		t.Fatalf("close counted as source failure: calls=%d failures=%d", client.count(), s.failures)
	}
}

func TestMetadataSourceRetryHintSurvivesProjection(t *testing.T) {
	clock := &metadataTestClock{}
	client := &ctxAwareAzureMock{respondFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
		return &domain.HttpResponse{StatusCode: 503, Headers: map[string][]string{"Retry-After": {"120"}}}, nil
	}}
	p, s := metadataTestProvider("gcp", client)
	defer s.Close()
	clock.bind(s)
	_, err := p.GetOidcTokenWithContext(context.Background())
	metadata := retry.FromError(err)
	if metadata.HTTPStatus() != 503 {
		t.Fatalf("status lost: %v", err)
	}
	deadline, ok := metadata.NotBefore()
	if !ok || deadline < 120*time.Second || s.retryAt < 60*time.Second {
		t.Fatalf("source retried before capped server deadline: %v %v", s.retryAt, deadline)
	}
}

func TestMetadataSourceRejectedResponseIgnoresServerWait_GR09(t *testing.T) {
	for _, status := range []int{401, 403, 400} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			client := &ctxAwareAzureMock{respondFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
				return &domain.HttpResponse{StatusCode: status, Headers: map[string][]string{"Retry-After": {"120"}}}, nil
			}}
			p, s := metadataTestProvider("gcp", client)
			defer s.Close()
			(&metadataTestClock{}).bind(s)
			_, err := p.GetOidcTokenWithContext(context.Background())
			if err == nil || retry.FromError(err).HTTPStatus() != status || s.retryAt != time.Second {
				t.Fatalf("non-retryable HTTP status used server wait: status=%d err=%v retryAt=%v", status, err, s.retryAt)
			}
		})
	}
}

func TestMetadataSourceExistingFlightWaitsAndChecksDeliveryExpiration(t *testing.T) {
	s := newMetadataSource()
	defer s.Close()
	clock := &metadataTestClock{}
	clock.bind(&s)
	s.cachedToken, s.expiresAt, s.refreshAt = "old", 1300, 0
	flight := &metadataFlight{done: make(chan struct{}), token: "old", expiresAt: 1300}
	s.inflight = flight
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := s.get(ctx, "source", "source", nil); err != context.Canceled || got != "" {
		t.Fatal("cancelled entry joined shared work")
	}
	ctx, cancel = context.WithCancel(context.Background())
	go cancel()
	if got, err := s.get(ctx, "source", "source", nil); err != context.Canceled || got != "" {
		t.Fatal("existing flight returned old valid token without waiting")
	}
	clock.set(300 * time.Second)
	close(flight.done)
	if got, err := s.wait(context.Background(), flight); err == nil || got != "" {
		t.Fatal("token expired during flight was delivered")
	}
}

func TestMetadataSourceMinimumIntervalAtExpiryDoesNotReturnSuccess(t *testing.T) {
	s := newMetadataSource()
	defer s.Close()
	clock := &metadataTestClock{}
	clock.bind(&s)
	s.cachedToken, s.expiresAt = "old", 1001
	s.attempted, s.lastAttemptStart = true, 500*time.Millisecond
	clock.set(time.Second)
	if got, err := s.get(context.Background(), "source", "source", nil); err == nil || got != "" {
		t.Fatal("minimum interval allowed an expired token")
	}
	s.failure = sdkerrors.NewCredentialError("SourceFailure", "safe", nil)
	if got, err := s.get(context.Background(), "source", "source", nil); err == nil || got != "" || s.failures != 0 {
		t.Fatal("elapsed failure cooldown converted into successful minimum-interval delivery")
	}
}

func TestMetadataFailureSnapshotRetainsBoundedSafeSDKCauses(t *testing.T) {
	const secret = "client_secret=synthetic-sensitive"
	for _, cause := range []error{
		sdkerrors.NewHttpError("HTTP_503", secret, 503, context.DeadlineExceeded),
		sdkerrors.NewConfigError("Config", secret, nil),
		sdkerrors.NewCredentialError("Credential", secret, nil),
		sdkerrors.NewClientError("Client", secret, nil),
		sdkerrors.NewServerError("HTTP_503", secret, 503, nil),
		sdkerrors.NewOAuth2Error(401, "invalid_client", secret, secret, nil),
		sdkerrors.NewEncodingError("Encoding", secret, nil),
		sdkerrors.NewCacheError("Cache", secret, nil),
		sdkerrors.NewConcurrentOperationError(secret, nil),
		sdkerrors.NewUnexpectedError(secret, nil),
	} {
		t.Run(fmt.Sprintf("%T", cause), func(t *testing.T) {
			original := sdkerrors.NewCredentialError("Source", secret, cause)
			first, second := copyMetadataFailure(original), copyMetadataFailure(original)
			if first == second || reflect.TypeOf(errors.Unwrap(first)) != reflect.TypeOf(cause) || errors.Unwrap(first) == cause {
				t.Fatal("safe SDK cause type or copy ownership was lost")
			}
			if strings.Contains(fmt.Sprintf("%+v", first), secret) {
				t.Fatal("unsafe cause message leaked")
			}
			if detail, ok := errors.Unwrap(first).(*sdkerrors.HttpError); ok && (detail.StatusCode != 503 || !errors.Is(detail, context.DeadlineExceeded) || detail.RawBody != "") {
				t.Fatal("safe status or context sentinel was lost")
			}
		})
	}
	cyclic := sdkerrors.NewCredentialError("Cycle", "safe", nil)
	cyclic.Cause = cyclic
	copied := copyMetadataFailure(cyclic)
	depth := 0
	for copied != nil {
		depth++
		copied = errors.Unwrap(copied)
		if depth > 16 {
			t.Fatal("cyclic cause snapshot was not bounded")
		}
	}
	if copyMetadataFailure(nil) != nil || metadataIdentifier("client_secret=bad") != "" {
		t.Fatal("unsafe diagnostic field accepted")
	}
	var typedNil *sdkerrors.CredentialError
	if copyMetadataFailure(typedNil) == nil {
		t.Fatal("typed nil failure produced a successful result")
	}
}

func TestMetadataSourceUnknownExpirationSharesOnlyOverlappingReads_GR10_GR12(t *testing.T) {
	for _, cloud := range []string{"gcp", "azure"} {
		t.Run(cloud, func(t *testing.T) {
			release := make(chan struct{})
			started := make(chan struct{})
			var startOnce, releaseOnce sync.Once
			client := &ctxAwareAzureMock{release: release, respondFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
				return metadataTestResponse(cloud, "opaque-token", 0), nil
			}}
			client.panicFn = func(*domain.HttpRequest) { startOnce.Do(func() { close(started) }) }
			p, s := metadataTestProvider(cloud, client)
			defer s.Close()
			(&metadataTestClock{}).bind(s)
			var wg sync.WaitGroup
			defer func() { releaseOnce.Do(func() { close(release) }); wg.Wait() }()
			observed := make([]chan struct{}, 20)
			for i := range observed {
				observed[i] = make(chan struct{})
				ctx := &metadataWaitingContext{Context: context.Background(), observed: observed[i]}
				wg.Add(1)
				go func() {
					defer wg.Done()
					if token, err := p.GetOidcTokenWithContext(ctx); err != nil || token != "opaque-token" {
						t.Errorf("shared unknown-E read=%q,%v", token, err)
					}
				}()
			}
			for _, waiting := range observed {
				<-waiting
			}
			// Waiters may all register before the detached worker gets CPU time.
			<-started
			if client.count() != 1 {
				t.Fatalf("overlapping reads issued %d requests", client.count())
			}
			releaseOnce.Do(func() { close(release) })
			wg.Wait()
			if token, err := p.GetOidcTokenWithContext(context.Background()); err != nil || token != "opaque-token" || client.count() != 2 {
				t.Fatalf("unknown E was cached across rounds: %q,%v calls=%d", token, err, client.count())
			}
		})
	}
}

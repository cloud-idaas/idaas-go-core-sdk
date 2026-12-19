package authentication

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	stderrors "errors"
	"math/rand"
	"reflect"
	"sync"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/diagnostic"
	internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

// metadataSource coordinates only IMDS reads. Token endpoint calls retain their
// own lifecycle and are never cached by this coordinator.
type metadataSource struct {
	mu               sync.Mutex
	baseCtx          context.Context
	cancel           context.CancelFunc
	imdsTimeout      time.Duration
	closed           bool
	inflight         *metadataFlight
	cachedToken      string
	expiresAt        int64
	refreshAt        time.Duration
	lastAttemptStart time.Duration
	attempted        bool
	failures         uint32
	retryAt          time.Duration
	failure          error
	wallNow          func() time.Time
	monotonicNow     func() time.Duration
	random           func() float64
}

type metadataFlight struct {
	done      chan struct{}
	token     string
	expiresAt int64
	err       error
}

func newMetadataSource() metadataSource {
	ctx, cancel := context.WithCancel(context.Background())
	// Use a private seed on Go 1.18 too, without changing the host's global RNG.
	seed := time.Now().UnixNano()
	var entropy [8]byte
	if _, err := cryptorand.Read(entropy[:]); err == nil {
		seed = int64(binary.LittleEndian.Uint64(entropy[:]))
	}
	random := rand.New(rand.NewSource(seed))
	// Calls are serialized by the source mutex.
	return metadataSource{baseCtx: ctx, cancel: cancel, wallNow: time.Now, monotonicNow: internalretry.MonotonicNow, random: random.Float64}
}

// configure is used before publication, never while a source is being read.
func (s *metadataSource) configure(ctx context.Context, timeout time.Duration) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.cancel()
	s.baseCtx, s.cancel = context.WithCancel(ctx)
	s.imdsTimeout = timeout
}

func (s *metadataSource) Close() error {
	s.mu.Lock()
	s.closed = true
	s.cancel()
	s.cachedToken = ""
	s.mu.Unlock()
	return nil
}

// ResetFailureCooldown clears an active IMDS failure cooldown without discarding an already cached valid token.
func (s *metadataSource) ResetFailureCooldown() {
	s.mu.Lock()
	if s.failure != nil {
		s.failure, s.failures, s.retryAt = nil, 0, 0
	}
	s.mu.Unlock()
}

func (s *metadataSource) get(ctx context.Context, code, event string, fetch func(context.Context) (string, int64, error)) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.mu.Lock()
	if s.closed || s.baseCtx.Err() != nil {
		s.mu.Unlock()
		return "", context.Canceled
	}
	now, mono := s.wallNow(), s.monotonicNow()
	valid := s.cachedToken != "" && s.expiresAt > 0 && now.Before(time.Unix(s.expiresAt, 0))
	if valid && mono < s.refreshAt {
		token := s.cachedToken
		s.mu.Unlock()
		return token, nil
	}
	if s.inflight != nil {
		flight := s.inflight
		s.mu.Unlock()
		return s.wait(ctx, flight)
	}
	if s.failure != nil && mono < s.retryAt {
		err := copyMetadataFailure(s.failure)
		s.mu.Unlock()
		return "", err
	}
	if s.attempted && s.expiresAt > 0 && mono < s.lastAttemptStart+time.Second {
		if valid && s.failure == nil {
			token := s.cachedToken
			s.mu.Unlock()
			return token, nil
		}
		err := copyMetadataFailure(s.failure)
		if err == nil {
			err = errors.NewCredentialError(code, "metadata token is unavailable before the next refresh attempt", nil)
		}
		s.mu.Unlock()
		return "", err
	}
	flight := &metadataFlight{done: make(chan struct{})}
	s.inflight, s.lastAttemptStart, s.attempted = flight, mono, true
	base, timeout := s.baseCtx, s.imdsTimeout
	if timeout <= 0 {
		timeout = constants.DefaultAzureImdsTimeout
	}
	s.mu.Unlock()
	go s.run(flight, base, timeout, code, event, fetch)
	return s.wait(ctx, flight)
}

func (s *metadataSource) wait(ctx context.Context, flight *metadataFlight) (string, error) {
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-s.baseCtx.Done():
		return "", context.Canceled
	case <-flight.done:
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.baseCtx.Err() != nil {
		return "", context.Canceled
	}
	if flight.err != nil {
		return "", copyMetadataFailure(flight.err)
	}
	if flight.expiresAt > 0 && !s.wallNow().Before(time.Unix(flight.expiresAt, 0)) {
		return "", errors.NewCredentialError(constants.InvalidTokenResponse, "metadata token has expired", nil)
	}
	return flight.token, nil
}

func (s *metadataSource) run(flight *metadataFlight, base context.Context, timeout time.Duration, code, event string, fetch func(context.Context) (string, int64, error)) {
	ctx, cancel := context.WithTimeout(base, timeout)
	defer cancel()
	func() {
		defer func() {
			if recover() != nil {
				flight.token, flight.err = "", errors.NewCredentialError(code, "metadata fetch panicked", nil)
				// Logging is outside the source lock. A custom logger cannot strand a flight.
				func() {
					defer func() { _ = recover() }()
					logger.Default().Error(logger.WithoutCancel(base), "metadata fetch panic recovered", "event", event, "status", "panic", "error_code", code)
				}()
			}
		}()
		flight.token, flight.expiresAt, flight.err = fetch(ctx)
	}()
	if flight.err == nil {
		flight.err = ctx.Err()
	}
	// Error accessors can execute injected code, including Close. Finish the
	// entire projection before locking; only SDK-owned values enter state.
	flight.err = copyMetadataFailure(flight.err)
	metadata := retry.FromError(flight.err)
	s.mu.Lock()
	if s.closed || base.Err() != nil || s.inflight != flight {
		flight.token, flight.err = "", context.Canceled
	} else {
		now, mono := s.wallNow(), s.monotonicNow()
		if flight.err == nil && (flight.token == "" || flight.expiresAt > 0 && !now.Before(time.Unix(flight.expiresAt, 0))) {
			flight.err = errors.NewCredentialError(constants.InvalidTokenResponse, "metadata source returned an empty or expired token", nil)
		}
		if flight.err == nil {
			if flight.expiresAt > 0 {
				if flight.token != s.cachedToken || flight.expiresAt != s.expiresAt {
					ttl := time.Unix(flight.expiresAt, 0).Sub(now)
					lead := ttl / 5
					if lead > 600*time.Second {
						lead = 600 * time.Second
					}
					s.refreshAt = mono + ttl - lead
				}
				s.cachedToken, s.expiresAt = flight.token, flight.expiresAt
			} else {
				s.cachedToken, s.expiresAt = "", 0
			}
			s.failure, s.failures, s.retryAt = nil, 0, 0
		} else {
			flight.token = ""
			s.failure = flight.err
			if s.failures < 5 {
				s.failures++
			}
			switch metadata.HTTPStatus() {
			case 408, 429, 500, 502, 503, 504:
			default:
				if !errors.IsThrottling(flight.err) {
					metadata = retry.Metadata{}
				}
			}
			s.retryAt = internalretry.NextRetryAt(s.failures, mono, metadata, s.random(), s.random())
		}
	}
	if s.inflight == flight {
		s.inflight = nil
	}
	s.mu.Unlock()
	close(flight.done)
}

// Snapshot only SDK-owned, safe fields; never retain transport errors or bodies.
func copyMetadataFailure(err error) error {
	if err == nil {
		return nil
	}
	metadata := retry.FromError(err)
	if copied := copyMetadataCause(err, 0); copied != nil {
		attached := errors.CopyRetryMetadata(copied, errors.WithRetryMetadata(
			errors.NewCredentialError(constants.InvalidTokenResponse, "metadata credential acquisition failed", nil), metadata))
		if metadata != (retry.Metadata{}) && retry.FromError(attached) != metadata {
			return errors.WithRetryMetadata(errors.NewHttpError("HttpError", "metadata credential acquisition failed", metadata.HTTPStatus(), copied), metadata)
		}
		return attached
	}
	if metadata != (retry.Metadata{}) {
		return errors.WithRetryMetadata(errors.NewHttpError("HttpError", "metadata credential acquisition failed", metadata.HTTPStatus(), nil), metadata)
	}
	return errors.NewCredentialError(constants.InvalidTokenResponse, "metadata credential acquisition failed", nil)
}

func metadataIdentifier(value string) string {
	if diagnostic.ValidIdentifier(value) {
		return value
	}
	return ""
}

// Causes are bounded even for SDK errors whose public Cause was made cyclic.
func copyMetadataCause(err error, depth int) error {
	remaining := 15
	return copyMetadataCauseWithBudget(err, depth, &remaining)
}

func copyMetadataCauseWithBudget(err error, depth int, remaining *int) (copied error) {
	if depth >= 15 || *remaining == 0 {
		return nil
	}
	*remaining--
	if err == nil {
		return nil
	}
	defer func() { _ = recover() }()
	value := reflect.ValueOf(err)
	switch value.Kind() {
	case reflect.Ptr, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface:
		if value.IsNil() {
			return nil
		}
	}
	if err == context.Canceled || err == context.DeadlineExceeded {
		return err
	}
	const message = "metadata credential acquisition failed"
	switch e := err.(type) {
	case *errors.HttpError:
		snapshot := *e
		snapshot.Cause = nil
		copied = errors.NewHttpError(metadataIdentifier(snapshot.Code), message, snapshot.StatusCode, copyMetadataCauseWithBudget(e.Cause, depth+1, remaining)).WithRequestId(metadataIdentifier(snapshot.RequestId()))
	case *errors.ConfigError:
		snapshot := e.ClientError
		snapshot.Cause = nil
		copied = errors.NewConfigError(metadataIdentifier(snapshot.Code), message, copyMetadataCauseWithBudget(e.Cause, depth+1, remaining)).WithRequestId(metadataIdentifier(snapshot.RequestId()))
	case *errors.CredentialError:
		snapshot := *e
		snapshot.Cause = nil
		copied = errors.NewCredentialError(metadataIdentifier(snapshot.Code), message, copyMetadataCauseWithBudget(e.Cause, depth+1, remaining)).WithRequestId(metadataIdentifier(snapshot.RequestId()))
	case *errors.ClientError:
		snapshot := *e
		snapshot.Cause = nil
		copied = errors.NewClientError(metadataIdentifier(snapshot.Code), message, copyMetadataCauseWithBudget(e.Cause, depth+1, remaining)).WithRequestId(metadataIdentifier(snapshot.RequestId()))
	case *errors.ServerError:
		snapshot := *e
		snapshot.Cause = nil
		copied = errors.NewServerError(metadataIdentifier(snapshot.Code), message, snapshot.StatusCode, copyMetadataCauseWithBudget(e.Cause, depth+1, remaining)).WithRequestId(metadataIdentifier(snapshot.RequestId()))
	case *errors.OAuth2Error:
		snapshot := *e
		snapshot.Cause = nil
		copied = errors.NewOAuth2Error(snapshot.HTTPStatus, snapshot.Sanitized(nil).OAuthCode, "", "", copyMetadataCauseWithBudget(e.Cause, depth+1, remaining)).WithRequestId(metadataIdentifier(snapshot.RequestId()))
	case *errors.EncodingError:
		snapshot := *e
		snapshot.Cause = nil
		copied = errors.NewEncodingError(metadataIdentifier(snapshot.Code), message, copyMetadataCauseWithBudget(e.Cause, depth+1, remaining)).WithRequestId(metadataIdentifier(snapshot.RequestId()))
	case *errors.CacheError:
		copied = errors.NewCacheError(metadataIdentifier(e.Code), message, copyMetadataCauseWithBudget(e.Cause, depth+1, remaining))
	case *errors.ConcurrentOperationError:
		snapshot := e.ClientError
		snapshot.Cause = nil
		result := errors.NewConcurrentOperationError(message, copyMetadataCauseWithBudget(e.Cause, depth+1, remaining)).WithRequestId(metadataIdentifier(snapshot.RequestId()))
		result.Code = metadataIdentifier(snapshot.Code)
		copied = result
	case *errors.IDaaSUnexpectedError:
		copied = errors.NewUnexpectedError(message, copyMetadataCauseWithBudget(e.Cause, depth+1, remaining))
	default:
		// Traverse unknown wrappers without retaining their objects or text.
		// All branches share the same budget, including cycles and wide trees.
		switch wrapped := err.(type) {
		case interface{ Unwrap() []error }:
			var causes []error
			for _, cause := range wrapped.Unwrap() {
				if *remaining == 0 {
					break
				}
				if safe := copyMetadataCauseWithBudget(cause, depth+1, remaining); safe != nil {
					causes = append(causes, safe)
				}
			}
			if len(causes) == 1 {
				return causes[0]
			}
			if len(causes) > 1 {
				return &metadataFailureCauses{causes: causes, metadata: retry.FromError(err)}
			}
		case interface{ Unwrap() error }:
			return copyMetadataCauseWithBudget(wrapped.Unwrap(), depth+1, remaining)
		}
		return nil
	}
	return errors.CopyRetryMetadata(copied, err)
}

// Only detached SDK errors and context sentinels enter this acyclic snapshot.
// Explicit matching keeps multi-cause classifications available on Go 1.18.
type metadataFailureCauses struct {
	causes   []error
	metadata retry.Metadata
}

func (metadataFailureCauses) Error() string {
	return "multiple metadata credential acquisition failures"
}
func (e metadataFailureCauses) Unwrap() []error               { return e.causes }
func (e metadataFailureCauses) RetryMetadata() retry.Metadata { return e.metadata }
func (e metadataFailureCauses) Is(target error) bool {
	for _, cause := range e.causes {
		if stderrors.Is(cause, target) {
			return true
		}
	}
	return false
}
func (e metadataFailureCauses) As(target interface{}) bool {
	for _, cause := range e.causes {
		if stderrors.As(cause, target) {
			return true
		}
	}
	return false
}

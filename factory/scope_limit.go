package factory

import (
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

// Only the original server hint survives a failed scope creation. The
// diagnostic consists exclusively of bounded fields, never the source error.
type scopeLimit struct {
	until           time.Duration
	metadata        retry.Metadata
	code, requestID string
}

func newScopeLimit(err error) scopeLimit {
	metadata := retry.FromError(err)
	until, ok := metadata.NotBefore()
	if !ok {
		return scopeLimit{}
	}
	failure := errors.Classify(err)
	if !failure.IsThrottling && metadata.HTTPStatus() != 503 && metadata.HTTPStatus() != 429 {
		return scopeLimit{}
	}
	if !errors.IsBoundedErrorCode(failure.ErrorCode) {
		failure.ErrorCode = "OAuth2Error"
	}
	if !errors.IsValidRequestId(failure.RequestId) {
		failure.RequestId = ""
	}
	return scopeLimit{until: until, metadata: metadata, code: failure.ErrorCode, requestID: failure.RequestId}
}

func (limit scopeLimit) failure() error {
	status := limit.metadata.HTTPStatus()
	var cause error
	if status >= 500 {
		cause = errors.NewServerError(limit.code, "scope credential request failed", status, nil).WithRequestId(limit.requestID)
	} else {
		cause = errors.NewOAuth2Error(status, limit.code, "", "", nil).WithRequestId(limit.requestID)
	}
	return errors.NewCacheError(cache.ErrRefreshInBackoff.Code, cache.ErrRefreshInBackoff.Message,
		errors.WithRetryMetadata(cause, limit.metadata))
}

// Caller holds f.mu.
func (f *IDaaSCredentialProviderFactory) scopeNow() time.Duration {
	if f.warmupMonotonicNow != nil {
		return f.warmupMonotonicNow()
	}
	return internalretry.MonotonicNow()
}

func (f *IDaaSCredentialProviderFactory) rememberScopeLimit(key string, limit scopeLimit) {
	now := f.scopeNow()
	if limit.until <= now {
		return
	}
	if limit.until-now > time.Minute {
		limit.until = now + time.Minute
	}
	if f.scopeLimits == nil {
		f.scopeLimits = make(map[string]scopeLimit)
	}
	for k, previous := range f.scopeLimits {
		if previous.until <= now {
			delete(f.scopeLimits, k)
		}
	}
	f.scopeLimits[key] = limit
}

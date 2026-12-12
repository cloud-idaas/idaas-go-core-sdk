package errors

import (
	"context"

	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

type retryMetadata struct{ metadata retry.Metadata }

// RetryMetadata returns the immutable response scheduling snapshot, if present.
func (m retryMetadata) RetryMetadata() retry.Metadata { return m.metadata }

// WithRetryMetadata copies a known SDK error and attaches only the immutable
// scheduling snapshot. It does not mutate the supplied error or sanitize its
// existing diagnostic fields. Sanitize those fields before crossing trust
// boundaries. CacheError and IDaaSUnexpectedError only forward to an existing,
// supported Cause. Unknown errors and chains without a carrier are unchanged.
func WithRetryMetadata(err error, metadata retry.Metadata) error {
	if isNilError(err) || metadata == (retry.Metadata{}) || retry.FromError(err) == metadata {
		return err
	}
	// Match FromError's readable depth (the root plus sixteen causes).
	if copied, ok := copyWithRetryMetadata(err, metadata, 17, false); ok {
		return copied
	}
	return err
}

func copyWithRetryMetadata(err error, metadata retry.Metadata, remaining int, diagnostic bool) (error, bool) {
	if remaining == 0 || isNilError(err) {
		return err, false
	}
	switch e := err.(type) {
	case *ClientError:
		snapshot := *e
		snapshot.retryMetadata = retryMetadata{metadata: metadata}
		return &snapshot, true
	case *ServerError:
		snapshot := *e
		snapshot.retryMetadata = retryMetadata{metadata: metadata}
		return &snapshot, true
	case *HttpError:
		snapshot := *e
		snapshot.retryMetadata = retryMetadata{metadata: metadata}
		return &snapshot, true
	case *OAuth2Error:
		snapshot := *e
		snapshot.retryMetadata = retryMetadata{metadata: metadata}
		return &snapshot, true
	case *CredentialError:
		snapshot := *e
		snapshot.retryMetadata = retryMetadata{metadata: metadata}
		return &snapshot, true
	case *EncodingError:
		snapshot := *e
		snapshot.retryMetadata = retryMetadata{metadata: metadata}
		return &snapshot, true
	case *CacheError:
		if diagnostic && remaining == 1 {
			return retryDiagnostic(metadata, e.Cause), true
		}
		cause, ok := copyRetryCause(e.Cause, metadata, remaining-1, diagnostic)
		if !ok {
			return err, false
		}
		snapshot := *e
		snapshot.Cause = cause
		return &snapshot, true
	case *IDaaSUnexpectedError:
		if diagnostic && remaining == 1 {
			return retryDiagnostic(metadata, e.Cause), true
		}
		cause, ok := copyRetryCause(e.Cause, metadata, remaining-1, diagnostic)
		if !ok {
			return err, false
		}
		snapshot := *e
		snapshot.Cause = cause
		return &snapshot, true
	case *ConfigError:
		snapshot := *e
		snapshot.retryMetadata = retryMetadata{metadata: metadata}
		return &snapshot, true
	case *ConcurrentOperationError:
		snapshot := *e
		snapshot.retryMetadata = retryMetadata{metadata: metadata}
		return &snapshot, true
	default:
		return err, false
	}
}

func copyRetryCause(cause error, metadata retry.Metadata, remaining int, diagnostic bool) (error, bool) {
	if diagnostic && (cause == nil || cause == context.Canceled || cause == context.DeadlineExceeded) {
		return retryDiagnostic(metadata, cause), true
	}
	return copyWithRetryMetadata(cause, metadata, remaining, diagnostic)
}

func retryDiagnostic(metadata retry.Metadata, cause error) error {
	if cause != context.Canceled && cause != context.DeadlineExceeded {
		cause = nil
	}
	err := NewHttpError("HttpError", "HTTP response scheduling metadata", metadata.HTTPStatus(), cause)
	err.retryMetadata = retryMetadata{metadata: metadata}
	return err
}

// CopyRetryMetadata preserves a source's scheduling hints on an independently
// constructed, sanitized SDK error. It does not sanitize target's existing
// fields. A bounded CacheError/IDaaSUnexpectedError chain without a carrier gets
// a safe HTTP diagnostic leaf. Unknown wrappers and nil targets are unchanged.
// No response data or mutable source error is retained.
func CopyRetryMetadata(target, source error) error {
	metadata := retry.FromError(source)
	if isNilError(target) || metadata == (retry.Metadata{}) || retry.FromError(target) == metadata {
		return target
	}
	if copied, ok := copyWithRetryMetadata(target, metadata, 16, true); ok {
		return copied
	}
	return target
}

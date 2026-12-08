package cache

import (
	"context"

	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/diagnostic"
)

// A snapshot builds a fresh error for each reader. It retains no response body,
// arbitrary message, or reference to an error that the first caller can mutate.
type backoffDiagnostic func() error

func safeBackoffIdentifier(value string) string {
	if diagnostic.ValidIdentifier(value) {
		return value
	}
	return ""
}

type backoffCauses []error

func (backoffCauses) Error() string     { return "multiple refresh causes" }
func (e backoffCauses) Unwrap() []error { return e }

func snapshotBackoffDiagnostic(err error) backoffDiagnostic {
	remaining := 16
	return snapshotBackoffCause(err, &remaining)
}

func snapshotBackoffCause(err error, remaining *int) (snapshot backoffDiagnostic) {
	if *remaining == 0 {
		return nil
	}
	*remaining--
	if err == nil {
		return nil
	}
	// A caller-supplied error can panic in Unwrap. Diagnostics must not
	// interfere with the refresh or expose the panic value.
	defer func() { _ = recover() }()
	build := backoffErrorBuilder(err)
	var child backoffDiagnostic
	switch wrapped := err.(type) {
	case interface{ Unwrap() error }:
		child = snapshotBackoffCause(wrapped.Unwrap(), remaining)
	case interface{ Unwrap() []error }:
		var children []backoffDiagnostic
		for _, cause := range wrapped.Unwrap() {
			if *remaining == 0 {
				break
			}
			if next := snapshotBackoffCause(cause, remaining); next != nil {
				children = append(children, next)
			}
		}
		if len(children) == 1 {
			child = children[0]
		} else if len(children) > 1 {
			child = func() error {
				causes := make(backoffCauses, 0, len(children))
				for _, next := range children {
					causes = append(causes, next())
				}
				return causes
			}
		}
	}
	if build == nil {
		return child
	}
	return func() error {
		if child == nil {
			return build(nil)
		}
		return build(child())
	}
}

func backoffErrorBuilder(err error) func(error) error {
	const message = "credential refresh failed"
	switch err {
	case context.Canceled, context.DeadlineExceeded:
		return func(error) error { return err }
	}
	switch e := err.(type) {
	case *errors.HttpError:
		snapshotValue := *e
		snapshotValue.Cause = nil
		code, id, status := backoffFields(&snapshotValue), safeBackoffIdentifier(snapshotValue.RequestId()), snapshotValue.StatusCode
		return func(cause error) error { return errors.NewHttpError(code, message, status, cause).WithRequestId(id) }
	case *errors.ServerError:
		snapshotValue := *e
		snapshotValue.Cause = nil
		code, id, status := backoffFields(&snapshotValue), safeBackoffIdentifier(snapshotValue.RequestId()), snapshotValue.StatusCode
		// OAuth server errors mirror their cause's code. Use the same safe
		// code on both layers, including when the cause is truncated.
		if oauth, ok := e.Cause.(*errors.OAuth2Error); ok && oauth != nil && e.Code == oauth.OAuthCode {
			code = oauth.Sanitized(nil).ErrorCode()
		}
		return func(cause error) error { return errors.NewServerError(code, message, status, cause).WithRequestId(id) }
	case *errors.OAuth2Error:
		snapshotValue := *e
		snapshotValue.Cause = nil
		id := safeBackoffIdentifier(snapshotValue.RequestId())
		safe := snapshotValue.Sanitized(nil)
		return func(cause error) error {
			return errors.NewOAuth2Error(safe.HTTPStatus, safe.OAuthCode, "", "", cause).WithRequestId(id)
		}
	case *errors.ConfigError:
		snapshotValue := *e
		snapshotValue.Cause = nil
		code, id := backoffFields(&snapshotValue), safeBackoffIdentifier(snapshotValue.RequestId())
		return func(cause error) error { return errors.NewConfigError(code, message, cause).WithRequestId(id) }
	case *errors.ConcurrentOperationError:
		snapshotValue := e.ClientError
		snapshotValue.Cause = nil
		code, id := backoffFields(&snapshotValue), safeBackoffIdentifier(snapshotValue.RequestId())
		return func(cause error) error {
			safe := errors.NewConcurrentOperationError(message, cause).WithRequestId(id)
			safe.Code = code
			return safe
		}
	case *errors.ClientError:
		snapshotValue := *e
		snapshotValue.Cause = nil
		code, id := backoffFields(&snapshotValue), safeBackoffIdentifier(snapshotValue.RequestId())
		return func(cause error) error { return errors.NewClientError(code, message, cause).WithRequestId(id) }
	case *errors.CredentialError:
		snapshotValue := *e
		snapshotValue.Cause = nil
		code, id := backoffFields(&snapshotValue), safeBackoffIdentifier(snapshotValue.RequestId())
		return func(cause error) error { return errors.NewCredentialError(code, message, cause).WithRequestId(id) }
	case *errors.EncodingError:
		snapshotValue := *e
		snapshotValue.Cause = nil
		code, id := backoffFields(&snapshotValue), safeBackoffIdentifier(snapshotValue.RequestId())
		return func(cause error) error { return errors.NewEncodingError(code, message, cause).WithRequestId(id) }
	case *errors.CacheError:
		code := backoffFields(e)
		return func(cause error) error { return errors.NewCacheError(code, message, cause) }
	default:
		return nil
	}
}

func backoffFields(err errors.IDaaSError) string {
	if code := safeBackoffIdentifier(err.ErrorCode()); code != "" {
		return code
	}
	return "RefreshFailed"
}

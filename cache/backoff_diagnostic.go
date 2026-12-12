package cache

import (
	"context"
	"reflect"

	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/diagnostic"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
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

type backoffCauses struct {
	causes   []error
	metadata retry.Metadata
}

func (backoffCauses) Error() string                   { return "multiple refresh causes" }
func (e backoffCauses) Unwrap() []error               { return e.causes }
func (e backoffCauses) RetryMetadata() retry.Metadata { return e.metadata }

// Go 1.18 does not traverse multi-cause Unwrap methods in errors.Is/As.
// Keep matching bounded even when a caller mutates its diagnostic copy.
func (e backoffCauses) Is(target error) bool {
	if target == nil {
		return false
	}
	comparable := reflect.TypeOf(target).Comparable()
	remaining := 16
	return matchBackoffCause(e, &remaining, func(err error) bool {
		if comparable && err == target {
			return true
		}
		switch err.(type) {
		case backoffCauses, *backoffCauses:
			return false // Traverse aggregates with the same node budget.
		}
		if matcher, ok := err.(interface{ Is(error) bool }); ok {
			return matcher.Is(target)
		}
		return false
	})
}

func (e backoffCauses) As(target interface{}) bool {
	value := reflect.ValueOf(target)
	if !value.IsValid() || value.Kind() != reflect.Ptr || value.IsNil() {
		return false
	}
	targetType := value.Elem().Type()
	remaining := 16
	return matchBackoffCause(e, &remaining, func(err error) bool {
		if reflect.TypeOf(err).AssignableTo(targetType) {
			value.Elem().Set(reflect.ValueOf(err))
			return true
		}
		switch err.(type) {
		case backoffCauses, *backoffCauses:
			return false
		}
		if matcher, ok := err.(interface{ As(interface{}) bool }); ok {
			return matcher.As(target)
		}
		return false
	})
}

func matchBackoffCause(err error, remaining *int, match func(error) bool) (matched bool) {
	defer func() { _ = recover() }()
	if err == nil || *remaining == 0 {
		return false
	}
	*remaining--
	if match(err) {
		return true
	}
	value := reflect.ValueOf(err)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		if value.IsNil() {
			return false
		}
	}
	switch wrapped := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range wrapped.Unwrap() {
			if *remaining == 0 {
				break
			}
			if matchBackoffCause(child, remaining, match) {
				return true
			}
		}
	case interface{ Unwrap() error }:
		return matchBackoffCause(wrapped.Unwrap(), remaining, match)
	}
	return false
}

func snapshotBackoffDiagnostic(err error) backoffDiagnostic {
	remaining := 16
	metadata := retry.FromError(err)
	if metadata != (retry.Metadata{}) {
		// Reserve one node if a truncated pure wrapper needs an HTTP leaf.
		remaining--
	}
	snapshot := snapshotBackoffCause(err, &remaining, metadata)
	if metadata == (retry.Metadata{}) {
		return snapshot
	}
	return func() error {
		var safe error
		if snapshot != nil {
			safe = snapshot()
		}
		return backoffRetryMetadata(safe, metadata)
	}
}

func snapshotBackoffCause(err error, remaining *int, metadata retry.Metadata) (snapshot backoffDiagnostic) {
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
		child = snapshotBackoffCause(wrapped.Unwrap(), remaining, metadata)
	case interface{ Unwrap() []error }:
		var children []backoffDiagnostic
		for _, cause := range wrapped.Unwrap() {
			if *remaining == 0 {
				break
			}
			if next := snapshotBackoffCause(cause, remaining, metadata); next != nil {
				children = append(children, next)
			}
		}
		if len(children) == 1 {
			child = children[0]
		} else if len(children) > 1 {
			child = func() error {
				causes := make([]error, 0, len(children))
				for _, next := range children {
					causes = append(causes, next())
				}
				return backoffCauses{causes: causes, metadata: metadata}
			}
		}
	}
	if build == nil {
		return child
	}
	return func() error {
		if child == nil {
			return errors.WithRetryMetadata(build(nil), metadata)
		}
		return errors.WithRetryMetadata(build(child()), metadata)
	}
}

// Only immutable values enter the persistent builders. A synthetic source is
// created per read when a pure wrapper needs an explicit safe HTTP leaf.
func backoffRetryMetadata(err error, metadata retry.Metadata) error {
	if metadata == (retry.Metadata{}) {
		return err
	}
	attached := errors.WithRetryMetadata(err, metadata)
	if retry.FromError(attached) == metadata {
		return attached
	}
	var cause error
	if err == context.Canceled || err == context.DeadlineExceeded {
		cause = err
	}
	source := errors.WithRetryMetadata(errors.NewHttpError("HttpError",
		"credential refresh failed", metadata.HTTPStatus(), cause), metadata)
	if err == nil || cause != nil {
		return source
	}
	return errors.CopyRetryMetadata(err, source)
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
	case *errors.IDaaSUnexpectedError:
		return func(cause error) error { return errors.NewUnexpectedError(message, cause) }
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

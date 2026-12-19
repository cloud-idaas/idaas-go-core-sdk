package cache

import (
	"context"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

// refreshFailureFields never formats errors, causes, or panic values. Extension
// errors retain the known-code allowlist. Only SDK response snapshots can
// contribute additional bounded wire identifiers.
func refreshFailureFields(err error) (fields []interface{}) {
	fields = []interface{}{"error_class", "refresh_failed", "error_code", "RefreshFailed"}
	// Optional error methods belong to extensions too. Diagnostic extraction must
	// neither propagate their panics nor walk a cyclic cause chain indefinitely.
	defer func() { _ = recover() }()
	class, code, status := "refresh_failed", "RefreshFailed", 0
	var requestID string
	for depth := 0; err != nil && depth < 16; depth++ {
		switch err {
		case context.Canceled:
			class, code = "canceled", constants.ClientRequestCanceled
		case context.DeadlineExceeded:
			class, code = "timeout", "DeadlineExceeded"
		default:
			if sdkErr, ok := err.(errors.IDaaSError); ok && code == "RefreshFailed" {
				class, code = knownRefreshCode(sdkErr.ErrorCode())
			}
		}
		// Detach causes before reading identifiers. RequestId() would otherwise
		// traverse user-supplied error chains beyond our depth limit.
		var response interface {
			errors.IDaaSError
			RetryMetadata() retry.Metadata
		}
		switch e := err.(type) {
		case *errors.HttpError:
			snapshot := *e
			snapshot.Cause = nil
			response = &snapshot
			if e.StatusCode >= 100 && e.StatusCode <= 599 {
				status = e.StatusCode
			}
		case *errors.OAuth2Error:
			snapshot := *e
			snapshot.Cause = nil
			response = &snapshot
			if e.HTTPStatus >= 100 && e.HTTPStatus <= 599 {
				status = e.HTTPStatus
			}
		case *errors.ServerError:
			snapshot := *e
			snapshot.Cause = nil
			response = &snapshot
			if e.StatusCode >= 100 && e.StatusCode <= 599 {
				status = e.StatusCode
			}
		case *errors.ClientError:
			snapshot := *e
			snapshot.Cause = nil
			response = &snapshot
		}
		if response != nil {
			meta := response.RetryMetadata()
			if meta.HTTPStatus() != 0 {
				status = meta.HTTPStatus()
			}
			id := response.RequestId()
			if errors.IsValidRequestId(id) {
				requestID = id
			}
			if (meta.HTTPStatus() != 0 || errors.IsValidRequestId(id)) && errors.IsBoundedErrorCode(response.ErrorCode()) {
				code = response.ErrorCode()
			}
		}
		fields = []interface{}{"error_class", class, "error_code", code}
		if requestID != "" {
			fields = append(fields, "request_id", requestID)
		}
		if status != 0 {
			fields = append(fields, "http_status", status)
		}
		cause, ok := err.(interface{ Unwrap() error })
		if !ok {
			break
		}
		err = cause.Unwrap()
	}
	return fields
}

func knownRefreshCode(code string) (class, safeCode string) {
	switch code {
	case constants.ConnectTimeOut, constants.ReadTimeOut, constants.ProxyConnectError:
		return "timeout", code
	case constants.DnsLookupFailed, constants.TlsHandshakeFailed,
		constants.ConnectionReset, constants.ConnectionRefused, constants.ConnectError,
		constants.ProxyError, constants.ResponseTruncated:
		return "network", code
	case constants.AccessTokenNotFound, constants.InvalidTokenType,
		constants.InvalidExpiresIn, constants.InvalidExpiresAt,
		constants.InvalidTokenResponse, constants.IssuedTokenTypeNotFound,
		constants.EncodeFailed, constants.ResponseTooLarge:
		return "invalid_response", code
	case constants.ClientSecretNotFound, constants.PrivateKeyNotFound,
		constants.PrivateKeyInvalid, constants.OidcTokenFilePathNotFound,
		constants.ClientX509CertificateNotFound, constants.X509CertChainsNotFound:
		return "credential_source", code
	case "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client",
		"unsupported_grant_type", "unsupported_response_type", "invalid_scope", "access_denied",
		"server_error", "temporarily_unavailable", "invalid_token", "insufficient_scope",
		"authorization_pending", "slow_down", "expired_token", "interaction_required",
		"login_required", "consent_required", "invalid_target",
		constants.OAuth2Failed:
		return "oauth", code
	case constants.RefreshPanicRecovered, constants.UnexpectedError,
		constants.CachedResultNotFound, constants.CachedResultStale,
		constants.CachedRefreshInBackoff, constants.ConcurrentOperationFailed,
		constants.ClientRequestCanceled, constants.ClientError, constants.ServerError,
		constants.PluginNotFound, constants.InvalidProxyConfiguration:
		return "refresh_failed", code
	default:
		return "refresh_failed", "RefreshFailed"
	}
}

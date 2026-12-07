package cache

import (
	"context"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

// refreshFailureFields never formats errors, causes, or panic values. Extension
// errors and server-provided codes are untrusted: only known codes and numeric
// HTTP status are emitted. The original error is still returned to callers.
func refreshFailureFields(err error) (fields []interface{}) {
	fields = []interface{}{"error_class", "refresh_failed", "error_code", "RefreshFailed"}
	// Optional error methods belong to extensions too. Diagnostic extraction must
	// neither propagate their panics nor walk a cyclic cause chain indefinitely.
	defer func() { _ = recover() }()
	class, code, status := "refresh_failed", "RefreshFailed", 0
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
		switch e := err.(type) {
		case *errors.HttpError:
			if e != nil && e.StatusCode >= 100 && e.StatusCode <= 599 {
				status = e.StatusCode
			}
		case *errors.OAuth2Error:
			if e != nil && e.HTTPStatus >= 100 && e.HTTPStatus <= 599 {
				status = e.HTTPStatus
			}
		case *errors.ServerError:
			if e != nil && e.StatusCode >= 100 && e.StatusCode <= 599 {
				status = e.StatusCode
			}
		}
		fields = []interface{}{"error_class", class, "error_code", code}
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

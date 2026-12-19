package errors

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"syscall"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
)

type externalDownstreamErr struct {
	code      string
	status    int
	requestId string
}

func (e *externalDownstreamErr) Error() string        { return "downstream failed" }
func (e *externalDownstreamErr) GetErrorCode() string { return e.code }
func (e *externalDownstreamErr) GetStatusCode() int   { return e.status }
func (e *externalDownstreamErr) GetRequestId() string { return e.requestId }

type customTimeoutNetErr struct{}

func (customTimeoutNetErr) Error() string   { return "custom network timeout" }
func (customTimeoutNetErr) Timeout() bool   { return true }
func (customTimeoutNetErr) Temporary() bool { return true }

type cyclicWrapErr struct {
	next error
}

func (e *cyclicWrapErr) Error() string { return "cyclic" }
func (e *cyclicWrapErr) Unwrap() error { return e.next }

type panicAccessorErr struct{}

func (panicAccessorErr) Error() string        { panic("boom error") }
func (panicAccessorErr) GetErrorCode() string { panic("boom code") }
func (panicAccessorErr) GetStatusCode() int   { panic("boom status") }
func (panicAccessorErr) Unwrap() error        { panic("boom unwrap") }

func assertClassified(t *testing.T, err error, wantKind ErrorKind, wantThrottling, wantRetryable bool) ErrorClassification {
	t.Helper()
	got := Classify(err)
	if got.Kind != wantKind || got.IsThrottling != wantThrottling || got.IsRetryable != wantRetryable {
		t.Fatalf("Classify(%T %v) = %+v, want kind=%s throttling=%v retryable=%v",
			err, err, got, wantKind, wantThrottling, wantRetryable)
	}
	if IsThrottling(err) != wantThrottling {
		t.Fatalf("IsThrottling(%v) = %v, want %v", err, !wantThrottling, wantThrottling)
	}
	if IsRetryable(err) != wantRetryable {
		t.Fatalf("IsRetryable(%v) = %v, want %v", err, !wantRetryable, wantRetryable)
	}
	return got
}

func TestClassify_MultiCloudAndPopGatewayMatrix(t *testing.T) {
	// POP gateway & multi-cloud throttling across HTTP 400 / 429 / 500
	assertClassified(t, NewOAuth2Error(400, "Throttling", "throttled", "", nil).WithRequestId("req_1"), ErrorKindThrottling, true, true)
	assertClassified(t, NewOAuth2Error(400, "Throttling.User", "throttled", "", nil).WithRequestId("reqpre_1"), ErrorKindThrottling, true, true)
	assertClassified(t, NewClientError("Throttling.Api", "throttled", nil).WithRequestId("reqdaily_1"), ErrorKindThrottling, true, true)
	assertClassified(t, NewClientError("Throttling.Role", "throttled", nil).WithRequestId("reqzdaily_1"), ErrorKindThrottling, true, true)
	assertClassified(t, NewClientError("ThrottlingException", "throttled", nil), ErrorKindThrottling, true, true)
	assertClassified(t, NewClientError("RequestLimitExceeded", "limit", nil), ErrorKindThrottling, true, true)
	assertClassified(t, NewClientError("RequestLimitExceeded.UinLimitExceeded", "limit", nil), ErrorKindThrottling, true, true)
	assertClassified(t, NewOAuth2Error(429, "too_many_requests", "rate limit", "", nil), ErrorKindThrottling, true, true)
	assertClassified(t, NewOAuth2Error(400, "slow_down", "device slow down", "", nil), ErrorKindThrottling, true, true)
	assertClassified(t, NewHttpError(constants.ClientError, "HTTP 429", 429, nil), ErrorKindThrottling, true, true)
	assertClassified(t, NewServerError("InvalidParameter.OverLimit", "tencent limit", 500, nil), ErrorKindThrottling, true, true)
	assertClassified(t, NewClientError("APIGW.0308", "huawei apigw limit", nil), ErrorKindThrottling, true, true)

	// Alibaba Cloud STS
	assertClassified(t, NewClientError("InvalidParameter.OIDCToken", "bad token", nil), ErrorKindTokenRejected, false, false)
	assertClassified(t, NewClientError("InvalidParameter.OIDCToken.Expired", "expired", nil), ErrorKindTokenRejected, false, false)
	assertClassified(t, NewClientError("NoPermission.OIDCToken.Disabled", "disabled", nil), ErrorKindTokenRejected, false, false)
	assertClassified(t, NewClientError("NoPermission", "denied", nil), ErrorKindAuthDenied, false, false)
	assertClassified(t, NewClientError("AuthenticationFail.NoPermission", "denied", nil), ErrorKindAuthDenied, false, false)
	assertClassified(t, NewClientError("InvalidParameter.RoleArn", "bad arn", nil), ErrorKindInvalidRequest, false, false)
	assertClassified(t, NewClientError("EntityNotExist.Role", "no role", nil), ErrorKindInvalidRequest, false, false)
	assertClassified(t, NewServerError("ServiceUnavailable", "down", 503, nil), ErrorKindTransient, false, true)

	// AWS STS
	assertClassified(t, NewClientError("ExpiredTokenException", "expired", nil), ErrorKindTokenRejected, false, false)
	assertClassified(t, NewClientError("InvalidIdentityToken", "invalid", nil), ErrorKindTokenRejected, false, false)
	assertClassified(t, NewClientError("IDPRejectedClaim", "claim", nil), ErrorKindAuthDenied, false, false)
	assertClassified(t, NewClientError("IDPCommunicationError", "jwks timeout", nil), ErrorKindTransient, false, true)
	assertClassified(t, NewClientError("AccessDenied", "denied", nil), ErrorKindAuthDenied, false, false)
	assertClassified(t, NewClientError("RegionDisabledException", "region", nil), ErrorKindAuthDenied, false, false)
	assertClassified(t, NewClientError("ValidationError", "param", nil), ErrorKindInvalidRequest, false, false)
	assertClassified(t, NewClientError("MalformedPolicyDocument", "policy", nil), ErrorKindInvalidRequest, false, false)
	assertClassified(t, NewClientError("PackedPolicyTooLarge", "policy", nil), ErrorKindInvalidRequest, false, false)
	assertClassified(t, NewServerError("InternalFailure", "aws 500", 500, nil), ErrorKindTransient, false, true)

	// Tencent Cloud STS (HTTP 500 pass-through)
	assertClassified(t, NewServerError("InvalidParameter.WebIdentityTokenError", "oidc", 500, nil), ErrorKindTokenRejected, false, false)
	assertClassified(t, NewServerError("InvalidParameter.ParamError", "param", 500, nil), ErrorKindInvalidRequest, false, false)
	assertClassified(t, NewServerError("InternalError.GetRoleError", "no role", 500, nil), ErrorKindInvalidRequest, false, false)
	assertClassified(t, NewServerError("UnauthorizedOperation", "unauth", 500, nil), ErrorKindAuthDenied, false, false)
	assertClassified(t, NewServerError("AuthFailure.InvalidAuthorization", "unauth", 500, nil), ErrorKindAuthDenied, false, false)
	assertClassified(t, NewServerError("InternalError.SystemError", "sys", 500, nil), ErrorKindTransient, false, true)
	assertClassified(t, NewServerError("InternalError.UnknownError", "unk", 500, nil), ErrorKindTransient, false, true)

	// Huawei Cloud IAM
	assertClassified(t, NewOAuth2Error(401, "IAM.0001", "token", "", nil), ErrorKindTokenRejected, false, false)
	assertClassified(t, NewOAuth2Error(400, "IAM.1108", "sec token", "", nil), ErrorKindTokenRejected, false, false)
	assertClassified(t, NewOAuth2Error(403, "IAM.0003", "mapping", "", nil), ErrorKindAuthDenied, false, false)
	assertClassified(t, NewOAuth2Error(404, "IAM.0004", "idp", "", nil), ErrorKindInvalidRequest, false, false)
	assertClassified(t, NewOAuth2Error(400, "IAM.0007", "body", "", nil), ErrorKindInvalidRequest, false, false)
	assertClassified(t, NewOAuth2Error(400, "IAM.0011", "param", "", nil), ErrorKindInvalidRequest, false, false)
	assertClassified(t, NewOAuth2Error(400, "IAM.0072", "param", "", nil), ErrorKindInvalidRequest, false, false)
	assertClassified(t, NewServerError("IAM.0006", "internal", 500, nil), ErrorKindTransient, false, true)

	// GCP & Entra ID & DR transition & daily 500->400 translation
	assertClassified(t, NewServerError("gcp_oauth_Error", "gcp oauth", 500, nil), ErrorKindAuthDenied, false, false)
	assertClassified(t, NewServerError("timeout_error", "entra timeout", 504, nil), ErrorKindTransient, false, true)
	assertClassified(t, NewServerError("internal_error", "entra internal", 500, nil), ErrorKindTransient, false, true)
	assertClassified(t, NewOAuth2Error(403, "primary_instance_in_transition", "dr", "", nil), ErrorKindTransient, false, true)
	assertClassified(t, NewOAuth2Error(403, "backup_instance_not_accessible", "dr", "", nil), ErrorKindTransient, false, true)
	assertClassified(t, NewOAuth2Error(403, "backup_instance_write_not_allowed", "ro", "", nil), ErrorKindAuthDenied, false, false)
	assertClassified(t, NewOAuth2Error(400, "service_unavailable", "daily 400", "", nil), ErrorKindTransient, false, true)
	assertClassified(t, NewOAuth2Error(400, "cloud_vendor_access_credential_timeout", "daily 400", "", nil), ErrorKindTransient, false, true)

	// Status code fallbacks (Level 6 & Level 7)
	assertClassified(t, NewHttpError(constants.ClientError, "HTTP 408", 408, nil), ErrorKindTransient, false, true)
	assertClassified(t, NewHttpError(constants.ClientError, "HTTP 401", 401, nil), ErrorKindAuthDenied, false, false)
	assertClassified(t, NewHttpError(constants.ClientError, "HTTP 403", 403, nil), ErrorKindAuthDenied, false, false)
	assertClassified(t, NewHttpError(constants.ClientError, "HTTP 404", 404, nil), ErrorKindInvalidRequest, false, false)
	assertClassified(t, NewServerError(constants.ServerError, "HTTP 502", 502, nil), ErrorKindTransient, false, true)
}

func TestClassify_ConfigTransportAndWrapperUnwrapping(t *testing.T) {
	// Configuration & TLS / x509 errors -> CONFIGURATION
	assertClassified(t, NewConfigError(constants.InvalidScope, "bad scope", nil), ErrorKindConfiguration, false, false)
	assertClassified(t, NewHttpError(constants.TlsHandshakeFailed, "TLS failed", 0, x509.UnknownAuthorityError{}), ErrorKindConfiguration, false, false)
	assertClassified(t, &url.Error{Op: "Post", URL: "https://idaas.invalid", Err: x509.CertificateInvalidError{}}, ErrorKindConfiguration, false, false)
	assertClassified(t, &url.Error{Op: "Post", URL: "https://idaas.invalid", Err: tls.RecordHeaderError{Msg: "not tls"}}, ErrorKindConfiguration, false, false)

	// Network timeouts / connection reset / refused / EOF -> TRANSIENT
	assertClassified(t, NewHttpError(constants.ConnectTimeOut, "timeout", 0, context.DeadlineExceeded), ErrorKindTransient, false, true)
	assertClassified(t, customTimeoutNetErr{}, ErrorKindTransient, false, true)
	assertClassified(t, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, ErrorKindTransient, false, true)
	assertClassified(t, &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, ErrorKindTransient, false, true)
	assertClassified(t, io.EOF, ErrorKindTransient, false, true)
	assertClassified(t, io.ErrUnexpectedEOF, ErrorKindTransient, false, true)

	// Caller context cancellation -> NOT retryable
	assertClassified(t, context.Canceled, ErrorKindUnknown, false, false)
	assertClassified(t, NewCacheError(constants.ClientRequestCanceled, "canceled", context.Canceled), ErrorKindUnknown, false, false)

	// Deep wrapper chain unwrapping + PAM/External getter interface
	inner := NewOAuth2Error(400, "Throttling.User", "secret desc", "secret body", nil).WithRequestId("reqpre_wrap_01")
	wrapped := fmt.Errorf("outer: %w",
		NewCacheError("CachedRefreshInBackoff", "backoff",
			NewCredentialError("CredFailed", "cred", inner)))
	got := assertClassified(t, wrapped, ErrorKindThrottling, true, true)
	if got.StatusCode != 400 || got.ErrorCode != "Throttling.User" || got.RequestId != "reqpre_wrap_01" {
		t.Fatalf("unexpected unwrapped metadata: %+v", got)
	}

	// PAM-style ClientError wrapping HttpError with status 429
	pamStyle := NewClientError("PAMRequestFailed", "PAM failed", NewHttpError("PAMRequestFailed", "PAM failed", 429, nil)).WithRequestId("req_pam_429")
	gotPam := assertClassified(t, pamStyle, ErrorKindThrottling, true, true)
	if gotPam.StatusCode != 429 || gotPam.RequestId != "req_pam_429" {
		t.Fatalf("PAM-style status/requestId lost: %+v", gotPam)
	}

	// Tencent Akless legacy CredentialError Cause inside ServerError must NOT overwrite outer code
	tencentStyle := NewServerError("UnauthorizedOperation", "PAM status 500", 500, NewCredentialError("PamApiError", "legacy", nil)).WithRequestId("req_tc_500")
	gotTencent := assertClassified(t, tencentStyle, ErrorKindAuthDenied, false, false)
	if gotTencent.ErrorCode != "UnauthorizedOperation" || gotTencent.StatusCode != 500 || gotTencent.RequestId != "req_tc_500" {
		t.Fatalf("Tencent-style outer ServerError code overwritten: %+v", gotTencent)
	}

	// External downstream error implementing GetErrorCode / GetStatusCode / GetRequestId
	ext := fmt.Errorf("wrap: %w", &externalDownstreamErr{code: "InvalidParameter.OverLimit", status: 500, requestId: "reqdaily_ext"})
	gotExt := assertClassified(t, ext, ErrorKindThrottling, true, true)
	if gotExt.ErrorCode != "InvalidParameter.OverLimit" || gotExt.StatusCode != 500 || gotExt.RequestId != "reqdaily_ext" {
		t.Fatalf("external downstream getters not extracted: %+v", gotExt)
	}

	// Nil, typed-nil, cyclic, >8 depth, and panicking errors are safe
	var typedNil *ClientError
	assertClassified(t, nil, ErrorKindUnknown, false, false)
	assertClassified(t, typedNil, ErrorKindUnknown, false, false)
	cycle := &cyclicWrapErr{}
	cycle.next = cycle
	assertClassified(t, cycle, ErrorKindUnknown, false, false)
	assertClassified(t, panicAccessorErr{}, ErrorKindUnknown, false, false)

	var deep error = NewOAuth2Error(400, "Throttling.User", "", "", nil)
	for i := 0; i < 12; i++ {
		deep = fmt.Errorf("depth-%d: %w", i, deep)
	}
	assertClassified(t, deep, ErrorKindUnknown, false, false)
	assertClassified(t, stderrors.New("plain unknown error"), ErrorKindUnknown, false, false)
}

func TestOAuth2Error_WireCodePriorityAndSanitizedPreservation(t *testing.T) {
	cases := []struct {
		name     string
		payload  string
		wantCode string
	}{
		{"error wins over all", `{"error":"invalid_client","error_code":"ec","Code":"C","code":"c"}`, "invalid_client"},
		{"error_code second", `{"error_code":"service_unavailable","Code":"C","code":"c"}`, "service_unavailable"},
		{"Code third", `{"Code":"Throttling.User","code":"400","Message":"flow control"}`, "Throttling.User"},
		{"code string fourth", `{"code":"IAM.0001","message":"bad token"}`, "IAM.0001"},
		{"code numeric 401", `{"code":401,"message":"signature failed"}`, "401"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var parsed OAuth2Error
			if err := json.Unmarshal([]byte(tc.payload), &parsed); err != nil {
				t.Fatalf("Unmarshal failed: %v", err)
			}
			if parsed.OAuthCode != tc.wantCode {
				t.Fatalf("OAuthCode = %q, want %q", parsed.OAuthCode, tc.wantCode)
			}
			parsed.HTTPStatus = 400
			parsed.RawBody = tc.payload
			parsed.WithRequestId("reqpre_20261218_01")

			safe := parsed.Sanitized(nil)
			if safe.ErrorCode() != tc.wantCode || safe.RequestId() != "reqpre_20261218_01" {
				t.Fatalf("Sanitized lost bounded code or requestId: code=%q reqId=%q", safe.ErrorCode(), safe.RequestId())
			}
			if safe.FullDescription() != "" || safe.RawBody != "" || strings.Contains(safe.Error(), "flow control") || strings.Contains(safe.Error(), "signature failed") {
				t.Fatalf("Sanitized leaked description or raw body: %#v", safe)
			}
		})
	}
}

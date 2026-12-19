package errors

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"strings"
	"syscall"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/transport"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

const maxClassifyUnwrapDepth = 8

// ErrorKind 表示跨语言统一的语义错误分类枚举。
type ErrorKind string

const (
	ErrorKindThrottling     ErrorKind = "THROTTLING"
	ErrorKindTransient      ErrorKind = "TRANSIENT"
	ErrorKindTokenRejected  ErrorKind = "TOKEN_REJECTED"
	ErrorKindAuthDenied     ErrorKind = "AUTH_DENIED"
	ErrorKindInvalidRequest ErrorKind = "INVALID_REQUEST"
	ErrorKindConfiguration  ErrorKind = "CONFIGURATION"
	ErrorKindUnknown        ErrorKind = "UNKNOWN"
)

// ErrorClassification 表示纯函数语义错误分类结果。
type ErrorClassification struct {
	Kind         ErrorKind
	StatusCode   int
	ErrorCode    string
	RequestId    string
	IsThrottling bool
	IsRetryable  bool
}

var (
	configurationCodes = stringSet(
		"InvalidOidcToken", "MissingOidcTokenExpiration", "OidcTokenFileReadFailed", "OidcTokenFileEmpty",
		constants.OidcTokenFilePathNotFound,
		constants.TlsHandshakeFailed,
		constants.InvalidURL,
		constants.InvalidProxyConfiguration,
		constants.ClientSecretNotFound,
		constants.ClientIdNotFound,
		constants.PrivateKeyNotFound,
		constants.PrivateKeyInvalid,
		constants.UnsupportedPrivateKeyType,
		constants.UnsupportedAuthenticationMethod,
		constants.UnsupportedClientDeployEnvironment,
		constants.InsecureTLSDisallowed,
		constants.HumanTlsVerificationRequired,
	)

	throttlingCodes = stringSet(
		"Throttling",
		"ThrottlingException",
		"RequestLimitExceeded",
		"InvalidParameter.OverLimit",
		"too_many_requests",
		"slow_down",
		"APIGW.0308",
	)

	tokenRejectedCodes = stringSet(
		"invalid_access_token",
		"missing_access_token",
		"invalid_token",
		"expired_token",
		"ExpiredTokenException",
		"InvalidIdentityToken",
		"InvalidParameter.WebIdentityTokenError",
		"IAM.0001",
		"IAM.1108",
	)

	authDeniedCodes = stringSet(
		"invalid_client",
		"invalid_client_credential",
		"invalid_client_id",
		"unauthorized_client",
		"authentication_required",
		"unsupported_authorization_server",
		"access_denied",
		"operation_denied_by_license",
		"unauthorized_scope",
		"insufficient_scope",
		"authorization_rule_disallowed",
		"login_required",
		"interaction_required",
		"consent_required",
		"application_disabled",
		"instance_disabled",
		"user_locked",
		"client_network_zone_not_match",
		"backup_instance_write_not_allowed",
		"cloud_account_role_unauthorized",
		"user_exclusive_credential_not_allowed",
		"user_exclusive_credential_unauthorized_access",
		"invalid_application_federated_credential_name",
		"invalid_client_assertion_type",
		"invalid_federated_credential_provider",
		"invalid_client_assertion",
		"invalid_client_x509",
		"invalid_client_x509_chain",
		"NoPermission",
		"UnauthorizedOperation",
		"AuthFailure",
		"OperationDenied",
		"AccessDenied",
		"AccessDeniedException",
		"IDPRejectedClaim",
		"RegionDisabled",
		"RegionDisabledException",
		"IAM.0003",
		"gcp_oauth_Error",
		"InvalidApiSign",
	)

	invalidRequestCodes = stringSet(
		"InternalError.GetRoleError",
		"EntityNotExist",
		"ResourceNotFound",
		"ValidationError",
		"MalformedPolicyDocument",
		"PackedPolicyTooLarge",
		"IAM.0004",
		"IAM.0007",
		"IAM.0011",
		"IAM.0072",
		constants.InvalidScope,
		constants.MultipleAudienceNotSupported,
		constants.SubjectTokenNotFound,
		constants.InvalidFailureMode,
		constants.InvalidStaleValueBehavior,
	)

	transientCodes = stringSet(
		"EmptyEc2MetadataToken", "EmptyEc2IdentityDocument", "EmptyEcsMetadataToken", "EmptyEcsIdentityDocument", "ExpiredOidcToken",
		constants.GcpVmIdentityTokenEmpty, constants.AzureVmIdentityTokenEmpty,
		"Connect Timeout",
		"Read Timeout",
		"Request Timeout",
		constants.ConnectTimeOut,
		constants.ReadTimeOut,
		constants.ProxyConnectError,
		constants.ConnectionReset,
		constants.ConnectionRefused,
		constants.ConnectError,
		constants.DnsLookupFailed,
		constants.ResponseTruncated,
		"TransportError",
		"primary_instance_in_transition",
		"backup_instance_not_accessible",
		"IDPCommunicationError",
		"service_unavailable",
		"ServiceUnavailable",
		"temporarily_unavailable",
		"timeout_error",
		"internal_error",
		"server_error",
		"InternalError",
		"InternalFailure",
		"InternalError.SystemError",
		"InternalError.UnknownError",
		"IAM.0006",
		"aws_sts_error",
		"unexpected_content_type",
		"federated_access_token_error",
		"cloud_vendor_invoke_error",
		"cloud_vendor_sts_exchange_unexpected_error",
	)

	tlsErrorHints = []string{
		"x509:",
		"tls:",
		"Cannot initialize TLS context",
		"(SSLHandshakeException)",
		"(SSLPeerUnverifiedException)",
		"(SSLException)",
		"(NoSuchAlgorithmException)",
		"(KeyStoreException)",
		"(KeyManagementException)",
	}
)

// Classify 对 SDK、POP 网关及下游多云错误执行无副作用的 8 级语义分类。
func Classify(err error) ErrorClassification {
	if isNilError(err) {
		return ErrorClassification{Kind: ErrorKindUnknown}
	}
	target, usedDepth := unwrapForClassification(err)
	remainingDepth := maxClassifyUnwrapDepth - usedDepth
	status := extractClassifyStatusCode(err, target, remainingDepth)
	code := extractClassifyErrorCode(target)
	requestId := extractClassifyRequestId(err)

	if isConfigurationFailure(err, target, code) {
		return ErrorClassification{
			Kind:         ErrorKindConfiguration,
			StatusCode:   status,
			ErrorCode:    code,
			RequestId:    requestId,
			IsThrottling: false,
			IsRetryable:  false,
		}
	}
	if isThrottlingCodeOrStatus(status, code) {
		return ErrorClassification{
			Kind:         ErrorKindThrottling,
			StatusCode:   status,
			ErrorCode:    code,
			RequestId:    requestId,
			IsThrottling: true,
			IsRetryable:  true,
		}
	}
	if isTokenRejectedCode(code) {
		return ErrorClassification{
			Kind:         ErrorKindTokenRejected,
			StatusCode:   status,
			ErrorCode:    code,
			RequestId:    requestId,
			IsThrottling: false,
			IsRetryable:  false,
		}
	}
	if isAuthDeniedCode(code) {
		return ErrorClassification{
			Kind:         ErrorKindAuthDenied,
			StatusCode:   status,
			ErrorCode:    code,
			RequestId:    requestId,
			IsThrottling: false,
			IsRetryable:  false,
		}
	}
	if isInvalidRequestCode(code) {
		return ErrorClassification{
			Kind:         ErrorKindInvalidRequest,
			StatusCode:   status,
			ErrorCode:    code,
			RequestId:    requestId,
			IsThrottling: false,
			IsRetryable:  false,
		}
	}
	if isTransientFailure(err, target, status, code) {
		return ErrorClassification{
			Kind:         ErrorKindTransient,
			StatusCode:   status,
			ErrorCode:    code,
			RequestId:    requestId,
			IsThrottling: false,
			IsRetryable:  true,
		}
	}
	if status == 401 || status == 403 {
		return ErrorClassification{
			Kind:         ErrorKindAuthDenied,
			StatusCode:   status,
			ErrorCode:    code,
			RequestId:    requestId,
			IsThrottling: false,
			IsRetryable:  false,
		}
	}
	if (status >= 400 && status <= 499) || isClientProtocolError(target) {
		return ErrorClassification{
			Kind:         ErrorKindInvalidRequest,
			StatusCode:   status,
			ErrorCode:    code,
			RequestId:    requestId,
			IsThrottling: false,
			IsRetryable:  false,
		}
	}
	return ErrorClassification{
		Kind:         ErrorKindUnknown,
		StatusCode:   status,
		ErrorCode:    code,
		RequestId:    requestId,
		IsThrottling: false,
		IsRetryable:  false,
	}
}

// IsThrottling 判断错误是否属于网关或下游云服务限流。
func IsThrottling(err error) bool {
	return Classify(err).IsThrottling
}

// IsRetryable 判断错误是否属于可退避重试的限流或瞬态故障。
func IsRetryable(err error) bool {
	return Classify(err).IsRetryable
}

func unwrapForClassification(root error) (unwrapped error, unwrapDepth int) {
	visited := make(map[uintptr]bool)
	current := root
	depth := 0
	for ; depth < maxClassifyUnwrapDepth && !isNilError(current); depth++ {
		ptr := errorPointer(current)
		if ptr != 0 {
			if visited[ptr] {
				break
			}
			visited[ptr] = true
		}
		if !shouldUnwrapWrapper(current) {
			break
		}
		next := nextUnwrappedError(current)
		if isNilError(next) {
			break
		}
		current = next
	}
	return current, depth
}

func shouldUnwrapWrapper(err error) bool {
	switch typed := err.(type) {
	case *CredentialError:
		return !configurationCodes[typed.Code] && !transientCodes[typed.Code]
	case *CacheError, *IDaaSUnexpectedError:
		return true
	case *ConfigError, *OAuth2Error, *ServerError, *ClientError, *HttpError, *EncodingError, *ConcurrentOperationError:
		return false
	}
	if code := callExternalCode(err); code != "" {
		return false
	}
	if status := callExternalStatus(err); status != 0 {
		return false
	}
	return true
}

func nextUnwrappedError(err error) (next error) {
	defer func() {
		if recover() != nil {
			next = nil
		}
	}()
	switch wrapped := err.(type) {
	case interface{ Unwrap() error }:
		return wrapped.Unwrap()
	case interface{ Unwrap() []error }:
		for _, child := range wrapped.Unwrap() {
			if !isNilError(child) {
				return child
			}
		}
	}
	return nil
}

func extractClassifyStatusCode(root, target error, remainingDepth int) int {
	if status := statusFromSingleError(target); status != 0 {
		return status
	}
	if status := retryStatusBounded(root, maxClassifyUnwrapDepth); status != 0 {
		return status
	}
	if remainingDepth <= 0 {
		return 0
	}
	visited := make(map[uintptr]bool)
	current := nextUnwrappedError(target)
	for depth := 0; depth < remainingDepth && !isNilError(current); depth++ {
		ptr := errorPointer(current)
		if ptr != 0 {
			if visited[ptr] {
				break
			}
			visited[ptr] = true
		}
		if status := statusFromSingleError(current); status != 0 {
			return status
		}
		current = nextUnwrappedError(current)
	}
	return 0
}

func retryStatusBounded(err error, maxDepth int) int {
	nodes := 0
	var walk func(error, int) int
	walk = func(current error, depth int) (status int) {
		defer func() {
			if recover() != nil {
				status = 0
			}
		}()
		if nodes >= 32 || depth > maxDepth || isNilError(current) {
			return 0
		}
		nodes++
		if hint, ok := current.(interface{ RetryMetadata() retry.Metadata }); ok {
			if s := hint.RetryMetadata().HTTPStatus(); s != 0 {
				return s
			}
		}
		switch wrapped := current.(type) {
		case interface{ Unwrap() error }:
			return walk(safeUnwrapSingle(wrapped), depth+1)
		case interface{ Unwrap() []error }:
			for _, child := range safeUnwrapMulti(wrapped) {
				if s := walk(child, depth+1); s != 0 {
					return s
				}
			}
		}
		return 0
	}
	return walk(err, 0)
}

func statusFromSingleError(err error) int {
	if isNilError(err) {
		return 0
	}
	switch e := err.(type) {
	case *OAuth2Error:
		return e.HTTPStatus
	case *ServerError:
		return e.StatusCode
	case *HttpError:
		return e.StatusCode
	}
	return callExternalStatus(err)
}

func extractClassifyErrorCode(target error) string {
	if isNilError(target) {
		return ""
	}
	if ie, ok := target.(IDaaSError); ok {
		return ie.ErrorCode()
	}
	return callExternalCode(target)
}

func extractClassifyRequestId(root error) string {
	visited := make(map[uintptr]bool)
	nodes := 0
	var walk func(error, int) string
	walk = func(current error, depth int) (id string) {
		defer func() {
			if recover() != nil {
				id = ""
			}
		}()
		if nodes >= 32 || depth > maxClassifyUnwrapDepth || isNilError(current) {
			return ""
		}
		nodes++
		ptr := errorPointer(current)
		if ptr != 0 {
			if visited[ptr] {
				return ""
			}
			visited[ptr] = true
		}
		if _, protected := current.(transport.Cause); protected {
			return ""
		}
		if directID, isSDK := extractRequestIdDirect(current); isSDK {
			if directID != "" {
				return directID
			}
		} else {
			if r, ok := current.(interface{ RequestId() string }); ok {
				if v := r.RequestId(); v != "" {
					return v
				}
			}
			if v := callExternalRequestId(current); v != "" {
				return v
			}
		}
		switch wrapped := current.(type) {
		case interface{ Unwrap() error }:
			return walk(safeUnwrapSingle(wrapped), depth+1)
		case interface{ Unwrap() []error }:
			for _, child := range safeUnwrapMulti(wrapped) {
				if v := walk(child, depth+1); v != "" {
					return v
				}
			}
		}
		return ""
	}
	return walk(root, 0)
}

func callExternalCode(err error) (code string) {
	defer func() {
		if recover() != nil {
			code = ""
		}
	}()
	if getter, ok := err.(interface{ ErrorCode() string }); ok {
		if c := getter.ErrorCode(); c != "" {
			return c
		}
	}
	if getter, ok := err.(interface{ GetErrorCode() string }); ok {
		if c := getter.GetErrorCode(); c != "" {
			return c
		}
	}
	return ""
}

func callExternalStatus(err error) (status int) {
	defer func() {
		if recover() != nil {
			status = 0
		}
	}()
	if getter, ok := err.(interface{ StatusCode() int }); ok {
		if s := getter.StatusCode(); s != 0 {
			return s
		}
	}
	if getter, ok := err.(interface{ GetStatusCode() int }); ok {
		if s := getter.GetStatusCode(); s != 0 {
			return s
		}
	}
	return 0
}

func callExternalRequestId(err error) (id string) {
	defer func() {
		if recover() != nil {
			id = ""
		}
	}()
	if getter, ok := err.(interface{ GetRequestId() string }); ok {
		return getter.GetRequestId()
	}
	return ""
}

func isConfigurationFailure(root, target error, code string) bool {
	if _, ok := target.(*ConfigError); ok {
		return true
	}
	if hasConfigErrorBounded(root) {
		return true
	}
	if code != "" && configurationCodes[code] {
		return true
	}
	return hasTLSVerificationFailureBounded(root)
}

func hasConfigErrorBounded(err error) bool {
	nodes := 0
	var walk func(error, int) bool
	walk = func(current error, depth int) bool {
		if nodes >= 32 || depth > maxClassifyUnwrapDepth || isNilError(current) {
			return false
		}
		nodes++
		if _, ok := current.(*ConfigError); ok {
			return true
		}
		switch wrapped := current.(type) {
		case interface{ Unwrap() error }:
			return walk(safeUnwrapSingle(wrapped), depth+1)
		case interface{ Unwrap() []error }:
			for _, child := range safeUnwrapMulti(wrapped) {
				if walk(child, depth+1) {
					return true
				}
			}
		}
		return false
	}
	return walk(err, 0)
}

func hasTLSVerificationFailureBounded(err error) bool {
	nodes := 0
	var walk func(error, int) bool
	walk = func(current error, depth int) bool {
		if nodes >= 32 || depth > maxClassifyUnwrapDepth || isNilError(current) {
			return false
		}
		nodes++
		switch current.(type) {
		case x509.UnknownAuthorityError, *x509.UnknownAuthorityError,
			x509.CertificateInvalidError, *x509.CertificateInvalidError,
			x509.HostnameError, *x509.HostnameError,
			x509.SystemRootsError, *x509.SystemRootsError,
			x509.ConstraintViolationError, *x509.ConstraintViolationError,
			x509.UnhandledCriticalExtension, *x509.UnhandledCriticalExtension,
			tls.RecordHeaderError, *tls.RecordHeaderError:
			return true
		}
		if _, isSDK := current.(IDaaSError); !isSDK {
			msg := safeErrorText(current)
			for _, hint := range tlsErrorHints {
				if strings.Contains(msg, hint) {
					return true
				}
			}
		} else if httpErr, ok := current.(*HttpError); ok {
			for _, hint := range tlsErrorHints {
				if strings.Contains(httpErr.Message, hint) {
					return true
				}
			}
		}
		switch wrapped := current.(type) {
		case interface{ Unwrap() error }:
			return walk(safeUnwrapSingle(wrapped), depth+1)
		case interface{ Unwrap() []error }:
			for _, child := range safeUnwrapMulti(wrapped) {
				if walk(child, depth+1) {
					return true
				}
			}
		}
		return false
	}
	return walk(err, 0)
}

func isThrottlingCodeOrStatus(status int, code string) bool {
	if status == 429 {
		return true
	}
	if code == "" {
		return false
	}
	return throttlingCodes[code] ||
		strings.HasPrefix(code, "Throttling.") ||
		strings.HasPrefix(code, "RequestLimitExceeded.")
}

func isTokenRejectedCode(code string) bool {
	if code == "" {
		return false
	}
	return tokenRejectedCodes[code] ||
		strings.HasPrefix(code, "InvalidParameter.OIDCToken") ||
		strings.HasPrefix(code, "NoPermission.OIDCToken")
}

func isAuthDeniedCode(code string) bool {
	if code == "" {
		return false
	}
	return authDeniedCodes[code] ||
		strings.HasPrefix(code, "NoPermission.") ||
		strings.HasPrefix(code, "AuthenticationFail") ||
		strings.HasPrefix(code, "UnauthorizedOperation.") ||
		strings.HasPrefix(code, "AuthFailure.") ||
		strings.HasPrefix(code, "OperationDenied.") ||
		strings.HasPrefix(code, "AccessDenied.") ||
		strings.HasPrefix(code, "InvalidApiSign.")
}

func isInvalidRequestCode(code string) bool {
	if code == "" {
		return false
	}
	return invalidRequestCodes[code] ||
		strings.HasPrefix(code, "InvalidParameter") ||
		strings.HasPrefix(code, "MissingParameter") ||
		strings.HasPrefix(code, "UnknownParameter") ||
		strings.HasPrefix(code, "UnsupportedOperation") ||
		strings.HasPrefix(code, "EntityNotExist.") ||
		strings.HasPrefix(code, "ResourceNotFound.")
}

func isTransientFailure(root, target error, status int, code string) bool {
	if code == constants.ClientRequestCanceled || hasContextCanceledBounded(root) {
		return false
	}
	if code != "" {
		if transientCodes[code] ||
			strings.HasPrefix(code, "cloud_vendor_access_credential_") ||
			strings.HasPrefix(code, "cached_access_credential_") ||
			strings.HasPrefix(code, "cached_internal_app_access_token_") ||
			strings.HasPrefix(code, "idaas_internal_app_access_token_") {
			return true
		}
	}
	if status == 408 || (status >= 500 && status <= 599) {
		return true
	}
	if _, ok := target.(*ServerError); ok && status == 0 {
		return true
	}
	if status == 0 && hasRetryableTransportErrorBounded(root) {
		return true
	}
	return false
}

func hasContextCanceledBounded(err error) bool {
	nodes := 0
	var walk func(error, int) bool
	walk = func(current error, depth int) bool {
		if nodes >= 32 || depth > maxClassifyUnwrapDepth || isNilError(current) {
			return false
		}
		nodes++
		if current == context.Canceled || safeDirectIs(current, context.Canceled) {
			return true
		}
		switch wrapped := current.(type) {
		case interface{ Unwrap() error }:
			return walk(safeUnwrapSingle(wrapped), depth+1)
		case interface{ Unwrap() []error }:
			for _, child := range safeUnwrapMulti(wrapped) {
				if walk(child, depth+1) {
					return true
				}
			}
		}
		return false
	}
	return walk(err, 0)
}

func hasRetryableTransportErrorBounded(err error) bool {
	nodes := 0
	var walk func(error, int) bool
	walk = func(current error, depth int) bool {
		if nodes >= 32 || depth > maxClassifyUnwrapDepth || isNilError(current) {
			return false
		}
		nodes++
		if current == context.DeadlineExceeded || current == io.EOF || current == io.ErrUnexpectedEOF ||
			safeDirectIs(current, context.DeadlineExceeded) ||
			safeDirectIs(current, io.EOF) ||
			safeDirectIs(current, io.ErrUnexpectedEOF) {
			return true
		}
		if isRetryableErrno(current) {
			return true
		}
		switch typed := current.(type) {
		case *net.OpError, *net.DNSError:
			return true
		case net.Error:
			if safeNetTimeout(typed) {
				return true
			}
		}
		if _, isSDK := current.(IDaaSError); !isSDK {
			msg := strings.ToLower(safeErrorText(current))
			if strings.Contains(msg, "connection refused") ||
				strings.Contains(msg, "connection reset by peer") ||
				strings.Contains(msg, "broken pipe") ||
				strings.Contains(msg, "i/o timeout") ||
				strings.Contains(msg, "unexpected eof") {
				return true
			}
		}
		switch wrapped := current.(type) {
		case interface{ Unwrap() error }:
			return walk(safeUnwrapSingle(wrapped), depth+1)
		case interface{ Unwrap() []error }:
			for _, child := range safeUnwrapMulti(wrapped) {
				if walk(child, depth+1) {
					return true
				}
			}
		}
		return false
	}
	return walk(err, 0)
}

func isClientProtocolError(target error) bool {
	switch e := target.(type) {
	case *ClientError, *ConcurrentOperationError:
		return !hasContextCanceledBounded(target)
	case *OAuth2Error:
		return e.HTTPStatus < 500
	default:
		return false
	}
}

func safeUnwrapSingle(wrapped interface{ Unwrap() error }) (child error) {
	defer func() {
		if recover() != nil {
			child = nil
		}
	}()
	return wrapped.Unwrap()
}

func safeUnwrapMulti(wrapped interface{ Unwrap() []error }) (children []error) {
	defer func() {
		if recover() != nil {
			children = nil
		}
	}()
	return wrapped.Unwrap()
}

func safeErrorText(err error) (text string) {
	defer func() {
		if recover() != nil {
			text = ""
		}
	}()
	return err.Error()
}

func safeNetTimeout(err net.Error) (timeout bool) {
	defer func() {
		if recover() != nil {
			timeout = false
		}
	}()
	return err.Timeout()
}

func isRetryableErrno(err error) bool {
	if errno, ok := err.(syscall.Errno); ok {
		switch errno {
		case syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.EPIPE, syscall.ETIMEDOUT:
			return true
		}
	}
	if errnoPtr, ok := err.(*syscall.Errno); ok && errnoPtr != nil {
		switch *errnoPtr {
		case syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.EPIPE, syscall.ETIMEDOUT:
			return true
		}
	}
	return safeDirectIs(err, syscall.ECONNREFUSED) ||
		safeDirectIs(err, syscall.ECONNRESET) ||
		safeDirectIs(err, syscall.EPIPE) ||
		safeDirectIs(err, syscall.ETIMEDOUT)
}

func safeDirectIs(err, target error) (matched bool) {
	defer func() {
		if recover() != nil {
			matched = false
		}
	}()
	if _, isMulti := err.(interface{ Unwrap() []error }); isMulti {
		return false
	}
	if matcher, ok := err.(interface{ Is(error) bool }); ok {
		return matcher.Is(target)
	}
	return false
}

func stringSet(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, item := range items {
		m[item] = true
	}
	return m
}

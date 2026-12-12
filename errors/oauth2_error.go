package errors

import (
	"fmt"
	"regexp"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
)

// sensitiveValuePattern 匹配 OAuth2 参数赋值中的敏感值,形如
// refresh_token=xxx / access_token:"xxx" / client_secret: xxx。
// 捕获组 1 = 参数名,组 2 = 分隔符(=/:/空格),组 3 = 值。
// 值截取到下一个分隔符或行尾,避免贪婪匹配吞掉整个 description。
var sensitiveValuePattern = regexp.MustCompile(
	`(?i)(refresh[_-]?token|access[_-]?token|id[_-]?token|subject[_-]?token|actor[_-]?token|client[_-]?secret|client[_-]?assertion|private[_-]?key|authorization|assertion|code|token|password|secret)(["']?\s*[=:]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s&,"']+)`,
)

// jwtPattern 匹配 JWT token(以 eyJ 开头,base64url 字符),服务端可能在
// error_description 中回显完整 token。
var jwtPattern = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*`)

// RedactDescription masks recognizable assignments and JWTs on a best-effort
// basis. Arbitrary text can still contain secrets, so Error never includes it.
// FullDescription exposes the original diagnostics for explicitly controlled use.
func RedactDescription(s string) string {
	s = jwtPattern.ReplaceAllString(s, "***")
	s = sensitiveValuePattern.ReplaceAllString(s, "${1}${2}***")
	return s
}

// OAuth2Error OAuth2 标准错误响应（RFC 6749 / Device Authorization Grant）
//
// 当 token endpoint / device authorization endpoint 返回 4xx 时，body 通常是：
//
//	{ "error": "invalid_grant", "error_description": "...", "error_uri": "..." }
//
// 此错误类型保留原始 HTTP 状态码与 OAuth2 标准字段，供调用方用 errors.As 解构后
// 按 OAuthCode 做行为分支（例如 device flow 区分 authorization_pending / slow_down /
// access_denied / expired_token）。
type OAuth2Error struct {
	retryMetadata
	HTTPStatus       int    // HTTP 状态码（如 400 / 401）
	OAuthCode        string `json:"error"`             // 标准 error 字段
	OAuthDescription string `json:"error_description"` // 标准 error_description 字段
	OAuthURI         string `json:"error_uri"`         // 标准 error_uri 字段
	RawBody          string // 原始响应体（兜底，便于排查非标响应）
	Cause            error

	// requestId 服务端请求 ID,理由见 ClientError.requestId。
	//
	// 非导出还有一个额外好处:本结构体会被 json.Unmarshal 直接填充,
	// 非导出字段不会被响应体里同名的 key 意外覆盖。
	requestId string
}

// Error returns a bounded summary without reflecting server descriptions or
// bodies. Unknown error codes are omitted too: they are untrusted response data.
func (e *OAuth2Error) Error() string {
	return fmt.Sprintf("[OAuth2 %s] (HTTP %d)", e.logCode(), e.HTTPStatus)
}

// String protects ordinary formatting of both pointers and copied values.
func (e OAuth2Error) String() string { return (&e).Error() }

// GoString omits raw descriptions, bodies, URIs and causes from Go-syntax output.
func (e OAuth2Error) GoString() string { return e.String() }

func (e *OAuth2Error) logCode() string {
	switch e.OAuthCode {
	case "invalid_request", "invalid_client", "invalid_client_credential", "invalid_grant", "unauthorized_client",
		"unsupported_grant_type", "unsupported_response_type", "invalid_scope",
		"access_denied", "server_error", "temporarily_unavailable", "invalid_token",
		"insufficient_scope", "authorization_pending", "slow_down", "expired_token",
		"interaction_required", "login_required", "consent_required", "invalid_target":
		return e.OAuthCode
	default:
		return constants.OAuth2Failed
	}
}

// Sanitized 生成可安全透传的协议错误，只保留已知错误码、HTTP 状态和调用方提供的安全原因。
func (e *OAuth2Error) Sanitized(cause error) *OAuth2Error {
	status := e.HTTPStatus
	if status < 100 || status > 599 {
		status = 0
	}
	return CopyRetryMetadata(NewOAuth2Error(status, e.logCode(), "", "", cause), e).(*OAuth2Error)
}

// ErrorCode 实现 IDaaSError 接口
func (e *OAuth2Error) ErrorCode() string {
	if e.OAuthCode != "" {
		return e.OAuthCode
	}
	return constants.OAuth2Failed
}

// ErrorMessage 实现 IDaaSError 接口
func (e *OAuth2Error) ErrorMessage() string {
	if e.OAuthDescription != "" {
		return e.OAuthDescription
	}
	return e.RawBody
}

// FullDescription returns the original error_description, omitted from Error().
// This diagnostic text may contain credentials; do not write it to logs.
// Error() is the safe summary for routine logging.
func (e *OAuth2Error) FullDescription() string {
	return e.OAuthDescription
}

// RequestId 返回服务端请求 ID;本层没有时沿 Cause 链向下查找。
//
// OAuth2 协议本身不规定 requestId,它来自 IDaaS 的响应头/响应体扩展字段,
// 由 HTTP 层解析后用 WithRequestId 注入。
func (e *OAuth2Error) RequestId() string {
	if e.requestId != "" {
		return e.requestId
	}
	return requestIdFromChain(e.Cause)
}

// WithRequestId 写入服务端请求 ID 并返回自身,便于链式构造。
func (e *OAuth2Error) WithRequestId(requestId string) *OAuth2Error {
	e.requestId = requestId
	return e
}

// Unwrap 支持 errors.Is / errors.As 链
func (e *OAuth2Error) Unwrap() error {
	return e.Cause
}

// NewOAuth2Error 创建 OAuth2Error
func NewOAuth2Error(httpStatus int, oauthCode, oauthDescription, rawBody string, cause error) *OAuth2Error {
	return &OAuth2Error{
		HTTPStatus:       httpStatus,
		OAuthCode:        oauthCode,
		OAuthDescription: oauthDescription,
		RawBody:          rawBody,
		Cause:            cause,
	}
}

package errors

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"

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

var (
	boundedErrorCodePattern  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._:-]{0,127}$`)
	boundedHTTPStatusPattern = regexp.MustCompile(`^[345]\d{2}$`)
	boundedRequestIdPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

// IsBoundedErrorCode 判断候选错误码是否符合跨语言受限标识符规范，且不含敏感凭据模式。
func IsBoundedErrorCode(code string) bool {
	return (boundedErrorCodePattern.MatchString(code) || boundedHTTPStatusPattern.MatchString(code)) &&
		RedactDescription(code) == code
}

// IsValidRequestId 判断请求 ID 是否符合跨语言受限标识符规范。
func IsValidRequestId(requestId string) bool {
	return boundedRequestIdPattern.MatchString(requestId) && RedactDescription(requestId) == requestId
}

// UnmarshalJSON 按 error -> error_code -> Code -> code 优先级解码协议与网关错误码。
func (e *OAuth2Error) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		var probe map[string]interface{}
		return json.Unmarshal(data, &probe)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return err
	}
	if fields == nil {
		return nil
	}
	e.OAuthCode = extractWireErrorCode(fields)
	e.OAuthDescription = extractFirstJSONString(fields, "error_description", "Message", "message")
	e.OAuthURI = extractFirstJSONString(fields, "error_uri")
	return nil
}

func extractWireErrorCode(fields map[string]json.RawMessage) string {
	for _, key := range []string{"error", "error_code", "Code", "code"} {
		raw, ok := fields[key]
		if !ok {
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			if s != "" {
				return s
			}
			continue
		}
		rawTrimmed := bytes.TrimSpace(raw)
		if len(rawTrimmed) == 3 && rawTrimmed[0] >= '3' && rawTrimmed[0] <= '5' &&
			rawTrimmed[1] >= '0' && rawTrimmed[1] <= '9' &&
			rawTrimmed[2] >= '0' && rawTrimmed[2] <= '9' {
			var num int
			if err := json.Unmarshal(rawTrimmed, &num); err == nil && num >= 300 && num <= 599 {
				return strconv.Itoa(num)
			}
		}
		// Unsupported field types are not candidates. Try the next wire name.
	}
	return ""
}

func extractFirstJSONString(fields map[string]json.RawMessage, keys ...string) string {
	for _, key := range keys {
		raw, ok := fields[key]
		if !ok {
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err == nil && s != "" {
			return s
		}
	}
	return ""
}

func (e *OAuth2Error) logCode() string {
	if IsBoundedErrorCode(e.OAuthCode) {
		return e.OAuthCode
	}
	return constants.OAuth2Failed
}

// Sanitized 生成可安全透传的协议错误，保留受限格式错误码、合法请求 ID、HTTP 状态和调用方提供的安全原因。
func (e *OAuth2Error) Sanitized(cause error) *OAuth2Error {
	status := e.HTTPStatus
	if status < 100 || status > 599 {
		status = 0
	}
	reqId := ""
	if IsValidRequestId(e.requestId) {
		reqId = e.requestId
	}
	return CopyRetryMetadata(NewOAuth2Error(status, e.logCode(), "", "", cause).WithRequestId(reqId), e).(*OAuth2Error)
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

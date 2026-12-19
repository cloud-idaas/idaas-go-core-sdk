package domain

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
)

// HttpResponse HTTP 响应模型
type HttpResponse struct {
	StatusCode int
	Headers    map[string][]string
	Body       []byte
}

// IsSuccess 判断响应是否成功
func (r *HttpResponse) IsSuccess() bool {
	return r.StatusCode >= 200 && r.StatusCode < 300
}

// maxRequestIdProbeBody 在响应体里找 requestId 时愿意解析的最大字节数。
//
// requestId 只存在于错误响应/令牌响应这类小 JSON 里。设上限是为了避免
// 某个接口返回了 MB 级 body 时，SDK 为了一个排障字段去做一次全量 JSON 解析。
const maxRequestIdProbeBody = 64 * 1024

var (
	requestIdPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	requestIdJwtExclusion = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*`)
)

// ValidRequestId 校验服务端请求 ID 是否符合跨语言受限标识符格式。
func ValidRequestId(value string) bool {
	return requestIdPattern.MatchString(value) && !requestIdJwtExclusion.MatchString(value)
}

// RequestId 提取服务端请求 ID。
//
// 查找顺序：
// 1. 响应体 JSON 的 request_id -> RequestId -> requestId；
// 2. 响应头（不区分大小写）X-IDaaS-Request-Id -> X-Acs-Request-Id -> X-Request-Id -> X-Ca-Request-Id。
//
// 取不到或格式非法时返回空串，不返回 error：requestId 是排障辅助信息，
// 绝不能因为它缺失或格式异常而让主流程失败。
func (r *HttpResponse) RequestId() string {
	return r.RequestIdMatching(ValidRequestId)
}

// RequestIdMatching 返回首个通过校验的非空请求 ID。
// 查找顺序：响应体 request_id -> RequestId -> requestId -> preferredHeaders -> 标准请求 ID 响应头。
// accept 为 nil 时接受所有非空值。
func (r *HttpResponse) RequestIdMatching(accept func(string) bool, preferredHeaders ...string) string {
	if r == nil {
		return ""
	}
	if id := r.bodyRequestId(accept); id != "" {
		return id
	}
	for _, name := range preferredHeaders {
		if id := r.headerRequestId(name, accept); id != "" {
			return id
		}
	}
	for _, name := range []string{
		constants.HeaderXIDaaSRequestId,
		constants.HeaderXAcsRequestId,
		constants.HeaderXRequestId,
		constants.HeaderXRequestIdAlt,
	} {
		if id := r.headerRequestId(name, accept); id != "" {
			return id
		}
	}
	return ""
}

// IsEmbeddedPopUnauthorized detects a POP signature failure on an HTTP 200
// response only when the expected top-level payload is absent.
func (r *HttpResponse) IsEmbeddedPopUnauthorized(payloadKeys ...string) bool {
	if r == nil || r.StatusCode != 200 || !bytes.Contains(r.Body, []byte("401")) {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(r.Body, &fields) != nil || firstJSONCode(fields, "code", "Code") != "401" {
		return false
	}
	for _, key := range payloadKeys {
		switch string(bytes.TrimSpace(fields[key])) {
		case "", "null", `""`:
		default:
			return false
		}
	}
	return true
}

// 优先按精确名称读取；自定义客户端返回不同大小写的重复头时按固定顺序回退。
func (r *HttpResponse) headerRequestId(want string, accept func(string) bool) string {
	if id := firstMatching(r.Headers[want], accept); id != "" {
		return id
	}
	var names []string
	for k := range r.Headers {
		if k != want && strings.EqualFold(k, want) {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	for _, k := range names {
		if id := firstMatching(r.Headers[k], accept); id != "" {
			return id
		}
	}
	return ""
}

// bodyRequestId 从 JSON 响应体里按 request_id -> RequestId -> requestId 优先级读取请求 ID。
func (r *HttpResponse) bodyRequestId(accept func(string) bool) string {
	body := bytes.TrimSpace(r.Body)
	// 只处理 JSON 对象；非 JSON（HTML 错误页、空体）直接放弃，不浪费一次解析
	if len(body) == 0 || len(body) > maxRequestIdProbeBody || body[0] != '{' {
		return ""
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil || fields == nil {
		return ""
	}
	var candidates []string
	for _, key := range []string{"request_id", "RequestId", "requestId"} {
		raw, ok := fields[key]
		if !ok {
			continue
		}
		var val string
		if err := json.Unmarshal(raw, &val); err == nil && val != "" {
			candidates = append(candidates, val)
		}
	}
	return firstMatching(candidates, accept)
}

func firstMatching(values []string, accept func(string) bool) string {
	for _, v := range values {
		if v != "" && (accept == nil || accept(v)) {
			return v
		}
	}
	return ""
}

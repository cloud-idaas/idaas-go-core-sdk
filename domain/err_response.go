package domain

import (
	"bytes"
	"encoding/json"
	"strconv"
)

// ErrResponse 错误响应结构体
// 支持多格式 JSON 解析：标准 OAuth2 错误格式、POP 网关格式和 IDaaS 自定义格式
type ErrResponse struct {
	Error            string `json:"error,omitempty"`
	ErrorDescription string `json:"error_description,omitempty"`

	// IDaaS / POP 自定义格式
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// UnmarshalJSON 自定义 JSON 解析，按 error -> error_code -> Code -> code 优先级读取错误码
func (e *ErrResponse) UnmarshalJSON(data []byte) error {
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

	if stdCode := firstJSONCode(fields, "error", "error_code"); stdCode != "" {
		e.Error = stdCode
		e.ErrorDescription = firstJSONString(fields, "error_description", "Message", "message")
		return nil
	}

	if customCode := firstJSONCode(fields, "Code", "code"); customCode != "" {
		e.Code = customCode
		e.Message = firstJSONString(fields, "Message", "message", "error_description")
		return nil
	}

	return nil
}

func firstJSONString(fields map[string]json.RawMessage, keys ...string) string {
	for _, k := range keys {
		raw, ok := fields[k]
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

func firstJSONCode(fields map[string]json.RawMessage, keys ...string) string {
	for _, k := range keys {
		raw, ok := fields[k]
		if !ok {
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err == nil && s != "" {
			return s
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
	}
	return ""
}

// GetErrorCode 获取错误码
func (e *ErrResponse) GetErrorCode() string {
	if e.Error != "" {
		return e.Error
	}
	return e.Code
}

// GetErrorMessage 获取错误消息
func (e *ErrResponse) GetErrorMessage() string {
	if e.ErrorDescription != "" {
		return e.ErrorDescription
	}
	return e.Message
}

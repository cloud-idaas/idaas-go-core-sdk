package config

import (
	"bytes"
	"encoding/json"
	stderrors "errors"
	"strings"
)

// ProxyConfiguration 单独保存 HTTPS 代理设置，保留 HttpConfiguration 的原有字段顺序。
type ProxyConfiguration struct {
	UseEnvProxy           *bool   `json:"useEnvProxy,omitempty"`
	UseHttpsProxy         *bool   `json:"useHttpsProxy,omitempty"`
	HttpsProxy            *string `json:"httpsProxy,omitempty"`
	allowProxyEnvFallback bool
}

// AllowsProxyEnvFallback 表示文件配置允许回退到环境代理。
func (h *ProxyConfiguration) AllowsProxyEnvFallback() bool {
	return h != nil && h.allowProxyEnvFallback
}

// Clone 返回独立的代理设置副本。
func (h *ProxyConfiguration) Clone() *ProxyConfiguration {
	if h == nil {
		return nil
	}
	copied := *h
	if h.UseEnvProxy != nil {
		v := *h.UseEnvProxy
		copied.UseEnvProxy = &v
	}
	if h.UseHttpsProxy != nil {
		v := *h.UseHttpsProxy
		copied.UseHttpsProxy = &v
	}
	if h.HttpsProxy != nil {
		v := *h.HttpsProxy
		copied.HttpsProxy = &v
	}
	return &copied
}

// String 隐去可能包含凭据的代理地址。
func (h *ProxyConfiguration) String() string {
	if h == nil {
		return "<nil>"
	}
	return "ProxyConfiguration{代理地址已隐藏}"
}
func parseOptionalBoolField(raw json.RawMessage, fieldName string, allowNull bool) (*bool, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		if allowNull {
			return nil, nil
		}
		return nil, stderrors.New(fieldName + " must be a boolean")
	}
	var v bool
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, stderrors.New(fieldName + " must be a boolean")
	}
	return &v, nil
}

func parseOptionalTrimmedStringField(raw json.RawMessage, fieldName string) (*string, error) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, nil
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, stderrors.New(fieldName + " must be a string")
	}
	trimmed := strings.TrimSpace(v)
	// 保留空串的字段存在性；文件中的启用开关决定直连或环境回退。
	return &trimmed, nil
}

// UnmarshalJSON 解析 httpConfiguration 中的代理字段，并保留文件配置的回退语义。
func (h *ProxyConfiguration) UnmarshalJSON(data []byte) error {
	var alias struct {
		UseEnvProxy   json.RawMessage `json:"useEnvProxy"`
		UseHttpsProxy json.RawMessage `json:"useHttpsProxy"`
		HttpsProxy    json.RawMessage `json:"httpsProxy"`
	}
	if err := json.Unmarshal(data, &alias); err != nil {
		return err
	}
	var err error
	if h.UseEnvProxy, err = parseOptionalBoolField(alias.UseEnvProxy, "useEnvProxy", false); err != nil {
		return err
	}
	if h.UseHttpsProxy, err = parseOptionalBoolField(alias.UseHttpsProxy, "useHttpsProxy", true); err != nil {
		return err
	}
	if h.HttpsProxy, err = parseOptionalTrimmedStringField(alias.HttpsProxy, "httpsProxy"); err != nil {
		return err
	}
	// An explicit false selects direct connections for files and Go callers.
	h.allowProxyEnvFallback = h.UseHttpsProxy != nil && *h.UseHttpsProxy ||
		h.UseHttpsProxy == nil && h.HttpsProxy != nil

	return nil
}

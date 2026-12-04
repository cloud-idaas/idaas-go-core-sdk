package config

import (
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

// 注意：阿里云 IDaaS 官方配置规范中**没有顶层 deployEnvironment 字段**。
// 部署环境字段位于 authnConfiguration.clientDeployEnvironment，
// 仅用于 PKCS7 / OIDC 两种 authnMethod。详见 IdentityAuthenticationConfiguration。
type IDaaSClientConfig struct {
	ClientId                    string `json:"clientId"`
	InstanceId                  string `json:"idaasInstanceId"`
	IssuerEndpoint              string `json:"issuer"`
	TokenEndpoint               string `json:"tokenEndpoint"`
	DeviceAuthorizationEndpoint string `json:"deviceAuthorizationEndpoint,omitempty"`
	DeveloperApiEndpoint        string `json:"developerApiEndpoint,omitempty"`
	OpenApiEndpoint             string `json:"openApiEndpoint,omitempty"`

	AuthnConfiguration *IdentityAuthenticationConfiguration `json:"authnConfiguration,omitempty"`

	HttpConfiguration *HttpConfiguration `json:"httpConfiguration,omitempty"`

	// AllowInsecureEndpoint 逃生门：允许 http:// 端点。
	// 默认 false——所有端点必须 https，明文链路会让 Bearer token / client_secret 裸奔。
	// 设为 true 时：validator 不再拒绝 http:// 端点，但**每次 init 打 WARN**，
	// 显式 http:// 端点保持 HTTP，裸 hostname 仍补全为 https://。
	// 仅限本地联调 / 自签名内网环境使用，生产环境必须保持 false。
	AllowInsecureEndpoint bool `json:"allowInsecureEndpoint,omitempty"`

	Scope string `json:"scope,omitempty"`

	// StaleValueBehavior is a legacy policy alias: BLOCK maps to STRICT;
	// ALLOW and REFRESH map to LENIENT. Conflicting explicit policies are errors.
	StaleValueBehavior enums.StaleValueBehavior `json:"staleValueBehavior,omitempty"`

	// FailureMode defaults to LENIENT. STRICT returns refresh errors; LENIENT may
	// return a still-valid cached token. Expired tokens are never returned.
	// A definitive HUMAN federation refusal clears the cached token for the
	// affected scope in either mode.
	FailureMode enums.FailureMode `json:"failureMode,omitempty"`

	// MetricsEnabled 是否开启 SDK 内部指标上报。
	// beta 阶段:恒为 false,metrics.Recorder 使用 NoopRecorder。
	MetricsEnabled bool `json:"metricsEnabled,omitempty"`

	// LogLevel 覆盖 SDK 内部日志级别(DEBUG / INFO / WARN / ERROR)。
	// beta 阶段:解析后忽略,日志级别由接入方注入的 Logger 自行控制。
	LogLevel string `json:"logLevel,omitempty"`
}

// EffectiveFailureMode maps legacy settings and rejects contradictory policies.
func (c *IDaaSClientConfig) EffectiveFailureMode() (enums.FailureMode, error) {
	mode := enums.FailureModeLenient
	switch c.FailureMode {
	case "", enums.FailureModeLenient, enums.FailureModeFailOpen:
	case enums.FailureModeStrict, enums.FailureModeFailFast, enums.FailureModeFailClosed:
		mode = enums.FailureModeStrict
	default:
		return "", errors.NewConfigError(constants.InvalidFailureMode, "failureMode must be STRICT or LENIENT (legacy FAIL_* aliases are supported)", nil)
	}
	if c.StaleValueBehavior != "" {
		legacy := enums.FailureModeLenient
		switch c.StaleValueBehavior {
		case enums.StaleValueBehaviorBlock:
			legacy = enums.FailureModeStrict
		case enums.StaleValueBehaviorAllow, enums.StaleValueBehaviorRefresh:
		default:
			return "", errors.NewConfigError(constants.InvalidStaleValueBehavior, "unknown staleValueBehavior", nil)
		}
		if c.FailureMode != "" && mode != legacy {
			return "", errors.NewConfigError(constants.InvalidFailureMode, "failureMode conflicts with staleValueBehavior", nil)
		}
		mode = legacy
	}
	return mode, nil
}

// Clone returns an independent snapshot, including nested optional values.
func (c *IDaaSClientConfig) Clone() *IDaaSClientConfig {
	if c == nil {
		return nil
	}
	result := *c
	if c.AuthnConfiguration != nil {
		a := *c.AuthnConfiguration
		result.AuthnConfiguration = &a
	}
	if c.HttpConfiguration != nil {
		h := *c.HttpConfiguration
		result.HttpConfiguration = &h
		if h.UserAgentHostnameEnabled != nil {
			enabled := *h.UserAgentHostnameEnabled
			h.UserAgentHostnameEnabled = &enabled
		}
	}
	return &result
}

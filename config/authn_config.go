package config

import (
	"encoding/json"
	"strings"

	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

const humanClientIDEmpty = "HumanAuthenticateClientIdNotFound"

// IdentityAuthenticationConfiguration 身份认证配置结构体
type IdentityAuthenticationConfiguration struct {
	AuthnMethod  enums.TokenAuthnMethod           `json:"authnMethod"`
	IdentityType enums.AuthenticationIdentityEnum `json:"identityType"`

	// Client Secret 相关
	ClientSecretEnvVarName string `json:"clientSecretEnvVarName,omitempty"`

	// Private Key 相关
	PrivateKeyEnvVarName string `json:"privateKeyEnvVarName,omitempty"`

	// Federated Credential 相关
	ApplicationFederatedCredentialName string `json:"applicationFederatedCredentialName,omitempty"`

	// Deploy Environment
	ClientDeployEnvironment enums.ClientDeployEnvironmentEnum `json:"clientDeployEnvironment,omitempty"`

	// OIDC Token File 相关
	OidcTokenFilePath           string `json:"oidcTokenFilePath,omitempty"`
	OidcTokenFilePathEnvVarName string `json:"oidcTokenFilePathEnvVarName,omitempty"`

	// PCA (X509) 相关
	ClientX509Certificate string `json:"clientX509Certificate,omitempty"`
	X509CertChains        string `json:"x509CertChains,omitempty"`

	// Plugin 相关
	PluginName string `json:"pluginName,omitempty"`

	// Human Authentication 相关
	HumanAuthenticateClientId string `json:"humanAuthenticateClientId,omitempty"`
}

// UnmarshalJSON 自定义反序列化逻辑，对枚举字段做大小写归一化，
// 以兼容用户在 JSON 配置中使用大写形式（如 "CLIENT_SECRET_BASIC"）的写法，
// 与 Java/Python SDK 保持一致。
func (c *IdentityAuthenticationConfiguration) UnmarshalJSON(data []byte) error {
	// 使用别名类型避免递归调用 UnmarshalJSON
	type rawConfig IdentityAuthenticationConfiguration
	var raw struct {
		rawConfig
		HumanClientID json.RawMessage `json:"humanAuthenticateClientId"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	decoded := IdentityAuthenticationConfiguration(raw.rawConfig)
	decoded.normalizeEnums()
	if raw.HumanClientID != nil {
		if err := json.Unmarshal(raw.HumanClientID, &decoded.HumanAuthenticateClientId); err != nil {
			return err
		}
		if decoded.IdentityType == enums.AuthenticationIdentityHuman && strings.TrimSpace(decoded.HumanAuthenticateClientId) == "" {
			return errors.NewConfigError(humanClientIDEmpty, "humanAuthenticateClientId cannot be empty", nil)
		}
	}
	*c = decoded
	return nil
}

// normalizeEnums is shared by JSON decoding and programmatic validation. Unknown
// values remain unknown so the validator can reject them after normalization.
func (c *IdentityAuthenticationConfiguration) normalizeEnums() {
	c.AuthnMethod = enums.TokenAuthnMethod(strings.ToLower(strings.TrimSpace(string(c.AuthnMethod))))
	c.IdentityType = enums.AuthenticationIdentityEnum(strings.ToUpper(strings.TrimSpace(string(c.IdentityType))))
	c.ClientDeployEnvironment = enums.ClientDeployEnvironmentEnum(strings.ToUpper(strings.TrimSpace(string(c.ClientDeployEnvironment))))
}

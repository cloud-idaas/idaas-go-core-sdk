package provider

import (
	"context"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
)

// PluginCredentialProvider 插件凭证提供者接口
//
// 与 Java SDK com.cloud_idaas.core.provider.PluginCredentialProvider 对齐：
// - GetName() 返回插件唯一名称，用于注册和按 pluginName 查找
// - GetIDaaSCredential(scope) 由插件自行获取完整 token（SDK 不发起 HTTP 请求）
type PluginCredentialProvider interface {
	GetName() string

	// GetIDaaSCredential obtains a standard token response for the requested scope.
	// The plugin owns the response; Core validates and copies it before caching.
	// ExpiresIn is a positive lifetime in seconds. A nil ExpiresAt means absent;
	// a supplied ExpiresAt must be a positive future Unix timestamp in seconds.
	GetIDaaSCredential(scope string) (*credential.IDaaSTokenResponse, error)
}

// PluginCredentialProviderWithContext is the optional context-aware contract.
// It allows Core's refresh cancellation and timeout to reach plugin work.
//
// Plugins using the standard response contract may omit this interface.
// Core then falls back to GetIDaaSCredential, whose work cannot be canceled.
type PluginCredentialProviderWithContext interface {
	// GetIDaaSCredentialWithContext follows the standard response contract and
	// must honor ctx cancellation and deadlines.
	GetIDaaSCredentialWithContext(ctx context.Context, scope string) (*credential.IDaaSTokenResponse, error)
}

// PluginCredentialProviderWithConfig is the preferred optional plugin contract.
// Core supplies an independent configuration snapshot for each invocation and
// selects this interface before PluginCredentialProviderWithContext. Plugins
// must honor ctx and support concurrent calls for independent scopes.
//
// The context may carry a borrowed HTTP client. Plugins can retrieve it with
// factory.GetInstance().GetPluginHTTPClient(ctx), including from a derived
// context. An error means the transport could not be prepared.
type PluginCredentialProviderWithConfig interface {
	// GetIDaaSCredentialWithConfig follows the same token response contract as
	// GetIDaaSCredential. Changing cfg does not change Core's configuration.
	GetIDaaSCredentialWithConfig(ctx context.Context, scope string, cfg *config.IDaaSClientConfig) (*credential.IDaaSTokenResponse, error)
}

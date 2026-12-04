package factory

import (
	"context"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
)

// prepareInitializationConfig validates a private copy before acquiring resources.
func prepareInitializationConfig(input *config.IDaaSClientConfig, hasOIDC, hasPKCS7, tlsEnforcement bool) (*config.IDaaSClientConfig, error) {
	// 在副本上做 Defaulting / Normalize，不修改调用方传入的 cfg。
	cfg := cloneConfig(input)

	// Defaulting: 对未设置的 HTTP 超时填充默认值。
	// 生命周期: Load → Defaulting → Normalize → Validate。
	applyConfigDefaults(cfg)

	// Normalize 必须在 Validate **之前**:校验器对 endpoint 执行 https 硬失败。
	cfg.NormalizeEndpoints()

	validator := config.NewConfigValidator()
	if err := validator.ValidateWithSources(cfg, hasOIDC, hasPKCS7); err != nil {
		return nil, err
	}

	// TLS enforcement is captured under the factory lock and forbids disabling certificate verification.
	if tlsEnforcement && cfg.HttpConfiguration != nil && cfg.HttpConfiguration.UnsafeIgnoreSSLCert {
		return nil, errors.NewConfigError(
			constants.InsecureTLSDisallowed,
			"TLS certificate verification cannot be disabled (unsafeIgnoreSslCert=true) "+
				"when TLS enforcement mode is enabled (WithTLSEnforcement); "+
				"remove unsafeIgnoreSslCert from the configuration for production deployments",
			nil,
		)
	}
	// TLS enforcement also forbids allowing plaintext HTTP endpoints.
	if tlsEnforcement && cfg.AllowInsecureEndpoint {
		return nil, errors.NewConfigError(
			constants.InsecureTLSDisallowed,
			"insecure HTTP endpoints are not allowed (allowInsecureEndpoint=true) "+
				"when TLS enforcement mode is enabled (WithTLSEnforcement); "+
				"remove allowInsecureEndpoint from the configuration for production deployments",
			nil,
		)
	}

	return cfg, nil
}

// logInitializationWarnings reports settings only after successful validation.
func logInitializationWarnings(cfg *config.IDaaSClientConfig, loggerOverride logger.Logger) {
	// 安全降级告警:证书校验关闭或 http 端点放行时,每次 init 打 WARN。
	// 这些开关降低安全等级,必须留痕,否则排障时无从得知"为什么 SDK 行为变了"。
	// loggerOverride is captured under the factory lock; nil uses the default.
	// Initialize 已就绪幂等校验在前,此处每次真正初始化仅执行一次,不会随多次 Validate 刷屏。
	initLog := loggerOverride
	if initLog == nil {
		initLog = logger.Default()
	}
	if cfg.HttpConfiguration != nil && cfg.HttpConfiguration.UnsafeIgnoreSSLCert {
		initLog.Warn(context.Background(),
			"TLS certificate verification is DISABLED (unsafeIgnoreSslCert=true) — "+
				"this is insecure and should only be used for local testing",
			"event", "factory.init", "status", "security_downgrade",
			"flag", "unsafeIgnoreSslCert")
	}
	if cfg.AllowInsecureEndpoint {
		initLog.Warn(context.Background(),
			"insecure HTTP endpoints are ALLOWED (allowInsecureEndpoint=true) — "+
				"OAuth2 credentials will be sent over plaintext connections",
			"event", "factory.init", "status", "security_downgrade",
			"flag", "allowInsecureEndpoint")
	}

	if cfg.MetricsEnabled {
		initLog.Warn(context.Background(),
			"metricsEnabled is parsed but ignored in beta (metrics recorder is always Noop); "+
				"it will take effect in GA",
			"event", "factory.init", "status", "ga_field_ignored", "field", "metricsEnabled")
	}
	if cfg.LogLevel != "" {
		initLog.Warn(context.Background(),
			"logLevel is parsed but ignored in beta (log level is controlled by the injected Logger); "+
				"it will take effect in GA",
			"event", "factory.init", "status", "ga_field_ignored", "field", "logLevel",
			"value", cfg.LogLevel)
	}
}

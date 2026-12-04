package config

import (
	"context"
	"strings"

	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
	"github.com/cloud-idaas/idaas-go-core-sdk/util"
)

// NormalizeEndpoints 就地归一化配置中的全部 endpoint。
//
// 裸 hostname 补全为 https://。HUMAN 保留显式 http:// 供 Validate 拒绝。
// CLIENT 在未允许明文端点时将 http:// 提升为 https://。
//
// samples/refresh-token 等直接使用 config 包的调用方:
// LoadWithPriority 不做端点归一化,Validate 会拒绝裸 hostname。
func (c *IDaaSClientConfig) NormalizeEndpoints() {
	preserveHTTP := c.AllowInsecureEndpoint || (c.AuthnConfiguration != nil &&
		strings.EqualFold(strings.TrimSpace(string(c.AuthnConfiguration.IdentityType)), string(enums.AuthenticationIdentityHuman)))

	fields := []struct {
		name string
		ptr  *string
	}{
		{"issuer", &c.IssuerEndpoint},
		{"tokenEndpoint", &c.TokenEndpoint},
		{"deviceAuthorizationEndpoint", &c.DeviceAuthorizationEndpoint},
		{"developerApiEndpoint", &c.DeveloperApiEndpoint},
		{"openApiEndpoint", &c.OpenApiEndpoint},
	}
	for _, f := range fields {
		original := *f.ptr
		normalized := util.NormalizeEndpointWithSecurity(original, preserveHTTP)
		if normalized == original {
			continue
		}
		*f.ptr = normalized
		logger.Default().Warn(context.Background(),
			"endpoint normalized",
			"event", "config.normalize", "status", "success",
			"field", f.name,
			"from", util.SanitizeEndpointForLog(original),
			"to", util.SanitizeEndpointForLog(normalized))
	}
}

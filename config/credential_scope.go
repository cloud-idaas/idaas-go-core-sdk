package config

import (
	"strings"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/util"
)

// ValidateCredentialScope preserves OAuth scope syntax for standalone HUMAN
// sessions. Federated HUMAN and CLIENT scopes remain target-application scopes.
func ValidateCredentialScope(cfg *IDaaSClientConfig, scope string) error {
	if cfg == nil || cfg.AuthnConfiguration == nil ||
		cfg.AuthnConfiguration.IdentityType != enums.AuthenticationIdentityHuman || cfg.AuthnConfiguration.AuthnMethod != "" {
		return util.ValidateScope(scope)
	}
	if len(strings.Fields(scope)) == 0 {
		return errors.NewConfigError(constants.InvalidScope, "human scope is required", nil)
	}
	for _, item := range strings.Fields(scope) {
		for _, c := range item {
			if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
				return errors.NewConfigError(constants.InvalidScope, "invalid OAuth human scope", nil)
			}
		}
	}
	return nil
}

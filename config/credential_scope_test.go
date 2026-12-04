package config

import (
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
)

func TestHumanScopeDiscriminator(t *testing.T) {
	for _, scope := range []string{"openid offline_access", "openid", "api|legacy"} {
		cfg := humanBaseConfig(t)
		cfg.Scope = scope
		if err := NewConfigValidator().Validate(cfg); err != nil {
			t.Fatalf("valid human scope rejected: %v", err)
		}
	}
	for _, scope := range []string{"", "openid \\", "scope\x00"} {
		cfg := humanBaseConfig(t)
		cfg.Scope = scope
		if err := NewConfigValidator().Validate(cfg); err == nil {
			t.Fatal("invalid human scope accepted")
		}
	}
	for _, scope := range []string{"openid offline_access", "", "resource|one other|two"} {
		cfg := humanBaseConfig(t)
		cfg.Scope = scope
		cfg.AuthnConfiguration.AuthnMethod = enums.TokenAuthnMethodOidc
		cfg.AuthnConfiguration.ClientDeployEnvironment = enums.ClientDeployEnvironmentComputer
		cfg.AuthnConfiguration.ApplicationFederatedCredentialName = "federation"
		if err := NewConfigValidator().Validate(cfg); err == nil {
			t.Fatal("federation accepted a non-M2M scope")
		}
	}
}

func TestHumanFederationRequiresSelectedConfiguration(t *testing.T) {
	for _, fault := range []string{"human-client", "environment", "federation"} {
		cfg := humanBaseConfig(t)
		cfg.AuthnConfiguration.AuthnMethod = enums.TokenAuthnMethodOidc
		cfg.AuthnConfiguration.ClientDeployEnvironment = enums.ClientDeployEnvironmentComputer
		cfg.AuthnConfiguration.ApplicationFederatedCredentialName = "federation"
		switch fault {
		case "human-client":
			cfg.AuthnConfiguration.HumanAuthenticateClientId = " "
		case "environment":
			cfg.AuthnConfiguration.ClientDeployEnvironment = enums.ClientDeployEnvironmentKubernetes
		case "federation":
			cfg.AuthnConfiguration.ApplicationFederatedCredentialName = ""
		}
		if err := NewConfigValidator().Validate(cfg); err == nil {
			t.Fatal("invalid HUMAN federation accepted")
		}
	}
}

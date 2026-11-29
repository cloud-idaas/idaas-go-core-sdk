//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/implementation"
)

func TestLivePCARequiredChainAndClientUsage(t *testing.T) {
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_PCA_PROFILE") != "on" {
		t.Skip("requires dedicated real positive and negative certificate profiles")
	}
	var fixtures map[string]struct {
		ConfigFile string `json:"configFile"`
		KeyFile    string `json:"keyFile"`
	}
	dir := os.Getenv("IDAAS_IT_PCA_PROFILE_DIR")
	data, err := os.ReadFile(filepath.Join(dir, "profiles.json"))
	if err != nil || json.Unmarshal(data, &fixtures) != nil {
		t.Fatal("protected certificate profile manifest unavailable")
	}
	var clientID, instanceID string
	for _, tt := range []struct{ name, code string }{
		{"positive", ""},
		{"no-intermediate", "invalid_client_x509_chain"},
		{"no-client-auth-usage", "invalid_client_x509"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fixture, exists := fixtures[tt.name]
			if !exists {
				t.Fatal("missing required certificate profile fixture")
			}
			cfg, e := config.NewConfigReader().LoadFromFile(fixture.ConfigFile)
			if e != nil || cfg.AuthnConfiguration == nil || cfg.AuthnConfiguration.AuthnMethod != enums.TokenAuthnMethodPca {
				t.Fatal("invalid dedicated PCA fixture configuration")
			}
			if tt.name == "positive" {
				clientID, instanceID = cfg.ClientId, cfg.InstanceId
			} else if cfg.ClientId != clientID || cfg.InstanceId != instanceID {
				t.Fatal("certificate profiles must use the same authorized application")
			}
			t.Setenv(cfg.AuthnConfiguration.PrivateKeyEnvVarName, fixture.KeyFile)
			client := newHttpClientFromConfig(cfg)
			if closer, ok := client.(interface{ CloseIdleConnections() }); ok {
				defer closer.CloseIdleConnections()
			}
			p := implementation.NewIDaaSMachineCredentialProvider(cfg, enums.StaleValueBehaviorRefresh, client)
			defer p.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			value, e := p.GetCredentialWithContext(ctx)
			if tt.code == "" {
				if e != nil || value == nil || value.GetAccessToken() == "" || !grantedScopeMatches(cfg.Scope, value.GetScope()) {
					t.Fatal("valid certificate profile did not authenticate")
				}
				return
			}
			var oauth *sdkerrors.OAuth2Error
			if value != nil || !errors.As(e, &oauth) || oauth.HTTPStatus != 400 || oauth.OAuthCode != tt.code {
				t.Fatal("invalid certificate profile did not receive its exact real rejection")
			}
		})
	}
}

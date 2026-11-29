package factory_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	"github.com/cloud-idaas/idaas-go-core-sdk/plugin"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

type responseContractPlugin struct {
	name     string
	response *credential.IDaaSTokenResponse
	calls    [3]int32
}

func (p *responseContractPlugin) GetName() string { return p.name }
func (p *responseContractPlugin) GetIDaaSCredential(string) (*credential.IDaaSTokenResponse, error) {
	atomic.AddInt32(&p.calls[0], 1)
	return p.response, nil
}

type contextResponsePlugin struct{ *responseContractPlugin }

func (p *contextResponsePlugin) GetIDaaSCredentialWithContext(ctx context.Context, _ string) (*credential.IDaaSTokenResponse, error) {
	atomic.AddInt32(&p.calls[1], 1)
	return p.response, ctx.Err()
}

type snapshotResponsePlugin struct{ *contextResponsePlugin }

func (p *snapshotResponsePlugin) GetIDaaSCredentialWithConfig(ctx context.Context, scope string, cfg *config.IDaaSClientConfig) (*credential.IDaaSTokenResponse, error) {
	atomic.AddInt32(&p.calls[2], 1)
	if cfg.ClientId != "contract-client" || scope != "resource|read" {
		return nil, fmt.Errorf("unexpected invocation snapshot")
	}
	cfg.ClientId = "plugin-local-change"
	return p.response, ctx.Err()
}

type responseEnvelope struct{ *credential.IDaaSTokenResponse }

func TestPluginResponseContractThroughPublicFactory(t *testing.T) {
	for entry := 0; entry < 3; entry++ {
		for _, scenario := range []string{"missing", "unwrapped", "zero", "negative", "expired", "earlier", "later", "nil"} {
			t.Run(fmt.Sprintf("entry-%d/%s", entry, scenario), func(t *testing.T) {
				factory.Reset()
				t.Cleanup(factory.Reset)
				now := time.Now().Truncate(time.Second)
				response := &credential.IDaaSTokenResponse{
					AccessToken: "synthetic-plugin-token", TokenType: "bEaReR", ExpiresIn: 3600,
					Scope: "resource|read", RefreshToken: "synthetic-refresh", IdToken: "synthetic-id", IssuedTokenType: "issued",
				}
				var absolute int64
				switch scenario {
				case "unwrapped":
					wrapped := responseEnvelope{response}
					response = wrapped.IDaaSTokenResponse
				case "zero", "negative", "expired", "earlier", "later":
					absolute = map[string]int64{"zero": 0, "negative": -1, "expired": now.Add(-time.Minute).Unix(), "earlier": now.Add(time.Minute).Unix(), "later": now.Add(2 * time.Hour).Unix()}[scenario]
					response.ExpiresAt = &absolute
				case "nil":
					response = nil
				}
				source := &responseContractPlugin{name: "response-contract", response: response}
				var selected provider.PluginCredentialProvider = source
				if entry >= 1 {
					withContext := &contextResponsePlugin{source}
					selected = withContext
					if entry == 2 {
						selected = &snapshotResponsePlugin{withContext}
					}
				}
				registry := plugin.GetInstance()
				if err := registry.Register(selected); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := registry.Unregister(source.name); err != nil {
						t.Error(err)
					}
				})
				cfg := &config.IDaaSClientConfig{
					ClientId: "contract-client", InstanceId: "contract-instance", IssuerEndpoint: "https://example.test",
					TokenEndpoint: "https://example.test/token", Scope: "resource|read",
					AuthnConfiguration: &config.IdentityAuthenticationConfiguration{IdentityType: enums.AuthenticationIdentityClient, AuthnMethod: enums.TokenAuthnMethodPlugin, PluginName: source.name},
				}
				err := factory.InitWithConfig(cfg)
				for i := range source.calls {
					want := int32(0)
					if i == entry {
						want = 1
					}
					if got := atomic.LoadInt32(&source.calls[i]); got != want {
						t.Fatalf("entry %d calls = %d, want %d", i, got, want)
					}
				}
				if scenario == "nil" || scenario == "zero" || scenario == "negative" || scenario == "expired" {
					want := constants.InvalidExpiresAt
					if scenario == "nil" {
						want = constants.InvalidTokenResponse
					}
					if !sdkerrors.HasCode(err, want) {
						t.Fatalf("initialization error = %v, want %s", err, want)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if cfg.ClientId != "contract-client" || factory.GetInstance().GetConfig().ClientId != cfg.ClientId {
					t.Fatal("plugin changed caller or factory configuration")
				}
				cached, err := factory.GetIDaaSCredentialProvider()
				if err != nil {
					t.Fatal(err)
				}
				first, err := cached.GetCredential()
				if err != nil {
					t.Fatal(err)
				}
				got := first.(*credential.IDaaSTokenResponse)
				if got == response || got.ExpiresAt == nil || got.TokenType != "Bearer" || got.Scope != response.Scope || got.RefreshToken != response.RefreshToken || got.IdToken != response.IdToken || got.IssuedTokenType != response.IssuedTokenType {
					t.Fatal("standard response fields or snapshot ownership were lost")
				}
				deadline := got.GetExpiresAt()
				if scenario == "earlier" {
					if deadline != absolute {
						t.Fatal("earlier absolute deadline was lost")
					}
				} else if deadline < now.Add(time.Hour).Unix() || deadline > time.Now().Add(time.Hour).Unix() {
					t.Fatal("deadline was not bounded by invocation start plus TTL")
				}
				got.AccessToken = "caller-change"
				*got.ExpiresAt = 1
				second, err := cached.GetCredential()
				if err != nil || second.GetAccessToken() != response.AccessToken || second.(*credential.IDaaSTokenResponse).GetExpiresAt() != deadline {
					t.Fatal("caller mutation changed the cached response")
				}
				if response.TokenType != "bEaReR" || !response.ReceivedAt.IsZero() || (response.ExpiresAt != nil && *response.ExpiresAt != absolute) {
					t.Fatal("Core mutated the plugin-owned response")
				}
			})
		}
	}
}

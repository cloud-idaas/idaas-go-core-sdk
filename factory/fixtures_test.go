package factory

import (
	"context"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/plugin"
)

// Explicit in-memory fixtures for tests predating synchronous initialization.
func prepareFactoryTest(t *testing.T) {
	t.Helper()
	t.Setenv("CLOUD_IDAAS_CLIENT_SECRET", "test_secret")
	generatePrivateKeyEnv(t, "CLOUD_IDAAS_PRIVATE_KEY")
	GetInstance().WithHttpClient(&factoryHTTPFixture{})
	registry := plugin.GetInstance()
	fixture := &factoryPluginFixture{}
	existing, err := registry.GetPlugin(fixture.GetName())
	if err == nil {
		if _, ok := existing.(*factoryPluginFixture); !ok {
			t.Fatal("test plugin name is owned by a different fixture")
		}
		return
	}
	if !sdkerrors.HasCode(err, constants.PluginNotFound) {
		t.Fatal(err)
	}
	if err := registry.Register(fixture); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := registry.Unregister(fixture.GetName()); err != nil {
			t.Error(err)
		}
	})
}

type factoryHTTPFixture struct{}

func (c *factoryHTTPFixture) Execute(r *domain.HttpRequest) (*domain.HttpResponse, error) {
	return c.ExecuteContext(context.Background(), r)
}
func (c *factoryHTTPFixture) ExecuteContext(ctx context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &domain.HttpResponse{StatusCode: 200, Body: []byte(`{"access_token":"fixture-token","token_type":"Bearer","expires_in":3600,"issued_token_type":"urn:ietf:params:oauth:token-type:access_token"}`)}, nil
}
func (c *factoryHTTPFixture) Get(u string, h map[string]string) (*domain.HttpResponse, error) {
	return c.Execute(&domain.HttpRequest{URL: u, Headers: h})
}
func (c *factoryHTTPFixture) Post(u string, h map[string]string, b interface{}) (*domain.HttpResponse, error) {
	return c.Execute(&domain.HttpRequest{URL: u, Headers: h, Body: b})
}

type factoryPluginFixture struct{}

func (*factoryPluginFixture) GetName() string { return "testPlugin" }
func (*factoryPluginFixture) GetIDaaSCredential(string) (*credential.IDaaSTokenResponse, error) {
	return &credential.IDaaSTokenResponse{AccessToken: "fixture-token", TokenType: "Bearer", ExpiresIn: 3600}, nil
}
func (p *factoryPluginFixture) GetIDaaSCredentialWithConfig(_ context.Context, s string, _ *config.IDaaSClientConfig) (*credential.IDaaSTokenResponse, error) {
	return p.GetIDaaSCredential(s)
}

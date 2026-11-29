package factory

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/plugin"
)

type delayedJSONPlugin struct{ calls int64 }

func (p *delayedJSONPlugin) GetName() string { return "delayed-json-lifetime" }
func (p *delayedJSONPlugin) GetIDaaSCredential(scope string) (*credential.IDaaSTokenResponse, error) {
	return p.GetIDaaSCredentialWithConfig(context.Background(), scope, nil)
}
func (p *delayedJSONPlugin) GetIDaaSCredentialWithConfig(ctx context.Context, _ string, _ *config.IDaaSClientConfig) (*credential.IDaaSTokenResponse, error) {
	if atomic.AddInt64(&p.calls, 1) == 1 {
		timer := time.NewTimer(2100 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	var result credential.IDaaSTokenResponse
	err := json.Unmarshal([]byte(`{"access_token":"synthetic","token_type":"Bearer","expires_in":2}`), &result)
	return &result, err
}

func TestInitializationRejectsExpiredPluginInvocationAndAllowsRetry(t *testing.T) {
	source := &delayedJSONPlugin{}
	if err := plugin.GetInstance().Register(source); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plugin.GetInstance().Unregister(source.GetName()) })
	f := &IDaaSCredentialProviderFactory{}
	defer f.Reset()
	cfg := validTestConfig()
	cfg.AuthnConfiguration.AuthnMethod = enums.TokenAuthnMethodPlugin
	cfg.AuthnConfiguration.PluginName = source.GetName()
	if err := f.Initialize(cfg); err == nil || f.IsInitialized() {
		t.Fatal("expired invocation made the factory ready")
	}
	if err := f.Initialize(cfg); err != nil || !f.IsInitialized() {
		t.Fatalf("valid retry did not recover: %v", err)
	}
}

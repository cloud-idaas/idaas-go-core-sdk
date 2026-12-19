package factory

import (
	"context"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/implementation"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/implementation/authentication"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
	"github.com/cloud-idaas/idaas-go-core-sdk/util"
)

// The source has its own device deadline; this outer budget also bounds a
// revoked session's interactive reauthorization during an application refresh.
const humanFederationSourceTimeout = 15 * time.Minute

func (f *IDaaSCredentialProviderFactory) humanFederationSource(cfg *config.IDaaSClientConfig,
	client http.HttpClient, baseCtx context.Context, handler util.UserCodeHandler,
) (*authentication.HumanFederatedOidcTokenProvider, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.config != cfg || (!f.initialized && f.initialization == nil) {
		return nil, factoryNotReady()
	}
	if f.humanSource == nil {
		mode, err := cfg.EffectiveFailureMode()
		if err != nil {
			return nil, err
		}
		f.humanSource = authentication.NewHumanFederatedOidcTokenProvider(
			cfg.InstanceId, cfg.AuthnConfiguration.HumanAuthenticateClientId,
			cfg.TokenEndpoint, cfg.DeviceAuthorizationEndpoint,
			effectiveStaleValueBehavior(cfg), authentication.DefaultScope, client,
		).WithBaseContext(baseCtx).WithFailureMode(mode)
		if handler != nil {
			f.humanSource.WithUserCodeHandler(handler)
		}
	}
	return f.humanSource, nil
}

func (f *IDaaSCredentialProviderFactory) createHumanFederatedProvider(cfg *config.IDaaSClientConfig,
	scope string, client http.HttpClient, baseCtx context.Context, handler util.UserCodeHandler,
) (provider.IDaaSCredentialProvider, error) {
	source, err := f.humanFederationSource(cfg, client, baseCtx, handler)
	if err != nil {
		return nil, err
	}
	machine := implementation.NewIDaaSMachineCredentialProviderForScope(cfg, scope, effectiveStaleValueBehavior(cfg), client).
		WithHumanAuthority(&source.Authority).WithCredentialSources(source, nil, humanFederationSourceTimeout).WithLifecycleContext(baseCtx)
	ctx, cancel := context.WithTimeout(baseCtx, implementation.CredentialTimeout(cfg, true, humanFederationSourceTimeout))
	defer cancel()
	if _, err := machine.GetCredentialWithContext(ctx); err != nil {
		_ = machine.Close()
		return nil, err
	}
	return machine, nil
}

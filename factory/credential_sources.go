package factory

import (
	"context"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/implementation"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
	"github.com/cloud-idaas/idaas-go-core-sdk/util"
)

type initializationCall struct {
	done chan struct{}
	err  error
}
type providerCreation struct {
	done   chan struct{}
	result provider.IDaaSCredentialProvider
	err    error
}

// WithOidcTokenProvider selects a source instead of environment/file discovery.
// In HUMAN OIDC federation it replaces the SDK's device authorization source.
// Set it before Initialize; calls during or after initialization are ignored.
// A nil source restores default selection. Reset clears the selection.
func (f *IDaaSCredentialProviderFactory) WithOidcTokenProvider(p provider.OidcTokenProvider) *IDaaSCredentialProviderFactory {
	f.mu.Lock()
	if !f.initialized && f.initialization == nil {
		f.oidcSource = p
	}
	f.mu.Unlock()
	return f
}

// WithPkcs7AttestedDocumentProvider overrides the environment's attestation source.
// Set it before Initialize; calls during or after initialization are ignored.
// A nil source restores default selection. Reset clears the selection.
func (f *IDaaSCredentialProviderFactory) WithPkcs7AttestedDocumentProvider(p provider.Pkcs7AttestedDocumentProvider) *IDaaSCredentialProviderFactory {
	f.mu.Lock()
	if !f.initialized && f.initialization == nil {
		f.pkcs7Source = p
	}
	f.mu.Unlock()
	return f
}

// WithCredentialSourceTimeout bounds custom source/plugin work. Zero selects
// the default; nonzero values must be in [2s, 15m], checked by Initialize.
// Set it before Initialize; calls during or after initialization are ignored.
// Reset clears the override. The selected source must honor its context.
func (f *IDaaSCredentialProviderFactory) WithCredentialSourceTimeout(d time.Duration) *IDaaSCredentialProviderFactory {
	f.mu.Lock()
	if !f.initialized && f.initialization == nil {
		f.sourceTimeout = d
	}
	f.mu.Unlock()
	return f
}
func validateCredentialSourceTimeout(d time.Duration) error {
	if d != 0 && (d < 2*time.Second || d > 15*time.Minute) {
		return errors.NewConfigError(constants.InvalidParameter, "credential source timeout must be in [2s, 15m]", nil)
	}
	return nil
}
func factoryNotReady() error {
	return errors.NewConfigError(constants.IDaaSCredentialProviderFactoryNotInit, "factory is not ready or was reset", nil)
}
func (f *IDaaSCredentialProviderFactory) failInitialization(generation uint64) {
	f.mu.Lock()
	if f.initGeneration != generation {
		f.mu.Unlock()
		return
	}
	cancel, providers := f.baseCancel, f.providers
	ownedHTTPClient, pluginHTTPClient := f.ownedHTTPClient, f.pluginHTTPClient
	humanSource := f.humanSource
	f.humanSource = nil
	metadataOwner := f.metadataOwner
	f.metadataOwner = nil
	if cancel != nil {
		cancel()
	}
	f.initialized, f.httpClient, f.resolvedProxyConfig = false, nil, nil
	f.ownedHTTPClient, f.pluginHTTPClient = nil, nil
	f.pluginHTTPError = nil
	if !implementation.HasLegacyPluginInvocations() {
		f.config = nil
	}
	f.baseCtx, f.baseCancel = nil, nil
	f.providers = make(map[string]provider.IDaaSCredentialProvider)
	f.mu.Unlock()
	_ = metadataOwner.Close()
	if humanSource != nil {
		closeProviderIfCloser(humanSource)
	}
	for _, p := range providers {
		closeProviderIfCloser(p)
	}
	closeFactoryHTTPClients(ownedHTTPClient, pluginHTTPClient)
}

func closeFactoryHTTPClients(owned http.ResourceCloser, pluginClient *http.DefaultHttpClient) {
	if owned != nil {
		owned.CloseIdleConnections()
	}
	if pluginClient != nil && pluginClient != owned {
		pluginClient.CloseIdleConnections()
	}
}

// NewTokenExchangeProvider constructs a standalone exchange provider without
// fetching a machine token or changing the singleton's identity/configuration.
// A nil client creates an owned HTTP client. Call Close when finished; injected
// clients remain owned by the caller.
func NewTokenExchangeProvider(cfg *config.IDaaSClientConfig, client http.HttpClient) (provider.ManagedTokenExchangeProvider, error) {
	return NewTokenExchangeProviderWithProxy(cfg, client, nil)
}

// NewTokenExchangeProviderWithProxy 为独立换证客户端设置代理。
func NewTokenExchangeProviderWithProxy(cfg *config.IDaaSClientConfig, client http.HttpClient, proxy *config.ProxyConfiguration) (provider.ManagedTokenExchangeProvider, error) {
	if cfg == nil {
		return nil, errors.NewConfigError(constants.ClientConfigurationNotFound, "client configuration is nil", nil)
	}
	cfg = cfg.Clone()
	applyConfigDefaults(cfg)
	cfg.TokenEndpoint = util.NormalizeEndpointWithSecurity(cfg.TokenEndpoint, cfg.AllowInsecureEndpoint)
	if err := config.NewConfigValidator().ValidateTokenExchange(cfg); err != nil {
		return nil, err
	}
	owned := client == nil
	if client == nil {
		dhc, err := http.NewDefaultHttpClientWithProxy(cfg.HttpConfiguration, proxy)
		if err != nil {
			return nil, err
		}
		client = dhc
	}
	client, err := http.WithUserAgentConfiguration(client, cfg.HttpConfiguration)
	if err != nil {
		return nil, err
	}
	p := implementation.NewIDaaSMachineTokenExchangeCredentialProvider(cfg, cfg.Scope, client).WithLifecycleContext(context.Background())
	if owned {
		p.OwnHTTPClient()
	}
	return p, nil
}

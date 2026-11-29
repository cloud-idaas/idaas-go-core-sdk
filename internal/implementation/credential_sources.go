package implementation

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

// CredentialTimeout covers every serial source/HTTP operation plus scheduling.
func CredentialTimeout(cfg *config.IDaaSClientConfig, custom bool, sourceTimeout time.Duration) time.Duration {
	h := HTTPBudget(cfg)
	if custom {
		if sourceTimeout == 0 {
			sourceTimeout = h
		}
		return sourceTimeout + h + time.Second
	}
	count := 1
	if cfg != nil && cfg.AuthnConfiguration != nil {
		a := cfg.AuthnConfiguration
		switch a.AuthnMethod {
		case enums.TokenAuthnMethodPlugin:
			if sourceTimeout == 0 {
				sourceTimeout = 3 * h
			}
			return sourceTimeout + time.Second
		case enums.TokenAuthnMethodPkcs7:
			count = 3
		case enums.TokenAuthnMethodOidc:
			if a.ClientDeployEnvironment == enums.ClientDeployEnvironmentGoogleVm || a.ClientDeployEnvironment == enums.ClientDeployEnvironmentAzureVm {
				count = 2
			}
		}
	}
	return time.Duration(count)*h + time.Second
}

func HTTPBudget(cfg *config.IDaaSClientConfig) time.Duration {
	h := config.DefaultHttpConfiguration()
	if cfg != nil && cfg.HttpConfiguration != nil {
		snapshot := *cfg.HttpConfiguration
		snapshot.ApplyDefaults()
		h = &snapshot
	}
	return time.Duration(h.ConnectTimeout+2*h.ReadTimeout) * time.Millisecond
}

// Legacy invocations share a read lease. Publishing another identity requires
// an exclusive lease until every older invocation has actually exited.
type pluginConfigurationGate struct {
	mu             sync.Mutex
	readers        int
	writer         bool
	waitingWriters int
	changed        chan struct{}
}

var legacyPluginGate = pluginConfigurationGate{changed: make(chan struct{})}

func (g *pluginConfigurationGate) signalLocked() { close(g.changed); g.changed = make(chan struct{}) }
func (g *pluginConfigurationGate) acquire(ctx context.Context, write bool) error {
	g.mu.Lock()
	if write {
		g.waitingWriters++
	}
	for {
		if err := ctx.Err(); err != nil {
			if write {
				g.waitingWriters--
				g.signalLocked()
			}
			g.mu.Unlock()
			return err
		}
		if !g.writer && (write && g.readers == 0 || !write && g.waitingWriters == 0) {
			if write {
				g.waitingWriters--
				g.writer = true
			} else {
				g.readers++
			}
			g.mu.Unlock()
			return nil
		}
		changed := g.changed
		g.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
		}
		g.mu.Lock()
	}
}
func (g *pluginConfigurationGate) release(write bool) {
	g.mu.Lock()
	if write {
		g.writer = false
	} else {
		g.readers--
	}
	g.signalLocked()
	g.mu.Unlock()
}
func AcquirePluginConfiguration(ctx context.Context) error {
	return legacyPluginGate.acquire(ctx, true)
}

// HasLegacyPluginInvocations keeps the retiring configuration readable until
// context-unaware code has finished. It never grants readiness to new callers.
func HasLegacyPluginInvocations() bool {
	legacyPluginGate.mu.Lock()
	defer legacyPluginGate.mu.Unlock()
	return legacyPluginGate.readers > 0
}
func ReleasePluginConfiguration()                       { legacyPluginGate.release(true) }
func acquirePluginInvocation(ctx context.Context) error { return legacyPluginGate.acquire(ctx, false) }
func releasePluginInvocation()                          { legacyPluginGate.release(false) }

func fetchCustomAssertion(ctx context.Context, cfg *config.IDaaSClientConfig, oidc provider.OidcTokenProvider, pkcs7 provider.Pkcs7AttestedDocumentProvider, timeout time.Duration) (string, error) {
	sourceCtx, cancel := sourceContext(ctx, cfg, timeout)
	defer cancel()
	var assertion string
	var err error
	if cfg.AuthnConfiguration.AuthnMethod == enums.TokenAuthnMethodOidc {
		assertion, err = oidc.GetOidcTokenWithContext(sourceCtx)
	} else {
		assertion, err = pkcs7.GetAttestedDocumentWithContext(sourceCtx)
	}
	if err == nil {
		err = sourceCtx.Err()
	}
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(assertion) == "" {
		return "", errors.NewCredentialError(constants.InvalidTokenResponse, "credential source returned an empty assertion", nil)
	}
	return assertion, nil
}

func (p *IDaaSMachineCredentialProvider) WithCredentialSources(oidc provider.OidcTokenProvider, pkcs7 provider.Pkcs7AttestedDocumentProvider, timeout time.Duration) *IDaaSMachineCredentialProvider {
	p.oidcSource, p.pkcs7Source, p.sourceTimeout = oidc, pkcs7, timeout
	p.supplier.WithAsyncRefreshTimeout(CredentialTimeout(p.config, p.hasCustomSource(), timeout))
	return p
}
func (p *IDaaSMachineCredentialProvider) hasCustomSource() bool {
	return p.config.AuthnConfiguration.AuthnMethod == enums.TokenAuthnMethodOidc && p.oidcSource != nil || p.config.AuthnConfiguration.AuthnMethod == enums.TokenAuthnMethodPkcs7 && p.pkcs7Source != nil
}
func sourceContext(ctx context.Context, cfg *config.IDaaSClientConfig, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout == 0 {
		timeout = HTTPBudget(cfg)
	}
	return context.WithTimeout(ctx, timeout)
}

func (p *IDaaSMachineCredentialProvider) WithLifecycleContext(ctx context.Context) *IDaaSMachineCredentialProvider {
	if ctx == nil {
		ctx = context.Background()
	}
	base, cancel := context.WithCancel(ctx)
	p.cancel = cancel
	p.WithBaseContext(base)
	return p
}
func (p *IDaaSMachineCredentialProvider) Close() error {
	if p.cancel != nil {
		p.cancel()
	}
	p.Invalidate()
	return p.AbstractRefreshedCredentialProvider.Close()
}

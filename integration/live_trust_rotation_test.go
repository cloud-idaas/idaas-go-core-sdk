//go:build integration

package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/implementation"
)

// Diagnostic collection is separate from the real rotation acceptance test.
// Only fixed flags and a validated request ID leave this process.
func TestLiveTrustRotationDiagnostics(t *testing.T) {
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_TRUST_DIAGNOSTIC") != "on" {
		t.Skip("explicit diagnostic probe required")
	}
	cfg, err := config.NewConfigReader().LoadFromFile(filepath.Join(os.Getenv("IDAAS_IT_TRUST_CONTROL_DIR"), "config-a.json"))
	if err != nil {
		t.Fatal("diagnostic configuration unavailable")
	}
	client := newHttpClientFromConfig(cfg)
	if closer, ok := client.(interface{ CloseIdleConnections() }); ok {
		defer closer.CloseIdleConnections()
	}
	p := implementation.NewIDaaSMachineCredentialProvider(cfg, enums.StaleValueBehaviorRefresh, client)
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err = p.GetCredentialWithContext(ctx)
	var oauth *sdkerrors.OAuth2Error
	if errors.As(err, &oauth) {
		code := "other"
		for _, known := range []string{"invalid_request", "invalid_client", "invalid_client_credential", "invalid_grant", "unauthorized_client", "invalid_scope", "invalid_client_x509", "invalid_client_x509_chain", "invalid_client_assertion"} {
			if oauth.OAuthCode == known {
				code = known
			}
		}
		t.Logf("TRUST_DIAGNOSTIC oauth_code=%s http_status=%d", code, oauth.HTTPStatus)
		for _, flag := range []string{"certificate", "chain", "trust", "signature", "expired", "subject", "audience", "kid", "federated", "intermediate", "root", "empty", "key usage", "basic constraints", "critical", "path length", "no suitable", "authority", "not valid"} {
			if strings.Contains(strings.ToLower(oauth.OAuthDescription), flag) {
				t.Logf("TRUST_DIAGNOSTIC description_flag=%s", flag)
			}
		}
		if id := oauth.RequestId(); regexp.MustCompile(`^(req(pre|daily|zdaily)?_[a-z0-9]{10,100}|[A-F0-9-]{36})$`).MatchString(id) {
			t.Logf("TRUST_DIAGNOSTIC request_id=%s", id)
		}
	} else {
		t.Logf("TRUST_DIAGNOSTIC oauth_error=false success=%t", err == nil)
	}
}

// A separate management driver changes only a newly created dedicated trust
// source. Certificate configuration is immutable: switching the client leaf
// explicitly recreates the factory; the new provider then survives retirement
// of the old trust anchor and a complete natural token lifetime.
func TestLiveTrustRotationAndRetirement(t *testing.T) {
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_TRUST_ROTATION") != "on" {
		t.Skip("requires a dedicated real trust source and management coordinator")
	}
	dir := os.Getenv("IDAAS_IT_TRUST_CONTROL_DIR")
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatal("protected trust rotation control directory is required")
	}
	load := func(name string) *config.IDaaSClientConfig {
		cfg, e := config.NewConfigReader().LoadFromFile(filepath.Join(dir, name))
		if e != nil || cfg.FailureMode != enums.FailureModeStrict {
			t.Fatal("valid dedicated STRICT rotation configuration is required")
		}
		return cfg
	}
	a, b := load("config-a.json"), load("config-b.json")
	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Minute)
	defer cancel()
	signal := func(name string) {
		if os.WriteFile(filepath.Join(dir, name), []byte("ready"), 0o600) != nil {
			t.Fatal("could not signal the management coordinator")
		}
	}
	wait := func(name string) {
		deadline := time.NewTimer(3 * time.Minute)
		defer deadline.Stop()
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			if _, e := os.Stat(filepath.Join(dir, name)); e == nil {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatal("trust rotation context expired")
			case <-deadline.C:
				t.Fatal("management coordination deadline exceeded")
			case <-tick.C:
			}
		}
	}
	initFactory := func(cfg *config.IDaaSClientConfig) {
		deadline := time.Now().Add(2 * time.Minute)
		for {
			e := factory.InitWithConfig(cfg)
			if e == nil {
				return
			}
			var oauth *sdkerrors.OAuth2Error
			if !errors.As(e, &oauth) || oauth.HTTPStatus < 400 || oauth.HTTPStatus >= 500 || time.Now().After(deadline) {
				t.Fatal("real trust did not become usable; raw error withheld")
			}
			select {
			case <-ctx.Done():
				t.Fatal("trust initialization context expired")
			case <-time.After(2 * time.Second):
			}
		}
	}
	factory.Reset()
	t.Cleanup(factory.Reset)
	initFactory(a)
	t.Log("TRUST_STAGE=old_material_authenticated")
	signal("initial.ready")
	wait("overlap.ready")
	factory.Reset()
	observer := &liveRequestObserver{HttpClient: newHttpClientFromConfig(b), validUA: true}
	factory.GetInstance().WithHttpClient(observer) //nolint:staticcheck // Public transport injection is exposed on the instance.
	initFactory(b)
	p, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal("new-material factory provider unavailable")
	}
	first, err := p.GetCredentialWithContext(ctx)
	initial, ok := first.(*credential.IDaaSTokenResponse)
	if err != nil || !ok || time.Until(initial.ExpirationTime()) < time.Minute || time.Until(initial.ExpirationTime()) > 10*time.Minute {
		t.Fatal("initial new-material lifetime is outside the natural test budget")
	}
	probeOld := func() error {
		client := newHttpClientFromConfig(a)
		if closer, exists := client.(interface{ CloseIdleConnections() }); exists {
			defer closer.CloseIdleConnections()
		}
		old := implementation.NewIDaaSMachineCredentialProvider(a, enums.StaleValueBehaviorRefresh, client)
		defer old.Close()
		value, e := old.GetCredentialWithContext(ctx)
		if e != nil && value != nil {
			t.Fatal("old-material rejection exposed a credential")
		}
		if e == nil && (value == nil || value.GetAccessToken() == "") {
			t.Fatal("old-material probe succeeded without a credential")
		}
		return e
	}
	if probeOld() != nil {
		t.Fatal("overlap did not preserve old-material authentication")
	}
	t.Logf("TRUST_STAGE=both_materials_accepted remaining_seconds=%d", int(time.Until(initial.ExpirationTime()).Seconds()))
	signal("new.ready")
	wait("retired.ready")
	retiredAt := time.Now()
	oldRejected, rotated := false, false
	nextProbe := retiredAt
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if !oldRejected && !time.Now().Before(nextProbe) {
			e := probeOld()
			if e != nil {
				var oauth *sdkerrors.OAuth2Error
				if !errors.As(e, &oauth) || oauth.HTTPStatus < 400 || oauth.HTTPStatus >= 500 {
					t.Fatal("retired material did not receive a real OAuth rejection")
				}
				oldRejected = true
				t.Logf("TRUST_STAGE=old_material_rejected elapsed_seconds=%d", int(time.Since(retiredAt).Seconds()))
			}
			nextProbe = time.Now().Add(5 * time.Second)
		}
		value, e := p.GetCredentialWithContext(ctx)
		current, valid := value.(*credential.IDaaSTokenResponse)
		if e != nil || !valid || !time.Now().Before(current.ExpirationTime()) || !grantedScopeMatches(b.Scope, current.GetScope()) {
			t.Fatal("new-material provider failed during trust retirement")
		}
		if !rotated && current.GetAccessToken() != initial.GetAccessToken() && time.Now().Before(initial.ExpirationTime()) {
			rotated = true
			t.Log("TRUST_STAGE=new_material_naturally_refreshed")
		}
		if !time.Now().Before(initial.ExpirationTime().Add(2 * time.Second)) {
			observer.mu.Lock()
			requests := observer.requests
			observer.mu.Unlock()
			if !oldRejected || !rotated || requests < 2 {
				t.Fatal("trust retirement and natural renewal were not both observed")
			}
			t.Logf("TRUST_STAGE=crossed_initial_expiry requests=%d", requests)
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("trust rotation exceeded its context deadline")
		case <-tick.C:
		}
	}
}

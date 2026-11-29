//go:build integration

package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

// The external integration driver registers a new dedicated public key, disables
// only the old dedicated test key, and atomically replaces a protected key file.
// Markers carry no tokens or private key material. Cache invalidation forces
// reauthentication without replacing the initialized factory or provider.
func TestLiveRSAKeyFileRotation(t *testing.T) {
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_RSA_ROTATION") != "on" {
		t.Skip("requires a coordinated management driver and dedicated test keys")
	}
	dir := os.Getenv("IDAAS_ROTATION_CONTROL_DIR")
	if dir == "" {
		t.Fatal("rotation control directory is required")
	}
	cfg := loadConfig(t, "private_key_jwt")
	ensureCredentials(t, cfg)
	t.Setenv(cfg.AuthnConfiguration.PrivateKeyEnvVarName, filepath.Join(dir, "active-rsa.key.pem"))
	factory.Reset()
	t.Cleanup(factory.Reset)
	if err := factory.InitWithConfig(cfg); err != nil {
		t.Fatal("old key warmup failed; raw error withheld")
	}
	p, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal("warm provider unavailable")
	}
	initial, err := p.GetCredential()
	if err != nil || initial == nil {
		t.Fatal("old key did not authenticate")
	}
	signal := func(name string) {
		t.Helper()
		if os.WriteFile(filepath.Join(dir, name+".ready"), []byte("ready\n"), 0o600) != nil {
			t.Fatal("could not signal rotation stage")
		}
	}
	wait := func(name string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			if _, e := os.Stat(filepath.Join(dir, name+".ready")); e == nil {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatal("management rotation stage timed out")
			case <-tick.C:
			}
		}
	}
	signal("initial")
	t.Log("CHECKPOINT=old_key_authenticated")
	wait("disabled")
	invalidator, ok := p.(interface{ Invalidate() })
	if !ok {
		t.Fatal("provider does not expose invalidation")
	}
	invalidator.Invalidate()
	got, err := p.GetCredential()
	var oauth *sdkerrors.OAuth2Error
	if got != nil || err == nil || !errors.As(err, &oauth) || oauth.HTTPStatus < 400 || oauth.HTTPStatus >= 500 {
		if err == nil && got != nil {
			t.Log("CHECKPOINT=disabled_key_still_accepted")
		} else if !errors.As(err, &oauth) {
			t.Log("CHECKPOINT=rejection_not_oauth")
		}
		t.Error("disabled old key did not receive a real OAuth rejection")
	}
	signal("old-checked")
	if err != nil && got == nil && errors.As(err, &oauth) {
		t.Log("CHECKPOINT=disabled_old_key_rejected")
	}
	wait("swapped")
	invalidator.Invalidate()
	got, err = p.GetCredential()
	if err != nil || got == nil || got.GetAccessToken() == initial.GetAccessToken() {
		t.Fatal("same provider failed to authenticate with rotated key file")
	}
	response, ok := got.(*credential.IDaaSTokenResponse)
	if !ok || !time.Now().Before(response.ExpirationTime()) {
		t.Fatal("rotated response was not a valid standard token")
	}
	again, err := factory.GetIDaaSCredentialProvider()
	if err != nil || again != p {
		t.Fatal("factory replaced the provider during key rotation")
	}
	cached, err := p.GetCredential()
	if err != nil || cached == nil || cached.GetAccessToken() != got.GetAccessToken() {
		t.Fatal("newly authenticated token was not cached")
	}
	t.Log("CHECKPOINT=new_key_authenticated_same_provider")
	signal("complete")
}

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
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

// This measures propagation, rather than replacing the immediate-rejection
// assertion in TestLiveRSAKeyFileRotation. The management driver must restore
// only the dedicated test key in a finally block, including after test failure.
func TestLiveRSAKeyDisablePropagation(t *testing.T) {
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_RSA_PROPAGATION") != "on" {
		t.Skip("requires a dedicated-key management driver")
	}
	dir := os.Getenv("IDAAS_ROTATION_CONTROL_DIR")
	if dir == "" {
		t.Fatal("dedicated control directory is required")
	}
	cfg := loadConfig(t, "private_key_jwt")
	cfg.FailureMode, cfg.StaleValueBehavior = enums.FailureModeStrict, ""
	t.Setenv(cfg.AuthnConfiguration.PrivateKeyEnvVarName, filepath.Join(dir, "active-rsa.key.pem"))
	ensureCredentials(t, cfg)
	factory.Reset()
	t.Cleanup(factory.Reset)
	client := &liveFaultClient{HttpClient: newHttpClientFromConfig(cfg)}
	factory.GetInstance().WithHttpClient(client) //nolint:staticcheck // Public transport injection is exposed on the instance.
	if factory.InitWithConfig(cfg) != nil {
		t.Fatal("dedicated old key warmup failed; raw error withheld")
	}
	p, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal("warm provider unavailable")
	}
	initial, err := p.GetCredential()
	if err != nil || initial == nil {
		t.Fatal("old key credential unavailable")
	}
	signal := func(name string) {
		t.Helper()
		if os.WriteFile(filepath.Join(dir, name+".ready"), []byte("ready\n"), 0o600) != nil {
			t.Fatal("could not signal test stage")
		}
	}
	wait := func(name string) {
		t.Helper()
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			if _, e := os.Stat(filepath.Join(dir, name+".ready")); e == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("management stage timed out")
	}
	invalidator, ok := p.(interface{ Invalidate() })
	if !ok {
		t.Fatal("provider cannot invalidate its cache")
	}
	signal("initial")
	wait("disabled")
	start := time.Now()
	lastAccepted := time.Duration(-1)
	rejected := false
	for time.Since(start) < 8*time.Minute {
		invalidator.Invalidate()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		value, e := p.GetCredentialWithContext(ctx)
		cancel()
		if e == nil && value != nil {
			lastAccepted = time.Since(start)
			if client.count() == 2 {
				t.Log("KEY_STAGE=disabled_key_initially_accepted")
			}
		} else {
			var oauth *sdkerrors.OAuth2Error
			if value != nil || !errors.As(e, &oauth) || oauth.HTTPStatus < 400 || oauth.HTTPStatus >= 500 {
				t.Fatal("old key failed for a reason other than real OAuth rejection")
			}
			rejected = true
			t.Logf("KEY_STAGE=disabled_key_rejected elapsed_seconds=%d last_accepted_seconds=%d requests=%d", int(time.Since(start).Seconds()), int(lastAccepted.Seconds()), client.count())
			break
		}
		time.Sleep(5 * time.Second)
	}
	if !rejected {
		t.Logf("KEY_STAGE=still_accepted_at_observation_limit elapsed_seconds=%d requests=%d", int(time.Since(start).Seconds()), client.count())
		t.Error("disabled dedicated key remained accepted throughout the observation window")
	}
	signal("old-checked")
	wait("swapped")
	invalidator.Invalidate()
	value, err := p.GetCredential()
	response, valid := value.(*credential.IDaaSTokenResponse)
	if err != nil || !valid || value.GetAccessToken() == initial.GetAccessToken() || !time.Now().Before(response.ExpirationTime()) {
		t.Fatal("same provider did not authenticate the replacement key")
	}
	again, err := factory.GetIDaaSCredentialProvider()
	if err != nil || again != p {
		t.Fatal("key rotation replaced the initialized provider")
	}
	t.Log("KEY_STAGE=new_file_authenticated_same_provider")
	signal("complete")
}

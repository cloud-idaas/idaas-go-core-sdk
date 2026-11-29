//go:build integration && localk8s

package integration

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

// This checks the documented static-JWKS boundary, not immediate Kubernetes
// revocation. An external coordinator verifies TokenReview before/after deleting
// only dedicated test objects. It never changes the assertion file or SDK clock.
func TestLiveKubernetesBoundObjectRevocationBoundary(t *testing.T) {
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_K8S_REVOCATION") != "on" {
		t.Skip("requires dedicated Kubernetes objects and real IDaaS static trust")
	}
	dir := os.Getenv("IDAAS_IT_K8S_REVOCATION_DIR")
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatal("protected revocation coordination directory required")
	}
	for _, mode := range []string{"pod", "service-account"} {
		t.Run(mode, func(t *testing.T) {
			cfg, e := config.NewConfigReader().LoadFromFile(filepath.Join(dir, mode+".json"))
			if e != nil || cfg.AuthnConfiguration == nil || cfg.FailureMode != enums.FailureModeStrict || cfg.AuthnConfiguration.ClientDeployEnvironment != enums.ClientDeployEnvironmentKubernetes {
				t.Fatal("dedicated strict Kubernetes configuration required")
			}
			// The shared observer checks real endpoint, complete form and source hash.
			o, e := initLiveKubernetes(t, cfg)
			if e != nil {
				t.Fatal("initial real IDaaS authentication failed; raw diagnostics withheld")
			}
			p := requireLiveKubernetesProvider(t)
			first := liveKubernetesCredential(t, p, cfg.Scope)
			requests, accepted, initialHash := o.snapshot()
			if requests != 1 || accepted != 1 {
				t.Fatal("initial authentication did not make exactly one real request")
			}
			t.Log("K8S_REVOKE_STAGE=" + mode + "_initial_authenticated")
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			ticker := time.NewTicker(200 * time.Millisecond)
			defer ticker.Stop()
			for {
				if _, e = os.Stat(filepath.Join(dir, mode+".review-rejected")); e == nil {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("coordinator did not confirm real TokenReview rejection")
				case <-ticker.C:
				}
			}
			invalidator, ok := p.(interface{ Invalidate() })
			if !ok {
				t.Fatal("provider cannot invalidate its cached credential")
			}
			invalidator.Invalidate()
			second := liveKubernetesCredential(t, p, cfg.Scope)
			requests, accepted, finalHash := o.snapshot()
			if requests != 2 || accepted != 2 || finalHash != initialHash || first.GetAccessToken() == second.GetAccessToken() {
				t.Fatal("static verification did not reauthenticate the unchanged still-valid assertion")
			}
			t.Log("K8S_REVOKE_STAGE=" + mode + "_static_idaas_reauthentication_accepted")
			factory.Reset()
		})
	}
}

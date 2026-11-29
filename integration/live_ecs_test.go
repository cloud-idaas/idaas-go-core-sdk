//go:build integration

package integration

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

func liveECSConfig(t *testing.T) *config.IDaaSClientConfig {
	t.Helper()
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_ECS") != "on" {
		t.Skip("requires an authorized real ECS runtime and dedicated instance binding")
	}
	cfg := loadConfig(t, "pkcs7")
	if cfg.AuthnConfiguration.AuthnMethod != enums.TokenAuthnMethodPkcs7 || cfg.AuthnConfiguration.ClientDeployEnvironment != enums.ClientDeployEnvironmentAlibabaCloudEcs {
		t.Fatal("dedicated ECS PKCS7 configuration is required")
	}
	if !imdsReachable() {
		t.Fatal("real ECS IMDSv2 endpoint is unavailable")
	}
	return cfg
}

func TestLiveECSRealMetadataAuthentication(t *testing.T) {
	cfg := liveECSConfig(t)
	factory.Reset()
	t.Cleanup(factory.Reset)
	observer := &liveRequestObserver{HttpClient: newHttpClientFromConfig(cfg), validUA: true}
	factory.GetInstance().WithHttpClient(observer) //nolint:staticcheck // Public transport injection is exposed on the instance.
	if err := factory.InitWithConfig(cfg); err != nil {
		var oauth *sdkerrors.OAuth2Error
		if errors.As(err, &oauth) {
			t.Logf("ECS_STAGE=oauth_rejected http_status=%d", oauth.HTTPStatus)
		}
		t.Fatal("real ECS identity did not authenticate; raw error withheld")
	}
	p, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal("initialized ECS provider unavailable")
	}
	first, err := p.GetCredential()
	response, valid := first.(*credential.IDaaSTokenResponse)
	if err != nil || !valid || !time.Now().Before(response.ExpirationTime()) || !grantedScopeMatches(cfg.Scope, first.GetScope()) {
		t.Fatal("ECS authentication did not yield a valid authorized token")
	}
	t.Logf("ECS_STAGE=real_instance_authenticated expires_in=%d", first.GetExpiresIn())
	observer.mu.Lock()
	requests := observer.requests
	observer.mu.Unlock()
	second, err := p.GetCredential()
	observer.mu.Lock()
	currentRequests := observer.requests
	observer.mu.Unlock()
	if err != nil || second.GetAccessToken() != first.GetAccessToken() || currentRequests != requests {
		t.Fatal("ECS credential was not reused from cache")
	}
	t.Log("ECS_STAGE=cached_token_reused")
	invalidator, ok := p.(interface{ Invalidate() })
	if !ok {
		t.Fatal("ECS provider cannot invalidate its cached credential")
	}
	invalidator.Invalidate()
	third, err := p.GetCredential()
	response, valid = third.(*credential.IDaaSTokenResponse)
	if err != nil || !valid || !time.Now().Before(response.ExpirationTime()) || third.GetAccessToken() == first.GetAccessToken() {
		t.Fatal("same provider did not reauthenticate the current ECS identity")
	}
	t.Log("ECS_STAGE=real_instance_reauthenticated_same_provider")
}

func TestLiveECSWrongAudienceRejected(t *testing.T) {
	cfg := liveECSConfig(t)
	if cfg.InstanceId == "" {
		t.Fatal("instance audience is required")
	}
	suffix := "a"
	if cfg.InstanceId[len(cfg.InstanceId)-1:] == suffix {
		suffix = "b"
	}
	cfg.InstanceId = cfg.InstanceId[:len(cfg.InstanceId)-1] + suffix
	factory.Reset()
	t.Cleanup(factory.Reset)
	err := factory.InitWithConfig(cfg)
	var oauth *sdkerrors.OAuth2Error
	if !errors.As(err, &oauth) || oauth.HTTPStatus < 400 || oauth.HTTPStatus >= 500 {
		t.Fatal("real backend did not reject ECS proof with a mismatched instance audience")
	}
	t.Log("ECS_STAGE=real_backend_rejected_wrong_instance_audience")
}

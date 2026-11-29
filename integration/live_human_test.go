//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/implementation/authentication"
	"github.com/cloud-idaas/idaas-go-core-sdk/oauth2"
)

type humanGrantObserver struct {
	sdkhttp.HttpClient
	invalidRefreshes int32
	deviceRequests   int32
	deviceEndpoint   string
	validRefreshes   int32
}

func (c *humanGrantObserver) Execute(r *domain.HttpRequest) (*domain.HttpResponse, error) {
	return c.ExecuteContext(context.Background(), r)
}
func (c *humanGrantObserver) ExecuteContext(ctx context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
	if r.URL == c.deviceEndpoint {
		atomic.AddInt32(&c.deviceRequests, 1)
	}
	response, err := c.HttpClient.ExecuteContext(ctx, r)
	body, _ := r.Body.(string)
	form, _ := url.ParseQuery(body)
	if response != nil && response.IsSuccess() && form.Get("grant_type") == "refresh_token" {
		atomic.AddInt32(&c.validRefreshes, 1)
	}
	if response != nil && response.StatusCode == 400 {
		var payload struct {
			Error string `json:"error"`
		}
		if form.Get("grant_type") == "refresh_token" && json.Unmarshal(response.Body, &payload) == nil && payload.Error == "invalid_grant" {
			atomic.AddInt32(&c.invalidRefreshes, 1)
		}
	}
	return response, err
}
func (c *humanGrantObserver) CloseIdleConnections() {
	if closer, ok := c.HttpClient.(sdkhttp.ResourceCloser); ok {
		closer.CloseIdleConnections()
	}
}

func TestLiveHumanDeviceAuthorizationAndRefresh(t *testing.T) {
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_LIVE_HUMAN") != "on" {
		t.Skip("requires a public device-flow application and interactive user approval")
	}
	dir := os.Getenv("IDAAS_IT_HUMAN_CONTROL_DIR")
	if dir == "" {
		t.Fatal("protected interactive control directory is required")
	}
	cfg := loadConfig(t, "client_secret_basic")
	endpoint := cfg.IssuerEndpoint + "/device/code"
	cacheFile := filepath.Join(dir, "human-cache.json")
	t.Setenv(constants.EnvHumanCredentialCachePathKey, cacheFile)
	client := newHttpClientFromConfig(cfg)
	observer := &humanGrantObserver{HttpClient: client, deviceEndpoint: endpoint}
	client = observer
	defer observer.CloseIdleConnections()
	expectFallback := os.Getenv("IDAAS_IT_EXPECT_INVALID_GRANT_FALLBACK") == "on"
	newHuman := func() *authentication.HumanFederatedOidcTokenProvider {
		return authentication.NewHumanFederatedOidcTokenProvider(cfg.InstanceId, cfg.ClientId, cfg.TokenEndpoint, endpoint, enums.StaleValueBehaviorRefresh, "", client)
	}
	p := newHuman()
	defer p.Close()
	p.WithUserCodeHandler(func(uri, code string) {
		if expectFallback && atomic.LoadInt32(&observer.invalidRefreshes) != 1 {
			t.Error("device authorization started without the expected real invalid_grant response")
		}
		u, e := url.Parse(uri)
		expected, _ := url.Parse(cfg.IssuerEndpoint)
		if e != nil || u.Scheme != "https" || u.Host != expected.Host {
			t.Error("unexpected verification URI origin")
			return
		}
		data, e := json.Marshal(map[string]string{"verificationURI": uri, "userCode": code})
		if e != nil || os.WriteFile(filepath.Join(dir, "interactive-prompt.json"), data, 0o600) != nil {
			t.Error("could not deliver the interactive prompt to the protected UI channel")
		}
		t.Log("HUMAN_STAGE=authorization_prompt_ready")
	})
	natural := os.Getenv("IDAAS_IT_HUMAN_NATURAL") == "on"
	budget := 210 * time.Second
	if natural {
		budget = 12 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	value, err := p.GetCredentialWithContext(ctx)
	if err != nil {
		var oauth *sdkerrors.OAuth2Error
		if errors.As(err, &oauth) {
			t.Logf("HUMAN_FAILURE=oauth code=%s http_status=%d", oauth.OAuthCode, oauth.HTTPStatus)
		}
		t.Fatal("real human authorization did not complete; raw error withheld")
	}
	first, ok := value.(*credential.IDaaSTokenResponse)
	if !ok || first.GetAccessToken() == "" || !time.Now().Before(first.ExpirationTime()) {
		t.Fatal("real device authorization did not return a valid token")
	}
	t.Log("HUMAN_STAGE=real_device_authorization_completed")
	if expectFallback {
		if atomic.LoadInt32(&observer.invalidRefreshes) != 1 || atomic.LoadInt32(&observer.deviceRequests) != 1 {
			t.Fatal("real refresh rejection and device fallback sequence was not observed")
		}
		t.Log("HUMAN_STAGE=real_invalid_grant_fallback_verified")
	}
	info, err := os.Stat(cacheFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("human cache was not persisted with mode 0600")
	}
	q := newHuman()
	defer q.Close()
	q.WithUserCodeHandler(func(string, string) { t.Error("fresh provider unexpectedly requested user interaction") })
	cached, err := q.GetCredentialWithContext(ctx)
	if err != nil || cached.GetAccessToken() != first.GetAccessToken() {
		t.Fatal("fresh provider could not reuse the bound disk cache")
	}
	t.Log("HUMAN_STAGE=fresh_provider_disk_cache_reused")
	refreshInput := first
	if natural {
		_ = q.Close()
		refreshInput = verifyLiveHumanNaturalRefresh(t, ctx, p, observer, cacheFile, first)
		fresh := newHuman()
		defer fresh.Close()
		fresh.WithUserCodeHandler(func(string, string) { t.Error("updated disk cache unexpectedly required another authorization") })
		value, e := fresh.GetCredentialWithContext(ctx)
		if e != nil || value.GetAccessToken() != refreshInput.GetAccessToken() {
			t.Fatal("fresh provider did not reuse the naturally renewed disk credential")
		}
		t.Log("HUMAN_STAGE=naturally_updated_disk_cache_reused")
	}
	t.Run("refresh-token", func(t *testing.T) {
		if refreshInput.GetRefreshToken() == "" {
			t.Skip("real server did not issue a refresh token")
		}
		refreshed, e := oauth2.NewOAuth2TokenUtil(client).RefreshTokenWithContext(ctx, cfg.TokenEndpoint, cfg.ClientId, refreshInput.GetRefreshToken())
		if e != nil {
			var oauth *sdkerrors.OAuth2Error
			if errors.As(e, &oauth) {
				t.Logf("HUMAN_FAILURE=oauth code=%s http_status=%d", oauth.OAuthCode, oauth.HTTPStatus)
			}
			t.Fatal("real refresh-token grant failed; raw error withheld")
		}
		if refreshed == nil || refreshed.GetAccessToken() == "" || !time.Now().Before(refreshed.ExpirationTime()) {
			t.Fatal("refresh grant did not produce a valid token")
		}
		t.Log("HUMAN_STAGE=real_refresh_token_renewed")
	})
}

func verifyLiveHumanNaturalRefresh(t *testing.T, ctx context.Context, p *authentication.HumanFederatedOidcTokenProvider, observer *humanGrantObserver, cacheFile string, first *credential.IDaaSTokenResponse) *credential.IDaaSTokenResponse {
	t.Helper()
	expiry := first.ExpirationTime()
	if ttl := time.Until(expiry); ttl < time.Minute || ttl > 10*time.Minute {
		t.Fatal("human natural lifetime is outside this test budget")
	}
	t.Logf("HUMAN_STAGE=natural_initial remaining_seconds=%d", int(time.Until(expiry).Seconds()))
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	current := first
	rotatedBeforeExpiry := false
	for time.Now().Before(expiry.Add(2 * time.Second)) {
		select {
		case <-ctx.Done():
			t.Fatal("natural human renewal exceeded its deadline")
		case <-tick.C:
		}
		value, err := p.GetCredentialWithContext(ctx)
		response, valid := value.(*credential.IDaaSTokenResponse)
		if err != nil || !valid || !time.Now().Before(response.ExpirationTime()) {
			t.Fatal("natural human renewal delivered an error or expired credential")
		}
		current = response
		if !rotatedBeforeExpiry && value.GetAccessToken() != first.GetAccessToken() && time.Now().Before(expiry) {
			rotatedBeforeExpiry = true
			t.Log("HUMAN_STAGE=same_provider_naturally_renewed_before_expiry")
		}
	}
	if !rotatedBeforeExpiry || atomic.LoadInt32(&observer.validRefreshes) == 0 || atomic.LoadInt32(&observer.deviceRequests) != 1 {
		t.Fatal("natural renewal did not use refresh_token on the same authorized provider")
	}
	data, err := os.ReadFile(cacheFile)
	var saved struct {
		Token *credential.IDaaSTokenResponse `json:"token"`
	}
	if err != nil || json.Unmarshal(data, &saved) != nil || saved.Token == nil || saved.Token.GetAccessToken() != current.GetAccessToken() {
		t.Fatal("natural renewal did not persist the current disk credential")
	}
	t.Log("HUMAN_STAGE=crossed_initial_human_token_expiry")
	return current
}

func TestLiveHumanInvalidGrantFallback(t *testing.T) {
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_EXPECT_INVALID_GRANT_FALLBACK") != "on" {
		t.Skip("requires a naturally expired access token and a confirmed invalid prior refresh token")
	}
	source := os.Getenv("IDAAS_IT_HUMAN_REPLAY_SOURCE")
	dir := os.Getenv("IDAAS_IT_HUMAN_CONTROL_DIR")
	info, err := os.Stat(source)
	if err != nil || info.Mode().Perm() != 0o600 || dir == "" {
		t.Fatal("protected prior authorization fixture is required")
	}
	data, err := os.ReadFile(source)
	var saved struct {
		InstanceID    string                         `json:"instance_id"`
		ClientID      string                         `json:"client_id"`
		TokenEndpoint string                         `json:"token_endpoint"`
		Token         *credential.IDaaSTokenResponse `json:"token"`
	}
	cfg := loadConfig(t, "client_secret_basic")
	if err != nil || json.Unmarshal(data, &saved) != nil || saved.Token == nil || saved.InstanceID != cfg.InstanceId || saved.ClientID != cfg.ClientId || saved.TokenEndpoint != cfg.TokenEndpoint || time.Now().Before(saved.Token.ExpirationTime()) {
		t.Fatal("prior authorization is not a naturally expired matching fixture")
	}
	client := newHttpClientFromConfig(cfg)
	if closer, ok := client.(sdkhttp.ResourceCloser); ok {
		defer closer.CloseIdleConnections()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err = oauth2.NewOAuth2TokenUtil(client).RefreshTokenWithContext(ctx, cfg.TokenEndpoint, cfg.ClientId, saved.Token.GetRefreshToken())
	var oauth *sdkerrors.OAuth2Error
	if !errors.As(err, &oauth) || oauth.HTTPStatus != 400 || oauth.OAuthCode != "invalid_grant" {
		t.Fatal("prior refresh token is not confirmed invalid_grant; do not change the fallback expectation")
	}
	t.Log("HUMAN_STAGE=prior_refresh_invalid_grant_confirmed")
	cacheFile := filepath.Join(dir, "human-cache.json")
	if _, e := os.Stat(cacheFile); !os.IsNotExist(e) || os.WriteFile(cacheFile, data, 0o600) != nil {
		t.Fatal("could not create an isolated unmodified prior-cache copy")
	}
	TestLiveHumanDeviceAuthorizationAndRefresh(t)
}

// Establish the real backend response before asserting invalid_grant fallback.
// This sends only a synthetic invalid refresh value, not a user's credential.
func TestLiveHumanInvalidRefreshResponse(t *testing.T) {
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_LIVE_HUMAN") != "on" {
		t.Skip("explicit real public-client refresh probe required")
	}
	cfg := loadConfig(t, "client_secret_basic")
	client := newHttpClientFromConfig(cfg)
	defer func() {
		if closer, ok := client.(interface{ CloseIdleConnections() }); ok {
			closer.CloseIdleConnections()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	value, err := oauth2.NewOAuth2TokenUtil(client).RefreshTokenWithContext(ctx, cfg.TokenEndpoint, cfg.ClientId, "sdk-synthetic-invalid-refresh-probe")
	var oauth *sdkerrors.OAuth2Error
	if value != nil || !errors.As(err, &oauth) || oauth.HTTPStatus < 400 || oauth.HTTPStatus >= 500 {
		t.Fatal("invalid refresh probe did not receive real OAuth rejection")
	}
	classification := "other"
	for _, code := range []string{"invalid_grant", "invalid_request", "invalid_client", "invalid_client_credential", "unauthorized_client"} {
		if oauth.OAuthCode == code {
			classification = code
		}
	}
	t.Logf("HUMAN_PROBE=invalid_refresh code=%s http_status=%d", classification, oauth.HTTPStatus)
}

func TestLiveHumanPriorRefreshReplay(t *testing.T) {
	skipIfIntegrationDisabled(t)
	path := os.Getenv("IDAAS_IT_HUMAN_REPLAY_SOURCE")
	if os.Getenv("IDAAS_IT_LIVE_HUMAN") != "on" || path == "" {
		t.Skip("requires the protected cache from this test authorization")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("protected human cache unavailable")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("human replay fixture unavailable")
	}
	var saved struct {
		InstanceID    string                         `json:"instance_id"`
		ClientID      string                         `json:"client_id"`
		TokenEndpoint string                         `json:"token_endpoint"`
		Token         *credential.IDaaSTokenResponse `json:"token"`
	}
	cfg := loadConfig(t, "client_secret_basic")
	if json.Unmarshal(data, &saved) != nil || saved.Token == nil || saved.InstanceID != cfg.InstanceId || saved.ClientID != cfg.ClientId || saved.TokenEndpoint != cfg.TokenEndpoint || saved.Token.GetRefreshToken() == "" {
		t.Fatal("human replay fixture does not match this application")
	}
	client := newHttpClientFromConfig(cfg)
	if closer, ok := client.(interface{ CloseIdleConnections() }); ok {
		defer closer.CloseIdleConnections()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	value, err := oauth2.NewOAuth2TokenUtil(client).RefreshTokenWithContext(ctx, cfg.TokenEndpoint, cfg.ClientId, saved.Token.GetRefreshToken())
	if err == nil && value != nil {
		t.Logf("HUMAN_REPLAY=still_accepted refresh_token_changed=%t expires_in=%d", value.GetRefreshToken() != "" && value.GetRefreshToken() != saved.Token.GetRefreshToken(), value.GetExpiresIn())
		return
	}
	var oauth *sdkerrors.OAuth2Error
	if !errors.As(err, &oauth) || oauth.HTTPStatus < 400 || oauth.HTTPStatus >= 500 {
		t.Fatal("prior refresh replay did not receive a valid token or OAuth rejection")
	}
	classification := "other"
	if oauth.OAuthCode == "invalid_grant" || oauth.OAuthCode == "invalid_request" {
		classification = oauth.OAuthCode
	}
	t.Logf("HUMAN_REPLAY=rejected code=%s http_status=%d", classification, oauth.HTTPStatus)
}

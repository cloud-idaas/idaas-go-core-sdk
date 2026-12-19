package authentication

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
	"github.com/cloud-idaas/idaas-go-core-sdk/oauth2"
)

type humanRefreshLogCapture struct {
	logger.Logger
	mu      sync.Mutex
	entries []string
}

func (l *humanRefreshLogCapture) Debug(_ context.Context, message string, kv ...interface{}) {
	l.record(message, kv)
}

func (l *humanRefreshLogCapture) Warn(_ context.Context, message string, kv ...interface{}) {
	l.record(message, kv)
}

func (l *humanRefreshLogCapture) record(message string, kv []interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, fmt.Sprint(message, kv))
}

func TestHumanRefreshLogsOmitCredentialsAndPreserveRouting(t *testing.T) {
	const refreshToken = "synthetic-opaque-refresh-material"
	for _, tc := range []struct {
		name, outcome, event string
		disk                 bool
		calls, logs          int
	}{
		{"disk-transient", "transient", "human.cache_refresh", true, 1, 1},
		{"disk-invalid-grant", "invalid_grant", "human.cache_refresh", true, 2, 1},
		{"memory-transient", "transient", "", false, 1, 0},
		{"memory-invalid-grant", "invalid_grant", "human.fallback_device_flow", false, 2, 1},
		{"disk-success", "success", "", true, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capture := &humanRefreshLogCapture{Logger: logger.Nop()}
			previous := logger.Default()
			logger.SetDefault(capture)
			t.Cleanup(func() { logger.SetDefault(previous) })

			deviceFailure := errors.New("synthetic device authorization unavailable")
			var transportFailure error
			calls := 0
			client := &mockAuthHttpClient{executeFn: func(request *domain.HttpRequest) (*domain.HttpResponse, error) {
				calls++
				if request.URL == "https://device.example.test" {
					return nil, deviceFailure
				}
				body, ok := request.Body.(string)
				if !ok {
					t.Fatal("refresh body must be form encoded")
				}
				form, err := url.ParseQuery(body)
				if err != nil || form.Get("grant_type") != "refresh_token" || form.Get("refresh_token") != refreshToken {
					t.Fatal("refresh request lost the selected credential")
				}
				if tc.outcome == "success" {
					return &domain.HttpResponse{StatusCode: 200, Body: []byte(`{"access_token":"synthetic-new-access","token_type":"Bearer","expires_in":3600}`)}, nil
				}
				transportFailure = fmt.Errorf("transport diagnostic: refresh_token=%s", form.Get("refresh_token"))
				if tc.outcome == "invalid_grant" {
					transportFailure = fmt.Errorf("transport diagnostic: refresh_token=%s: %w", form.Get("refresh_token"),
						sdkerrors.NewOAuth2Error(400, "invalid_grant", "synthetic rejection", "", nil))
				}
				return nil, transportFailure
			}}
			p := &HumanFederatedOidcTokenProvider{
				instanceId: "instance", clientId: "human-client", scope: "app|read",
				tokenEndpoint: "https://token.example.test", deviceAuthorizationEndpoint: "https://device.example.test",
				localHumanCachePath: filepath.Join(privateHumanTestDir(t), "human.json"),
				userCodeHandler:     func(string, string) {},
				httpClient:          client, oauth2Util: oauth2.NewOAuth2TokenUtil(client),
			}
			defer p.Close()
			p.sessionID = t.Name()
			past := time.Now().Add(-time.Hour)
			expired := past.Add(time.Minute).Unix()
			seed := &credential.IDaaSTokenResponse{
				AccessToken: "synthetic-old-access", RefreshToken: refreshToken, TokenType: "Bearer",
				ExpiresIn: 60, ExpiresAt: &expired, ReceivedAt: past,
			}
			if tc.disk {
				p.writeToLocalCache(context.Background(), seed)
				if _, err := os.Stat(p.localHumanCachePath); err != nil {
					t.Fatal("synthetic cache was not written")
				}
			} else {
				p.lastToken = seed
			}

			result, err := p.refresh(context.Background())
			switch tc.outcome {
			case "transient":
				if result != nil || !errors.Is(err, transportFailure) || strings.Contains(err.Error(), refreshToken) {
					t.Fatal("transient failure must retain its cause without displaying the refresh token")
				}
			case "invalid_grant":
				if result != nil || !errors.Is(err, deviceFailure) {
					t.Fatal("invalid grant did not fall back to device authorization")
				}
			case "success":
				if err != nil || result == nil || result.Value.AccessToken != "synthetic-new-access" || result.Value.RefreshToken != refreshToken {
					t.Fatal("successful refresh lost the access token or reusable refresh token")
				}
			}
			if calls != tc.calls {
				t.Fatalf("HTTP calls = %d, want %d", calls, tc.calls)
			}
			capture.mu.Lock()
			entries := append([]string(nil), capture.entries...)
			capture.mu.Unlock()
			if len(entries) != tc.logs {
				t.Fatalf("diagnostic calls = %d, want %d", len(entries), tc.logs)
			}
			for _, entry := range entries {
				if strings.Contains(entry, refreshToken) {
					t.Error("automatic diagnostic exposed the complete refresh token")
				}
				if !strings.Contains(entry, tc.event) {
					t.Error("automatic diagnostic lost its event classification")
				}
			}
		})
	}
}

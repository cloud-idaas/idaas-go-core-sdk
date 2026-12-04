package authentication

import (
	"context"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

func TestNonInteractiveDeviceFlowStopsBeforeRequest(t *testing.T) {
	p := newBoundaryHumanProvider(t, &mockAuthHttpClient{executeFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
		t.Fatal("unexpected device request from non-interactive session")
		return nil, nil
	}})
	p.userCodeHandler = nil
	original := os.Stdout
	output, err := os.CreateTemp(t.TempDir(), "redirect")
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = output
	defer func() { os.Stdout = original; output.Close() }()
	if token, err := p.GetOidcToken(); token != "" || !sdkerrors.HasCode(err, "DeviceAuthorizationInteractionRequired") {
		t.Fatalf("unexpected cold startup result: %v", err)
	}
	if stat, err := output.Stat(); err != nil || stat.Size() != 0 {
		t.Fatal("redirected output must stay empty")
	}
}

func TestSharedHumanSessionRotation(t *testing.T) {
	rejected := sdkerrors.NewOAuth2Error(400, "invalid_grant", "rejected", "", nil)
	transient := errors.New("temporarily unavailable")
	for _, tc := range []struct {
		name                           string
		fresh, otherLogin, sameRefresh bool
		secondFailure                  error
		wantCalls                      int
		wantToken                      string
		wantErr                        error
	}{
		{name: "fresh replacement", fresh: true, wantCalls: 1, wantToken: "peer-access"},
		{name: "stale replacement", wantCalls: 2, wantToken: "refreshed-access"},
		{name: "second rejection", secondFailure: rejected, wantCalls: 2, wantErr: rejected},
		{name: "transient replacement failure", secondFailure: transient, wantCalls: 2, wantErr: transient},
		{name: "independent login", fresh: true, otherLogin: true, wantCalls: 1, wantErr: rejected},
		{name: "unchanged refresh token", fresh: true, sameRefresh: true, wantCalls: 1, wantErr: rejected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var peer *HumanFederatedOidcTokenProvider
			calls := 0
			replacement := "peer-refresh"
			if tc.sameRefresh {
				replacement = "old-refresh"
			}
			client := &mockAuthHttpClient{executeFn: func(req *domain.HttpRequest) (*domain.HttpResponse, error) {
				calls++
				values, err := url.ParseQuery(req.Body.(string))
				if err != nil || req.URL != "https://token.example.com" || values.Get("grant_type") != "refresh_token" {
					t.Fatal("unexpected request")
				}
				switch calls {
				case 1:
					if values.Get("refresh_token") != "old-refresh" {
						t.Fatal("wrong initial credential")
					}
					received := time.Now().Add(-2 * time.Hour)
					if tc.fresh {
						received = time.Now()
					}
					token := &credential.IDaaSTokenResponse{AccessToken: "peer-access", RefreshToken: replacement, TokenType: "Bearer", ExpiresIn: 3600, ReceivedAt: received}
					if tc.otherLogin {
						peer.persistNewSession(context.Background(), token)
					} else {
						peer.writeToLocalCache(context.Background(), token)
					}
					return nil, rejected
				case 2:
					if values.Get("refresh_token") != replacement {
						t.Fatal("wrong retry credential")
					}
					if tc.secondFailure != nil {
						return nil, tc.secondFailure
					}
					return &domain.HttpResponse{StatusCode: 200, Body: makeBoundaryTokenJSON("refreshed-access", "", 3600)}, nil
				default:
					t.Fatal("unexpected extra refresh attempt")
					return nil, nil
				}
			}}
			p := newBoundaryHumanProvider(t, client)
			peer = newBoundaryHumanProvider(t, client)
			peer.localHumanCachePath = p.localHumanCachePath
			// Both readers start from a bound pre-lineage cache.
			writeBoundaryCacheFile(t, p, "old-access", "old-refresh", 3600, time.Now())
			ctx := context.Background()
			for _, reader := range []*HumanFederatedOidcTokenProvider{p, peer} {
				if _, err := reader.tryReuseLocalCache(ctx); err != nil || reader.sessionID == "" {
					t.Fatal("could not restore session lineage")
				}
			}
			original, _ := p.readLocalSession(ctx, false)
			token, err := p.refreshSession(ctx, original.Token)
			if calls != tc.wantCalls || !errors.Is(err, tc.wantErr) {
				t.Fatalf("calls=%d, err=%v", calls, err)
			}
			if tc.wantErr != nil {
				if token != nil {
					t.Fatal("returned a credential after rejection")
				}
				return
			}
			if token == nil || token.AccessToken != tc.wantToken || token.RefreshToken != replacement {
				t.Fatal("wrong recovered credential")
			}
			session, _ := p.readLocalSession(ctx, false)
			if session == nil || session.SessionID != p.sessionID || session.Token.RefreshToken != replacement {
				t.Fatal("rotation did not preserve the session")
			}
		})
	}
}

func TestSharedRotationRecoversDuringColdAndWarmRefresh(t *testing.T) {
	for _, warm := range []bool{false, true} {
		name := "cold"
		if warm {
			name = "warm"
		}
		t.Run(name, func(t *testing.T) {
			var peer *HumanFederatedOidcTokenProvider
			calls := 0
			client := &mockAuthHttpClient{executeFn: func(req *domain.HttpRequest) (*domain.HttpResponse, error) {
				calls++
				if req.URL != "https://token.example.com" || calls > 1 {
					t.Fatal("unexpected device authorization or repeated refresh")
				}
				writeBoundaryCacheFile(t, peer, "peer-access", "peer-refresh", 3600, time.Now())
				return nil, sdkerrors.NewOAuth2Error(400, "invalid_grant", "rejected", "", nil)
			}}
			p := newBoundaryHumanProvider(t, client)
			p.userCodeHandler = nil
			peer = newBoundaryHumanProvider(t, client)
			peer.localHumanCachePath = p.localHumanCachePath
			peer.sessionID = "same-login"
			received := time.Now().Add(-2 * time.Hour)
			if warm {
				received = time.Now()
			}
			writeBoundaryCacheFile(t, peer, "initial-access", "initial-refresh", 3600, received)
			ctx := context.Background()
			if warm {
				if _, err := p.GetOidcTokenWithContext(ctx); err != nil || calls != 0 {
					t.Fatal("could not restore a valid session")
				}
			}
			result, err := p.refresh(ctx)
			if err != nil || calls != 1 || result == nil || result.Value.AccessToken != "peer-access" {
				t.Fatalf("session recovery failed: calls=%d, err=%v", calls, err)
			}
		})
	}
}

func TestLateRefreshKeepsNewLoginOnDisk(t *testing.T) {
	var peer *HumanFederatedOidcTokenProvider
	client := &mockAuthHttpClient{executeFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
		peer.persistNewSession(context.Background(), &credential.IDaaSTokenResponse{AccessToken: "other-login", RefreshToken: "other-refresh", TokenType: "Bearer", ExpiresIn: 3600, ReceivedAt: time.Now()})
		return &domain.HttpResponse{StatusCode: 200, Body: makeBoundaryTokenJSON("first-renewed", "", 3600)}, nil
	}}
	first := newBoundaryHumanProvider(t, client)
	peer = newBoundaryHumanProvider(t, client)
	peer.localHumanCachePath = first.localHumanCachePath
	writeBoundaryCacheFile(t, first, "initial", "old-refresh", 3600, time.Now().Add(-2*time.Hour))
	if value, err := first.GetOidcToken(); err != nil || value != "first-renewed" {
		t.Fatal("expected the original login's refresh to succeed")
	}
	if value, err := peer.GetOidcToken(); err != nil || value != "other-login" {
		t.Fatal("late refresh replaced new login")
	}
}
func TestBlockedPromptEndsAtDeviceDeadline(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	calls := 0
	p := newBoundaryHumanProvider(t, &mockAuthHttpClient{executeFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
		calls++
		return &domain.HttpResponse{StatusCode: 200, Body: makeBoundaryDeviceCodeJSON("fixture", 1, 1)}, nil
	}})
	p.WithUserCodeHandler(func(string, string) {
		select {
		case <-release:
		case <-time.After(6 * time.Second):
		}
	})
	started := time.Now()
	_, err := p.GetOidcToken()
	if !sdkerrors.HasCode(err, "DeviceCodeTimeout") || time.Since(started) > 4*time.Second || calls != 1 {
		t.Fatal("prompt exceeded the deadline or triggered another request")
	}
}

func TestRefreshAdvancesPersistedGenerationAfterPeerUpdatesAccessToken(t *testing.T) {
	var p, peer *HumanFederatedOidcTokenProvider
	n := 0
	c := &mockAuthHttpClient{executeFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
		n++
		if n == 1 {
			writeBoundaryCacheFile(t, peer, "peer-access", "r1", 3600, time.Now())
			return &domain.HttpResponse{StatusCode: 200, Body: makeBoundaryTokenJSON("other-access", "r1", 3600)}, nil
		}
		return &domain.HttpResponse{StatusCode: 200, Body: makeBoundaryTokenJSON("next-access", "r2", 3600)}, nil
	}}
	p = newBoundaryHumanProvider(t, c)
	peer = newBoundaryHumanProvider(t, c)
	peer.localHumanCachePath = p.localHumanCachePath
	p.sessionID = "fixture-login"
	peer.sessionID = p.sessionID
	writeBoundaryCacheFile(t, p, "old-access", "r0", 3600, time.Now().Add(-2*time.Hour))
	first, err := p.refresh(context.Background())
	if err != nil || first.Value.RefreshToken != "r1" {
		t.Fatalf("first refresh failed: %v", err)
	}
	next, err := p.refresh(context.Background())
	if err != nil || next.Value.RefreshToken != "r2" {
		t.Fatalf("second refresh failed: %v", err)
	}
	saved, _ := p.readLocalSession(context.Background(), false)
	if saved == nil || saved.Token.RefreshToken != "r2" {
		t.Fatal("next generation was not persisted")
	}
}

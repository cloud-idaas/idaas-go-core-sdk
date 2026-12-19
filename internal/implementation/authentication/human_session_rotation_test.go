package authentication

import (
	"context"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/tokenrefresh"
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
			token, _, err := p.refreshSession(ctx, original.Token)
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
	first, err := p.getSupplier().Get()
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

type sessionClock struct{ now time.Time }

func (c *sessionClock) Now() time.Time { return c.now }

func TestHumanShortRenewalKeepsLongerAssertionAndRotatedRefreshToken(t *testing.T) {
	oldClock := cache.GetClock()
	clock := &sessionClock{now: time.Now().Truncate(time.Second)}
	cache.SetClock(clock)
	defer cache.SetClock(oldClock)
	received := clock.now.Add(-6600 * time.Second)
	deadline := clock.now.Add(600 * time.Second)
	requests := 0
	client := &mockAuthHttpClient{executeFn: func(r *domain.HttpRequest) (*domain.HttpResponse, error) {
		requests++
		values, err := url.ParseQuery(r.Body.(string))
		if err != nil || r.URL != "https://token.example.com" || values.Get("grant_type") != "refresh_token" {
			t.Error("unexpected device authorization or malformed refresh")
			return nil, errors.New("unexpected request")
		}
		if requests == 1 {
			if values.Get("refresh_token") != "r1" {
				t.Error("first renewal lost the original refresh token")
			}
			return &domain.HttpResponse{StatusCode: 200, Body: makeBoundaryTokenJSON("short-access", "r2", 60)}, nil
		}
		if values.Get("refresh_token") != "r2" {
			t.Error("renewal used a superseded refresh token")
		}
		return &domain.HttpResponse{StatusCode: 503, Body: []byte(`{"error":"service_unavailable"}`)}, nil
	}}
	check := func(label string, token *credential.IDaaSTokenResponse) {
		t.Helper()
		if token == nil || token.AccessToken != "old-access" || token.RefreshToken != "r2" ||
			!token.ReceivedAt.Equal(received) || !token.ExpirationTime().Equal(deadline) {
			t.Fatalf("%s lost the longer assertion, its original deadline, or the rotated refresh token", label)
		}
	}
	p := newBoundaryHumanProvider(t, client)
	defer p.Close()
	p.sessionID = t.Name()
	writeBoundaryCacheFile(t, p, "old-access", "r1", 7200, received)
	value, err := p.GetCredential()
	if err != nil || requests != 1 {
		t.Fatalf("initial stale renewal failed: calls=%d, err=%v", requests, err)
	}
	check("delivery", value.(*credential.IDaaSTokenResponse))
	check("session", p.lastToken)
	saved, _ := p.readLocalSession(context.Background(), false)
	if saved == nil || saved.SessionID != p.sessionID {
		t.Fatal("renewal lost the persisted session")
	}
	check("disk", saved.Token)
	clock.now = clock.now.Add(61 * time.Second)
	cached, err := p.getSupplier().Get()
	if err != nil || requests != 1 || !cached.ExpiresAt.Equal(deadline) {
		t.Fatalf("supplier fallback failed: calls=%d, err=%v", requests, err)
	}
	check("supplier", &cached.Value.IDaaSTokenResponse)
	// A wall-clock jump cannot consume the monotonic interval. Exercise the
	// next renewal separately to verify the worker uses the rotated pair.
	if _, err := p.refresh(context.Background()); err == nil || requests != 2 {
		t.Fatalf("expected second renewal to fail with the rotated token: calls=%d, err=%v", requests, err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	restarted := newBoundaryHumanProvider(t, client)
	defer restarted.Close()
	restarted.localHumanCachePath = p.localHumanCachePath
	value, err = restarted.GetCredential()
	if err != nil || requests != 3 {
		t.Fatalf("restart fallback failed: calls=%d, err=%v", requests, err)
	}
	check("restart", value.(*credential.IDaaSTokenResponse))
}

func TestHumanSessionFailureBoundaries(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
		reject bool
	}{
		{403, "primary_instance_in_transition", false}, {403, "backup_instance_not_accessible", false},
		{429, "invalid_grant", false}, {401, "access_denied", false}, {0, "timeout", false}, {400, "invalid_grant", true},
	} {
		t.Run(tc.code, func(t *testing.T) {
			old := cache.GetClock()
			clock := &sessionClock{now: time.Now()}
			cache.SetClock(clock)
			defer cache.SetClock(old)
			prompts, refreshes := 0, 0
			p := newBoundaryHumanProvider(t, &mockAuthHttpClient{executeFn: func(r *domain.HttpRequest) (*domain.HttpResponse, error) {
				if r.URL == "https://device.example.com" {
					prompts++
					return nil, errors.New("interactive reauthentication required")
				}
				refreshes++
				if tc.status == 0 {
					return nil, context.DeadlineExceeded
				}
				return &domain.HttpResponse{StatusCode: tc.status, Body: []byte(`{"error":"` + tc.code + `"}`)}, nil
			}})
			defer p.Close()
			p.sessionID = "login-" + t.Name()
			writeBoundaryCacheFile(t, p, "access", "refresh", 3600, clock.now)
			if v, err := p.GetOidcToken(); v != "access" || err != nil {
				t.Fatal("session warmup", err)
			}
			a, b := p.Authority.Begin("A", "X"), p.Authority.Begin("B", "X")
			clock.now = clock.now.Add(3500 * time.Second)
			for i := 0; i < 2; i++ {
				v, err := p.GetOidcToken()
				if tc.reject && (err == nil || v != "") {
					t.Fatal("rejected login was served")
				}
				if !tc.reject && (err != nil || v != "access") {
					t.Fatal("ordinary failure stopped delivery", err)
				}
			}
			if refreshes != 1 || prompts > 1 || (prompts == 1) != tc.reject || tokenrefresh.Revoked(a) != tc.reject || tokenrefresh.Revoked(b) != tc.reject {
				t.Fatal("incorrect reauthentication boundary", refreshes, prompts)
			}
		})
	}
}

func TestHumanRevocationSharedByProvidersOfOneLogin(t *testing.T) {
	wire := &mockAuthHttpClient{executeFn: func(r *domain.HttpRequest) (*domain.HttpResponse, error) {
		if r.URL == "https://device.example.com" {
			return nil, errors.New("interactive reauthentication required")
		}
		return &domain.HttpResponse{StatusCode: 400, Body: []byte(`{"error":"invalid_grant"}`)}, nil
	}}
	first, peer := newBoundaryHumanProvider(t, wire), newBoundaryHumanProvider(t, wire)
	defer first.Close()
	defer peer.Close()
	first.sessionID, peer.sessionID = "one-login", "one-login"
	writeBoundaryCacheFile(t, first, "same-person", "rotating", 3600, time.Now())
	writeBoundaryCacheFile(t, peer, "same-person", "rotating", 3600, time.Now())
	for _, source := range []*HumanFederatedOidcTokenProvider{first, peer} {
		if v, err := source.GetOidcToken(); err != nil || v != "same-person" {
			t.Fatal("could not restore shared login", err)
		}
	}
	ax, ay, bx := peer.Authority.Begin("A", "X"), peer.Authority.Begin("A", "Y"), peer.Authority.Begin("B", "X")
	first.Authority.Begin("A", "X").RevokeScope()
	if !tokenrefresh.Revoked(ax) || tokenrefresh.Revoked(ay) || tokenrefresh.Revoked(bx) {
		t.Fatal("scope isolation failed")
	}
	first.Authority.Begin("A", "X").RevokeApplication()
	if !tokenrefresh.Revoked(ay) || tokenrefresh.Revoked(bx) {
		t.Fatal("application isolation failed")
	}
	if _, err := first.refresh(context.Background()); err == nil {
		t.Fatal("invalid grant did not require authentication")
	}
	if !tokenrefresh.Revoked(bx) {
		t.Fatal("peer still delivered a target grant")
	}
	if v, err := peer.GetOidcToken(); err == nil || v != "" {
		t.Fatal("peer still delivered a personal token")
	}
}

func TestHumanRestoredStaleSessionUsesRenewalPolicy(t *testing.T) {
	for _, mode := range []enums.FailureMode{enums.FailureModeLenient, enums.FailureModeStrict} {
		t.Run(string(mode), func(t *testing.T) {
			old := cache.GetClock()
			clock := &sessionClock{now: time.Now()}
			cache.SetClock(clock)
			defer cache.SetClock(old)
			renewals, prompts := 0, 0
			p := newBoundaryHumanProvider(t, &mockAuthHttpClient{executeFn: func(r *domain.HttpRequest) (*domain.HttpResponse, error) {
				if r.URL != "https://token.example.com" {
					prompts++
					return nil, errors.New("unexpected reauthentication")
				}
				renewals++
				return &domain.HttpResponse{StatusCode: 503, Body: []byte(`{"error":"service_unavailable"}`)}, nil
			}})
			defer p.Close()
			p.sessionID = t.Name()
			p.WithFailureMode(mode)
			writeBoundaryCacheFile(t, p, "old-access", "refresh", 100, clock.now.Add(-90*time.Second))
			for i := 0; i < 2; i++ {
				token, err := p.GetOidcToken()
				if mode == enums.FailureModeLenient && (token != "old-access" || err != nil) {
					t.Fatal("valid assertion was not retained", err)
				}
				if mode == enums.FailureModeStrict && (token != "" || err == nil) {
					t.Fatal("strict stale assertion delivered")
				}
			}
			if renewals != 1 || prompts != 0 {
				t.Fatal("renewal cooldown missing", renewals, prompts)
			}
			clock.now = clock.now.Add(11 * time.Second)
			if v, err := p.GetOidcToken(); err == nil || v != "" || renewals != 2 || prompts != 0 {
				t.Fatal("expired session delivery or rescue failure", renewals, prompts)
			}
		})
	}
}

// A completed request has no authority to publish a credential until the
// supplier commits it. A rotation within the login preserves old assertions.
func TestHumanAssertionPublicationAndExchange(t *testing.T) {
	oldClock := cache.GetClock()
	clock := &sessionClock{now: time.Now().Truncate(time.Second)}
	cache.SetClock(clock)
	defer cache.SetClock(oldClock)
	p := newBoundaryHumanProvider(t, &mockAuthHttpClient{executeFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
		return &domain.HttpResponse{StatusCode: 200, Body: makeBoundaryTokenJSON("renewed-access", "refresh", 7200)}, nil
	}})
	defer p.Close()
	p.sessionID = t.Name()
	writeBoundaryCacheFile(t, p, "old-access", "refresh", 3600, clock.now)
	ready := make(chan struct{})
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	p.supplier = cache.NewCachedResultSupplier(func(ctx context.Context) (*cache.RefreshResult[tokenrefresh.Personal], error) {
		candidate, err := p.refresh(ctx)
		if err == nil && candidate.Value.AccessToken == "renewed-access" {
			close(ready)
			<-release // delay publication after response validation
		}
		return candidate, err
	}, enums.StaleValueBehaviorRefresh).WithTokenPolicy(enums.FailureModeStrict)
	ctx := context.Background()
	original, err := p.getCredential(ctx)
	if err != nil || original.Value.AccessToken != "old-access" {
		t.Fatal("session restore failed", err)
	}
	clock.now = original.PrefetchTime
	if got, err := p.GetOidcToken(); err != nil || got != "old-access" {
		t.Fatal("failed to start the background refresh", err)
	}
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("background refresh never reached the commit window")
	}
	if got, err := p.GetOidcToken(); err != nil || got != "old-access" || p.lastToken.AccessToken != got {
		t.Fatal("uncommitted refresh changed delivery", err)
	}
	clock.now = original.StaleTime
	close(release)
	if got, grant, err := p.GetAssertionForExchange(ctx, "client", "scope"); err != nil || got != "renewed-access" || grant == nil {
		t.Fatal("committed rotation lost the active assertion", err)
	}
	if p.lastToken.AccessToken != "renewed-access" || original.IsExpired() {
		t.Fatal("test missed the rotation window")
	}
	// Replaying the gap between selecting the assertion and taking the grant
	// must tolerate a successful refresh but not login or scope revocation.
	grant := original.Value.BeginExchange("client", "scope")
	if grant == nil || tokenrefresh.Revoked(grant) {
		t.Fatal("same-login rotation invalidated a valid assertion")
	}
	p.Authority.Begin("client", "scope").RevokeScope()
	if !tokenrefresh.Revoked(grant) {
		t.Fatal("in-flight target grant survived scope revocation")
	}
	p.Authority.RevokeLogin()
	if original.Value.BeginExchange("client", "other") != nil {
		t.Fatal("retired login allowed exchange")
	}
	p.Authority.Bind(t.Name() + "-new")
	if original.Value.BeginExchange("client", "other") != nil {
		t.Fatal("old assertion reused for a different login")
	}
}

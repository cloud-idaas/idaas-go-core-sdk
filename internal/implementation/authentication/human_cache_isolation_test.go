package authentication

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
)

func privateHumanTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestHumanCacheUsesFullScopeDigest(t *testing.T) {
	t.Setenv(constants.EnvHumanCredentialCachePathKey, "")
	a := NewHumanFederatedOidcTokenProvider("instance", "client", "https://token.example", "https://device.example", enums.StaleValueBehaviorRefresh, "app|p67620", nil)
	b := NewHumanFederatedOidcTokenProvider("instance", "client", "https://token.example", "https://device.example", enums.StaleValueBehaviorRefresh, "app|p71924", nil)
	if a.localHumanCachePath == b.localHumanCachePath || len(scopeHashSuffix(a.scope)) != 66 {
		t.Fatal("known short-hash collision still shares a cache path")
	}
	if scopeHashSuffix("app|read app|write app|read") != scopeHashSuffix("app|write app|read") {
		t.Fatal("equivalent scopes do not reuse the same cache path")
	}
}

func TestHumanCacheUsesBothEndpointsAndDisablesPersistenceWithoutHome(t *testing.T) {
	t.Setenv(constants.EnvHumanCredentialCachePathKey, "")
	t.Setenv("HOME", privateHumanTestDir(t))
	newProvider := func(token, device string) *HumanFederatedOidcTokenProvider {
		return NewHumanFederatedOidcTokenProvider("instance", "client", token, device,
			enums.StaleValueBehaviorRefresh, DefaultScope, nil)
	}
	original := newProvider("https://token.example", "https://device.example")
	for _, candidate := range []*HumanFederatedOidcTokenProvider{
		newProvider("https://other.example", "https://device.example"),
		newProvider("https://token.example", "https://other.example"),
	} {
		if candidate.localHumanCachePath == original.localHumanCachePath {
			t.Fatal("different endpoints have the same cache path")
		}
	}
	t.Setenv("HOME", "")
	if path := newProvider("https://token.example", "https://device.example").localHumanCachePath; path != "" {
		t.Fatal("missing HOME selected a disk cache")
	}
}

func TestHumanCacheBindsRequestedScopeAndIdentity(t *testing.T) {
	t.Setenv(constants.EnvHumanCredentialCachePathKey, filepath.Join(privateHumanTestDir(t), "shared.json"))
	writer := NewHumanFederatedOidcTokenProvider("instance", "client", "https://token.example", "https://device.example", enums.StaleValueBehaviorRefresh, "app|read app|write", nil)
	// Granted scope can be narrower than the requested set. Cache ownership uses
	// the requested context, without inventing or replacing the granted scope.
	token := &credential.IDaaSTokenResponse{AccessToken: "synthetic", TokenType: "Bearer", ExpiresIn: 3600, Scope: "app|read", ReceivedAt: time.Now()}
	writer.writeToLocalCache(context.Background(), token)
	for _, tt := range []struct {
		name, instance, client, endpoint, scope string
		want                                    bool
	}{
		{"equivalent", "instance", "client", "https://token.example", "app|write app|read app|write", true},
		{"scope", "instance", "client", "https://token.example", "app|read", false},
		{"instance", "other", "client", "https://token.example", writer.scope, false},
		{"client", "instance", "other", "https://token.example", writer.scope, false},
		{"endpoint", "instance", "client", "https://other.example", writer.scope, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reader := NewHumanFederatedOidcTokenProvider(tt.instance, tt.client, tt.endpoint, "https://device.example", enums.StaleValueBehaviorRefresh, tt.scope, nil)
			got, err := reader.tryReuseLocalCache(context.Background())
			if err != nil || (got != nil) != tt.want {
				t.Fatalf("cache ownership: got=%v, err=%v", got, err)
			}
			if got != nil && (got.AccessToken != token.AccessToken || got.Scope != token.Scope) {
				t.Fatal("cache changed the granted credential")
			}
		})
	}
	legacy, err := json.Marshal(token)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(writer.localHumanCachePath, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := writer.tryReuseLocalCache(context.Background()); got != nil || err != nil {
		t.Fatalf("unbound legacy cache reused: %v, %v", got, err)
	}
}

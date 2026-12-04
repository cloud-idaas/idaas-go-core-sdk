//go:build darwin || linux

package authentication

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"golang.org/x/sys/unix"
)

func TestHumanCacheMigratesSecureBoundSession(t *testing.T) {
	t.Setenv(constants.EnvHumanCredentialCachePathKey, "")
	t.Setenv("HOME", privateHumanTestDir(t))
	p := NewHumanFederatedOidcTokenProvider("instance", "client", "https://token.example",
		"https://device.example", enums.StaleValueBehaviorRefresh, DefaultScope, nil)
	token := &credential.IDaaSTokenResponse{AccessToken: "synthetic", TokenType: "Bearer", ExpiresIn: 3600, ReceivedAt: time.Now()}
	legacy := p.cacheIdentity()
	legacy.Token = token
	data, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivateHumanCache(p.legacyHumanCachePath, data); err != nil {
		t.Fatal(err)
	}
	got, err := p.tryReuseLocalCache(context.Background())
	if err != nil || got == nil || got.GetAccessToken() != token.GetAccessToken() {
		t.Fatal("private bound session was not reused")
	}
	if _, err := readPrivateHumanCache(p.localHumanCachePath); err != nil {
		t.Fatal("bound session was not migrated to the new cache path")
	}
}

func TestPrivateHumanCacheWriteBoundsLockContention(t *testing.T) {
	dir := privateHumanTestDir(t)
	path := filepath.Join(dir, "session.json")
	if err := writePrivateHumanCache(path, []byte("previous")); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	var callbackRan int32
	go func() {
		done <- writePrivateHumanCacheIf(context.Background(), path, []byte("replacement"), func() bool {
			atomic.StoreInt32(&callbackRan, 1)
			return true
		})
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected lock deadline, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("contended cache write did not finish")
	}
	if atomic.LoadInt32(&callbackRan) != 0 {
		t.Fatal("compare-and-swap ran without the directory lock")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := writePrivateHumanCacheIf(ctx, path, []byte("replacement"), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if got, err := readPrivateHumanCache(path); err != nil || string(got) != "previous" {
		t.Fatal("contended write changed the previous cache", err)
	}
	if err := unix.Flock(fd, unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateHumanCacheIf(context.Background(), path, []byte("replacement"), nil); err != nil {
		t.Fatal("could not write after the lock was released", err)
	}
}

func TestHumanProvider_CacheReceiptTimeControlsReuse(t *testing.T) {
	receipt := strconv.FormatInt(time.Now().Unix(), 10)
	for _, tc := range []struct {
		name      string
		fields    string
		refresh   bool
		wantCalls int64
	}{
		{name: "valid", fields: `,"received_at":` + receipt, refresh: true},
		{name: "missing", refresh: true, wantCalls: 1},
		{name: "null", fields: `,"received_at":null`, refresh: true, wantCalls: 1},
		{name: "zero", fields: `,"received_at":0`, refresh: true, wantCalls: 1},
		{name: "negative", fields: `,"received_at":-1`, refresh: true, wantCalls: 1},
		{name: "null-replaces-earlier-value", fields: `,"received_at":` + receipt + `,"received_at":null`, refresh: true, wantCalls: 1},
		{name: "without-refresh-token", fields: `,"received_at":null`, wantCalls: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(privateHumanTestDir(t), "session.json")
			p, calls := countingHumanProvider(t, path, func(n int64) *domain.HttpResponse {
				if !tc.refresh && n == 1 {
					return &domain.HttpResponse{StatusCode: 200, Body: makeBoundaryDeviceCodeJSON("synthetic-device", 60, 1)}
				}
				return &domain.HttpResponse{StatusCode: 200, Body: makeBoundaryTokenJSON("synthetic-new-access", "synthetic-new-refresh", 3600)}
			})
			t.Cleanup(func() { _ = p.Close() })
			p.WithUserCodeHandler(func(string, string) {})

			fields := tc.fields
			if tc.refresh {
				fields += `,"refresh_token":"synthetic-refresh"`
			}
			entry := struct {
				humanSessionCache
				Token json.RawMessage `json:"token"`
			}{
				humanSessionCache: p.cacheIdentity(),
				Token:             json.RawMessage(`{"access_token":"synthetic-cached-access","token_type":"Bearer","expires_in":3600` + fields + `}`),
			}
			data, err := json.Marshal(entry)
			if err != nil {
				t.Fatal(err)
			}
			if err := writePrivateHumanCache(path, data); err != nil {
				t.Fatal(err)
			}

			wantToken := "synthetic-new-access"
			if tc.wantCalls == 0 {
				wantToken = "synthetic-cached-access"
			}
			token, err := p.GetOidcToken()
			if err != nil || token != wantToken {
				t.Fatalf("unexpected token acquisition result: %v", err)
			}
			if count := atomic.LoadInt64(calls); count != tc.wantCalls {
				t.Errorf("transport calls = %d, want %d", count, tc.wantCalls)
			}
		})
	}
}

func TestPrivateHumanCacheRejectsUnsafeFilesAndDirectories(t *testing.T) {
	dir := privateHumanTestDir(t)
	path := filepath.Join(dir, "session.json")
	if err := writePrivateHumanCache(path, []byte("session")); err != nil {
		t.Fatal(err)
	}
	if data, err := readPrivateHumanCache(path); err != nil || string(data) != "session" {
		t.Fatal("private file was not read")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	assertPrivateCacheRefused(t, path)
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	assertPrivateCacheRefused(t, link)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	assertPrivateCacheRefused(t, path)
}

func assertPrivateCacheRefused(t *testing.T, path string) {
	t.Helper()
	if _, err := readPrivateHumanCache(path); err == nil {
		t.Fatal("unsafe cache was read")
	}
	if err := writePrivateHumanCache(path, []byte("session")); err == nil {
		t.Fatal("unsafe cache was replaced")
	}
}

func TestPrivateHumanCacheBoundsReadAndWrite(t *testing.T) {
	path := filepath.Join(privateHumanTestDir(t), "session.json")
	oversized := bytes.Repeat([]byte("x"), humanCacheMaxBytes+1)
	if err := writePrivateHumanCache(path, oversized); err == nil {
		t.Fatal("oversized session was written")
	}
	if err := os.WriteFile(path, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateHumanCache(path); err == nil {
		t.Fatal("oversized session was read")
	}
}

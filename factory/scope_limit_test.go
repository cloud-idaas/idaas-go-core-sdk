package factory

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

func TestScopeLimitSurvivesFailedProviderCreation(t *testing.T) {
	const scope = "urn:cloud:idaas:pam|.all"
	t.Setenv("CLOUD_IDAAS_CLIENT_SECRET", "test_secret")
	for _, tc := range []struct {
		name           string
		status         int
		hint           string
		limited, reset bool
	}{
		{"throttle", 429, "2", true, false},
		{"service", 503, "2", true, false},
		{"reset", 429, "2", true, true},
		{"missing", 503, "", false, false},
		{"invalid", 429, "bad", false, false},
		{"not eligible", 403, "2", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			Reset()
			t.Cleanup(Reset)
			c := &warmupSequenceHTTPClient{respond: func(n int32) (*domain.HttpResponse, error) {
				if n == 2 {
					headers := map[string][]string{"X-IDaaS-Request-Id": {"req_scope"}}
					if tc.hint != "" {
						headers["Retry-After"] = []string{tc.hint}
					}
					return &domain.HttpResponse{StatusCode: tc.status, Headers: headers, Body: []byte(`{"error":"OtherCode","error_description":"secret marker"}`)}, nil
				}
				return &domain.HttpResponse{StatusCode: 200, Body: []byte(`{"access_token":"test","token_type":"Bearer","expires_in":3600}`)}, nil
			}}
			f := GetInstance().WithHttpClient(c)
			if err := InitWithConfig(validTestConfig()); err != nil {
				t.Fatal(err)
			}
			_, first := f.GetIDaaSCredentialProviderByScope(scope)
			if first == nil || atomic.LoadInt32(&c.calls) != 2 {
				t.Fatal(first, c.calls)
			}
			if tc.limited {
				hint := retry.FromError(first)
				until, ok := hint.NotBefore()
				if !ok {
					t.Fatal("lost response metadata")
				}
				now := until - 1900*time.Millisecond
				f.warmupMonotonicNow = func() time.Duration { return now }
				for _, remaining := range []time.Duration{1900 * time.Millisecond, time.Millisecond} {
					now = until - remaining
					_, err := f.GetIDaaSCredentialProviderByScope(scope + " " + scope)
					if !errors.Is(err, cache.ErrRefreshInBackoff) || retry.FromError(err) != hint || atomic.LoadInt32(&c.calls) != 2 || sdkerrors.Classify(err) != sdkerrors.Classify(first) || strings.Contains(err.Error(), "secret marker") {
						t.Fatalf("scope limit bypassed or changed: err=%v calls=%d", err, c.calls)
					}
				}
				if tc.reset {
					Reset()
					f.WithHttpClient(c)
					if err := InitWithConfig(validTestConfig()); err != nil {
						t.Fatal(err)
					}
				} else {
					if _, err := f.GetIDaaSCredentialProviderByScope("other|read"); err != nil {
						t.Fatal(err)
					}
					now = until
				}
			}
			before := atomic.LoadInt32(&c.calls)
			var wg sync.WaitGroup
			for i := 0; i < 10; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if _, err := f.GetIDaaSCredentialProviderByScope(scope); err != nil {
						t.Error(err)
					}
				}()
			}
			wg.Wait()
			if got := atomic.LoadInt32(&c.calls); got != before+1 {
				t.Fatalf("expected one new attempt: before=%d got=%d", before, got)
			}
		})
	}
}

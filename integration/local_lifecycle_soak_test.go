//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
)

// The configured HTTPS issuer remains synthetic. This test-only custom transport
// maps its requests to one fixed loopback server carrying only synthetic secrets.
// It exercises actual TCP connections without relaxing the factory's TLS policy.
type soakLoopbackClient struct {
	sdkhttp.HttpClient
	endpoint string
}

func (c *soakLoopbackClient) Execute(r *domain.HttpRequest) (*domain.HttpResponse, error) {
	return c.ExecuteContext(context.Background(), r)
}
func (c *soakLoopbackClient) ExecuteContext(ctx context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
	copyRequest := *r
	copyRequest.URL = c.endpoint
	return c.HttpClient.ExecuteContext(ctx, &copyRequest)
}
func (c *soakLoopbackClient) CloseIdleConnections() {
	if closer, ok := c.HttpClient.(sdkhttp.ResourceCloser); ok {
		closer.CloseIdleConnections()
	}
}

func TestLocalFactoryLifecycleResourceSoak(t *testing.T) {
	skipIfIntegrationDisabled(t)
	seconds, err := strconv.Atoi(os.Getenv("IDAAS_IT_SOAK_SECONDS"))
	if err != nil || seconds < 30 || seconds > 8*60*60 {
		t.Skip("set IDAAS_IT_SOAK_SECONDS between 30 and 28800 for an explicit local soak")
	}
	captureLocalProtocolLogs(t)
	var requests int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, secret, valid := r.BasicAuth()
		if !valid || id != "local-soak-client" || secret != "local-soak-secret" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		n := atomic.AddInt64(&requests, 1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"access_token": fmt.Sprintf("synthetic-soak-%d", n), "token_type": "Bearer", "expires_in": 4, "scope": "read"})
	}))
	defer server.Close()
	factory.Reset()
	defer factory.Reset()
	t.Setenv("IDAAS_LOCAL_SOAK_SECRET", "local-soak-secret")
	cfg := &config.IDaaSClientConfig{
		ClientId: "local-soak-client", InstanceId: "local-soak-instance", IssuerEndpoint: "https://sdk-soak.invalid/oauth2", TokenEndpoint: "https://sdk-soak.invalid/oauth2/token", Scope: "urn:local:soak|read", FailureMode: enums.FailureModeStrict,
		AuthnConfiguration: &config.IdentityAuthenticationConfiguration{IdentityType: enums.AuthenticationIdentityClient, AuthnMethod: enums.TokenAuthnMethodClientSecretBasic, ClientSecretEnvVarName: "IDAAS_LOCAL_SOAK_SECRET"},
	}
	fdCount := func() int {
		files, e := os.ReadDir("/dev/fd")
		if e != nil {
			return -1
		}
		return len(files)
	}
	runtime.GC()
	var baseline runtime.MemStats
	runtime.ReadMemStats(&baseline)
	initialGoroutines, initialFDs := runtime.NumGoroutine(), fdCount()
	initialize := func() {
		t.Helper()
		client := &soakLoopbackClient{HttpClient: sdkhttp.NewDefaultHttpClient(2000, 2000), endpoint: server.URL}
		factory.GetInstance().WithHttpClient(client) //nolint:staticcheck // Public transport injection is exposed on the instance.
		if factory.InitWithConfig(cfg) != nil {
			t.Fatal("local lifecycle initialization failed")
		}
	}
	const cycles = 100
	for i := 0; i < cycles; i++ {
		initialize()
		if _, e := factory.GetIDaaSCredentialProvider(); e != nil {
			t.Fatal("initialized lifecycle provider unavailable")
		}
		factory.Reset()
	}
	t.Logf("SOAK_STAGE=lifecycle_cycles_completed cycles=%d", cycles)
	initialize()
	p, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal("steady-state provider unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(seconds)*time.Second)
	defer cancel()
	var workers sync.WaitGroup
	failed := make(chan struct{}, 1)
	var reads int64
	for i := 0; i < 16; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			ticker := time.NewTicker(50 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
				value, e := p.GetCredentialWithContext(ctx)
				if ctx.Err() != nil {
					return
				}
				response, valid := value.(*credential.IDaaSTokenResponse)
				if e != nil || !valid || !time.Now().Before(response.ExpirationTime()) {
					select {
					case failed <- struct{}{}:
					default:
					}
					return
				}
				atomic.AddInt64(&reads, 1)
			}
		}()
	}
	progress := time.NewTicker(30 * time.Second)
	defer progress.Stop()
	start := time.Now()
	for ctx.Err() == nil {
		select {
		case <-failed:
			cancel()
			workers.Wait()
			t.Fatal("steady-state caller received an error or expired credential")
		case <-ctx.Done():
		case <-progress.C:
			t.Logf("SOAK_STAGE=steady_progress elapsed_seconds=%d reads=%d requests=%d goroutines=%d fds=%d", int(time.Since(start).Seconds()), atomic.LoadInt64(&reads), atomic.LoadInt64(&requests), runtime.NumGoroutine(), fdCount())
		}
	}
	workers.Wait()
	select {
	case <-failed:
		t.Fatal("steady-state caller failed at shutdown")
	default:
	}
	factory.Reset()
	time.Sleep(time.Second)
	runtime.GC()
	var final runtime.MemStats
	runtime.ReadMemStats(&final)
	finalGoroutines, finalFDs := runtime.NumGoroutine(), fdCount()
	if finalGoroutines > initialGoroutines+12 || (initialFDs >= 0 && finalFDs > initialFDs+8) || final.HeapAlloc > baseline.HeapAlloc+16*1024*1024 {
		t.Fatal("local lifecycle resources did not settle within the bounded budget")
	}
	if atomic.LoadInt64(&requests) <= cycles+2 || atomic.LoadInt64(&reads) < int64(seconds*16) {
		t.Fatal("soak did not exercise sustained reads and natural refresh")
	}
	t.Logf("SOAK_STAGE=resources_settled reads=%d requests=%d goroutines_before=%d goroutines_after=%d fds_before=%d fds_after=%d heap_before=%d heap_after=%d", atomic.LoadInt64(&reads), atomic.LoadInt64(&requests), initialGoroutines, finalGoroutines, initialFDs, finalFDs, baseline.HeapAlloc, final.HeapAlloc)
}

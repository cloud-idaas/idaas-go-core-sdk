//go:build integration

package integration

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
)

// Observe SDK transport handoff without storing headers, forms, or credentials.
// This does not establish which UA the remote gateway ultimately received.
type liveRequestObserver struct {
	sdkhttp.HttpClient
	mu       sync.Mutex
	requests int
	validUA  bool
	checkUA  func(string) bool
}

func (c *liveRequestObserver) CloseIdleConnections() {
	if closer, ok := c.HttpClient.(sdkhttp.ResourceCloser); ok {
		closer.CloseIdleConnections()
	}
}

func (c *liveRequestObserver) Execute(r *domain.HttpRequest) (*domain.HttpResponse, error) {
	return c.ExecuteContext(context.Background(), r)
}

func (c *liveRequestObserver) ExecuteContext(ctx context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
	count, valid := 0, false
	for key, value := range r.Headers {
		if strings.EqualFold(key, "User-Agent") {
			count++
			valid = strings.Count(value, "idaas-go-core-sdk/") == 1 &&
				!strings.Contains(value, "AlibabaCloud")
			if c.checkUA != nil {
				valid = valid && c.checkUA(value)
			} else {
				valid = valid && strings.Contains(value, "hostname/")
			}
		}
	}
	c.mu.Lock()
	c.requests++
	c.validUA = c.validUA && count == 1 && valid
	c.mu.Unlock()
	return c.HttpClient.ExecuteContext(ctx, r)
}

func TestLiveSourceMetadataConfigurations(t *testing.T) {
	skipIfIntegrationDisabled(t)
	base := loadConfig(t, "client_secret_basic")
	ensureCredentials(t, base)
	for _, mode := range []string{"alias-and-application", "hostname-disabled", "default-after-reset"} {
		t.Run(mode, func(t *testing.T) {
			factory.Reset()
			t.Cleanup(factory.Reset)
			cfg := base.Clone()
			if cfg.HttpConfiguration == nil {
				cfg.HttpConfiguration = &config.HttpConfiguration{}
			}
			h := cfg.HttpConfiguration
			if mode != "default-after-reset" {
				h.UserAgentHostname = "sdk-pre-host"
				h.UserAgentApplicationName = "sdk-pre-integration"
				h.UserAgentApplicationVersion = "1.0"
				h.UserAgentDeploymentEnvironment = "pre"
			}
			if mode == "hostname-disabled" {
				disabled := false
				h.UserAgentHostnameEnabled = &disabled
			}
			client := &liveRequestObserver{HttpClient: newHttpClientFromConfig(cfg), validUA: true}
			client.checkUA = func(value string) bool {
				switch mode {
				case "alias-and-application":
					return strings.Contains(value, "hostname/sdk-pre-host") &&
						strings.Contains(value, "app/sdk-pre-integration") &&
						strings.Contains(value, "app-version/1.0") && strings.Contains(value, "deployment/pre")
				case "hostname-disabled":
					return !strings.Contains(value, "hostname/") && strings.Contains(value, "app/sdk-pre-integration")
				default:
					return strings.Contains(value, "hostname/") && !strings.Contains(value, "sdk-pre-host") &&
						!strings.Contains(value, "app/sdk-pre-integration")
				}
			}
			factory.GetInstance().WithHttpClient(client) //nolint:staticcheck // HTTP injection is only exposed on the factory instance.
			if err := factory.InitWithConfig(cfg); err != nil {
				t.Fatal("真实初始化失败；原始错误未打印")
			}
			client.mu.Lock()
			defer client.mu.Unlock()
			if !client.validUA || client.requests != 1 {
				t.Error("UA 配置、重置隔离或单次预热请求数未满足预期")
			}
		})
	}
}

func TestLiveConcurrentPublicFactoryAndUA(t *testing.T) {
	skipIfIntegrationDisabled(t)
	cfg := loadConfig(t, "client_secret_basic")
	ensureCredentials(t, cfg)
	factory.Reset()
	t.Cleanup(factory.Reset)
	client := &liveRequestObserver{HttpClient: newHttpClientFromConfig(cfg), validUA: true}
	factory.GetInstance().WithHttpClient(client) //nolint:staticcheck // HTTP injection is only exposed on the factory instance.
	const callers = 16
	start := make(chan struct{})
	failures := make(chan error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := factory.InitWithConfig(cfg); err != nil {
				failures <- err
				return
			}
			p, err := factory.GetIDaaSCredentialProvider()
			if err != nil {
				failures <- err
				return
			}
			cred, err := p.GetCredential()
			if err != nil {
				failures <- err
				return
			}
			assertCredential(t, cred, cfg.Scope)
		}()
	}
	close(start)
	wg.Wait()
	close(failures)
	for range failures {
		t.Error("并发公开入口取票失败；原始错误未写日志")
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.requests != 1 {
		t.Errorf("并发初始化与缓存复用产生 %d 次 HTTP 请求，期望 1 次", client.requests)
	}
	if !client.validUA {
		t.Error("SDK 传输交付的 UA 未满足 Core 仓库名、单头、去重或 hostname 默认策略")
	}
}

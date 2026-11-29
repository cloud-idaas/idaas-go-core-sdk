//go:build integration

package integration

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

func TestLiveTokenRotationAcrossExpiry(t *testing.T) {
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_CACHE_ROTATION") != "on" {
		t.Skip("需要 IDAAS_IT_CACHE_ROTATION=on：此用例等待真实令牌跨过期点")
	}
	var cfg *config.IDaaSClientConfig
	switch os.Getenv("IDAAS_IT_ROTATION_SOURCE") {
	case "":
		cfg = loadConfig(t, "client_secret_basic")
		ensureCredentials(t, cfg)
	case "ecs":
		cfg = liveECSConfig(t)
	default:
		t.Fatal("unsupported rotation source; use the default Basic source or ecs")
	}
	factory.Reset()
	t.Cleanup(factory.Reset)
	observer := &liveRequestObserver{HttpClient: newHttpClientFromConfig(cfg), validUA: true}
	factory.GetInstance().WithHttpClient(observer) //nolint:staticcheck // HTTP injection is only exposed on the factory instance.
	if err := factory.InitWithConfig(cfg); err != nil {
		t.Fatal("真实初始化失败；原始错误未输出")
	}
	p, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal("未能取得初始化后的 Provider")
	}
	initial, err := p.GetCredential()
	if err != nil {
		t.Fatal("初始取票失败")
	}
	first, ok := initial.(*credential.IDaaSTokenResponse)
	if !ok {
		t.Fatal("Core 未返回标准令牌响应")
	}
	oldExpiry := first.ExpirationTime()
	if remaining := time.Until(oldExpiry); remaining <= 0 || remaining > 25*time.Minute {
		t.Fatal("初始有效期不在本用例的 (0,25分钟] 执行预算内")
	}
	t.Logf("ROTATION_STAGE=initial remaining_seconds=%d", int(time.Until(oldExpiry).Seconds()))
	ctx, cancel := context.WithDeadline(context.Background(), oldExpiry.Add(30*time.Second))
	defer cancel()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	rotatedBeforeExpiry := false
	for {
		select {
		case <-ctx.Done():
			t.Fatal("跨过期验证超时")
		case <-ticker.C:
			current, getErr := p.GetCredentialWithContext(ctx)
			if getErr != nil {
				t.Fatal("连续真实取票发生错误；原始错误未输出")
			}
			response, valid := current.(*credential.IDaaSTokenResponse)
			if !valid || !time.Now().Before(response.ExpirationTime()) {
				t.Fatal("交付了无效或已过期令牌")
			}
			changed := current.GetAccessToken() != initial.GetAccessToken()
			if changed && !rotatedBeforeExpiry && time.Now().Before(oldExpiry) {
				rotatedBeforeExpiry = true
				t.Log("ROTATION_STAGE=refreshed_before_old_expiry")
			}
			if !time.Now().Before(oldExpiry.Add(2 * time.Second)) {
				if !changed || !rotatedBeforeExpiry {
					t.Error("未在初始令牌过期前轮转，并在跨过期点后交付新令牌")
				}
				observer.mu.Lock()
				requests := observer.requests
				observer.mu.Unlock()
				if requests < 2 {
					t.Error("未观察到真实重新认证请求")
				}
				t.Logf("ROTATION_STAGE=crossed_old_expiry requests=%d", requests)
				return
			}
		}
	}
}

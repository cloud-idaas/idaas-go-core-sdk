// Sample: 使用 Refresh Token 续期 Access Token
//
// 场景说明：
//
//	当 Access Token 即将过期时，使用之前签发的 Refresh Token
//	直接向 token endpoint 换取新的 Access Token，无需重新认证。
//	常用于 Device Code、Authorization Code 等带 refresh_token 返回的流程。
//
// 工作流程：
// - SDK 调用 token endpoint，提交：
// grant_type = refresh_token
// refresh_token = <上一次拿到的 refresh_token>
// client_id = <应用 ID>
//
// 前置条件：
// 1. 准备完整 SDK 配置，可复用取得 Refresh Token 时的 HUMAN 配置
// 2. 已通过其它方式（如 Device Code）拿到过 refresh_token
//
// 运行方式：
//
//	cd samples
//	export IDAAS_REFRESH_TOKEN='your_refresh_token'
//	go run ./refresh-token -config /path/to/human-device.json
package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/oauth2"
)

func main() {
	configPath := flag.String("config", "", "path to IDaaS client config file; empty means use default priority")
	flag.Parse()

	// 1. 加载完整 SDK 配置；续期直接调用 oauth2，不启动 factory provider。
	reader := config.NewConfigReader()
	cfg, err := reader.LoadWithPriority(*configPath)
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	// 2. 归一化端点并校验完整配置，不触发 Device Code 登录。
	cfg.NormalizeEndpoints()
	validator := config.NewConfigValidator()
	if err = validator.Validate(cfg); err != nil {
		log.Fatalf("Configuration validation failed: %v", err)
	}

	// 3. 从环境变量获取 refresh_token
	refreshToken := os.Getenv("IDAAS_REFRESH_TOKEN")
	if refreshToken == "" {
		log.Fatal("IDAAS_REFRESH_TOKEN env var is required")
	}

	// 4. 直接调用 OAuth2TokenUtil 完成 refresh_token 续期
	tokenUtil := oauth2.NewOAuth2TokenUtil(newHttpClientFromConfig(cfg))

	fmt.Println("Refreshing access token via refresh_token grant...")
	tokenResp, err := tokenUtil.RefreshToken(
		cfg.TokenEndpoint,
		cfg.ClientId,
		refreshToken,
	)
	if err != nil {
		log.Fatalf("Failed to refresh token: %v", err)
	}

	fmt.Println("New Access Token:")
	fmt.Println(maskToken(tokenResp.GetAccessToken()))
	fmt.Printf("Token Type:    %s\n", tokenResp.GetTokenType())
	fmt.Printf("Expires In:    %d seconds\n", tokenResp.GetExpiresIn())
	if refreshToken := tokenResp.GetRefreshToken(); refreshToken != "" {
		fmt.Printf("Refresh Token: %s\n", maskToken(refreshToken))
	}
}

func newHttpClientFromConfig(cfg *config.IDaaSClientConfig) http.HttpClient {
	if cfg.HttpConfiguration == nil {
		return http.NewDefaultHttpClient(0, 0)
	}
	return http.NewDefaultHttpClientWithOptions(
		cfg.HttpConfiguration.ConnectTimeout,
		cfg.HttpConfiguration.ReadTimeout,
		cfg.HttpConfiguration.UnsafeIgnoreSSLCert,
	)
}

func maskToken(token string) string {
	if len(token) <= 12 {
		return "***"
	}
	return token[:6] + "..." + token[len(token)-6:]
}

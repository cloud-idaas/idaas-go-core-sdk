// Sample: Token Exchange (RFC 8693)
//
// 将一个 subject token 交换为新作用域的 Access Token。
//
// 用法：
//
//	cd samples
//	export IDAAS_CLIENT_SECRET='your_client_secret'
//	export IDAAS_SUBJECT_TOKEN='the_token_to_exchange'
//	go run ./token-exchange -config /path/to/client_secret_post.json
//
// 示例使用 client_secret_post；交换也支持 JWT、PCA、PKCS7 和 OIDC 客户端认证。
// 认证材料在每次交换时读取。独立交换可通过 NewTokenExchangeProvider 和请求级 Authentication 配置。
package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

func main() {
	configPath := flag.String("config", "", "path to IDaaS client config file; empty means use default priority")
	flag.Parse()

	// 1. 初始化机器凭证工厂（加载配置、幂等初始化和首次预热）。
	if err := factory.Init(*configPath); err != nil {
		log.Fatalf("Failed to initialize factory: %v", err)
	}

	// 2. 从环境变量获取 subject token（要被交换的原始 token）
	subjectToken := os.Getenv("IDAAS_SUBJECT_TOKEN")
	if subjectToken == "" {
		log.Fatal("IDAAS_SUBJECT_TOKEN env var is required")
	}

	// 3. 获取 token exchange provider；认证材料在每次交换时读取。
	tokenExchangeProvider, err := factory.GetIDaaSTokenExchangeCredentialProvider()
	if err != nil {
		log.Fatalf("Failed to create token exchange provider: %v", err)
	}

	// 4. 执行 token exchange
	fmt.Println("Performing RFC 8693 token exchange...")
	cred, err := tokenExchangeProvider.ExchangeToken(provider.TokenExchangeRequest{
		SubjectToken: subjectToken,
	})
	if err != nil {
		log.Fatalf("Failed to exchange token: %v", err)
	}

	fmt.Println("Exchanged Access Token:")
	fmt.Println(maskToken(cred.GetAccessToken()))
	fmt.Printf("Token Type:    %s\n", cred.GetTokenType())
	fmt.Printf("Expires In:    %d seconds\n", cred.GetExpiresIn())
}

func maskToken(token string) string {
	if len(token) <= 12 {
		return "***"
	}
	return token[:6] + "..." + token[len(token)-6:]
}

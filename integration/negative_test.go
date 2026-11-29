//go:build integration

// 负面路径集成用例——此前全部场景都是 happy path，真实环境的错误分类
// （服务端 OAuth2 标准错误 → SDK 结构化错误）与凭证不泄漏只有 mock 单测背书。
package integration

import (
	stderrors "errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	idaaserrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

// Separate semantic rejection from the exact EIAM-code assertion below. EIAM
// returns an invalid_client extension code; preserve that code, do not
// normalize it or accept a network failure as successful credential rejection.
func TestWrongSecretRejectedWithOAuthMetadata(t *testing.T) {
	skipIfIntegrationDisabled(t)
	cfg := loadConfig(t, "client_secret_basic")
	ensureCredentials(t, cfg)
	control, err := newProvider(cfg).GetCredential()
	if err != nil {
		t.Fatal("同链路有效凭据对照失败，不能验证错误密钥")
	}
	assertCredential(t, control, cfg.Scope)
	const wrongSecret = "synthetic-live-negative-secret"
	t.Setenv(cfg.AuthnConfiguration.ClientSecretEnvVarName, wrongSecret)
	_, err = newProvider(cfg).GetCredential()
	if err == nil {
		t.Fatal("错误密钥未被拒绝")
	}
	var oauthErr *idaaserrors.OAuth2Error
	if !stderrors.As(err, &oauthErr) || oauthErr == nil {
		t.Fatal("未交付结构化 OAuth 错误；网络错误不能代替凭据拒绝")
	}
	if oauthErr.HTTPStatus != 400 && oauthErr.HTTPStatus != 401 {
		t.Errorf("凭据拒绝的 HTTP 状态为 %d", oauthErr.HTTPStatus)
	}
	code := oauthErr.OAuthCode
	if code != "invalid_client" && !strings.HasPrefix(code, "invalid_client.") && !strings.HasPrefix(code, "invalid_client_") {
		t.Error("未返回预期的客户端认证失败错误类别；原始错误码未打印")
	}
	if strings.Contains(err.Error(), wrongSecret) {
		t.Error("SDK 常规错误字符串泄漏了测试密钥")
	}
}

// TestWrongClientSecretInvalidClient 用一把注入的假 client_secret 打真实 endpoint：
//
//  1. 必须返回 HTTP 400 和 invalid_client_credential；这是 EIAM2
//     ErrorMessageCode.INVALID_CLIENT_CREDENTIAL 及 Basic 密钥校验的实际契约。
//     SDK 应原样保留服务端错误码，不应改写成 RFC 的通用 invalid_client。
//  2. 错误文本与 describeError 摊平结果都不得出现注入的假 secret。
//
// 环境噪音防御：返回 DNS/连接类错误说明 endpoint 不可达，与凭证校验无关，skip 而非 FAIL
// ——与其它用例"不把环境问题当代码问题"的探活思路一致。
func TestWrongClientSecretInvalidClient(t *testing.T) {
	skipIfIntegrationDisabled(t)

	cfg := loadConfig(t, "client_secret_basic")
	ensureCredentials(t, cfg)
	skipIfEnvironmentUnavailable(t, cfg)
	if cfg.AuthnConfiguration.ClientSecretEnvVarName == "" {
		t.Skip("配置未声明 clientSecretEnvVarName，无法构造错误凭证场景")
	}

	// 取票在每次请求时读环境变量（SDK 设计支持凭证轮换无需重建 provider），
	// 因此在 newProvider 之前注入假 secret 即可让真实请求带上错误凭证。
	bogus := fmt.Sprintf("bogus-secret-for-integration-%d", time.Now().UnixNano())
	t.Setenv(cfg.AuthnConfiguration.ClientSecretEnvVarName, bogus)

	_, err := newProvider(cfg).GetCredential()
	if err == nil {
		t.Fatal("错误 client_secret 居然换票成功——服务端未校验凭证，或配置指向的不是真实实例")
	}

	for _, code := range []string{constants.DnsLookupFailed, constants.ConnectTimeOut} {
		if idaaserrors.HasCode(err, code) {
			t.Skipf("endpoint 不可达（%s），无法验证 invalid_client: %v", code, err)
		}
	}

	const invalidClientCredential = "invalid_client_credential"
	var oauthErr *idaaserrors.OAuth2Error
	if !stderrors.As(err, &oauthErr) || oauthErr.HTTPStatus != 400 || oauthErr.OAuthCode != invalidClientCredential || !idaaserrors.HasCode(err, invalidClientCredential) {
		t.Error("未保留 EIAM2 的 HTTP 400 结构化凭据错误及精确错误码；原始错误未输出")
	}

	if strings.Contains(err.Error(), bogus) {
		t.Errorf("error 文本泄漏 client_secret: %s", err.Error())
	}
	if strings.Contains(describeError(err), bogus) {
		t.Errorf("describeError 泄漏 client_secret: %s", describeError(err))
	}
	t.Logf("✅ 错误凭证正确拒绝且未泄漏 secret: %s", describeError(err))
}

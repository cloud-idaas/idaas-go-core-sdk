//go:build integration

package integration

import (
	"errors"
	"strings"
	"testing"

	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

func TestPrivateKeyJwtUnregisteredKeyRejected(t *testing.T) {
	skipIfIntegrationDisabled(t)
	validCfg := loadConfig(t, "private_key_jwt")
	invalidCfg := loadConfig(t, "private_key_jwt_unregistered")
	ensureCredentials(t, validCfg)
	ensureCredentials(t, invalidCfg)
	if invalidCfg.InstanceId != validCfg.InstanceId || invalidCfg.ClientId != validCfg.ClientId || invalidCfg.TokenEndpoint != validCfg.TokenEndpoint {
		t.Fatal("未登记私钥场景必须与成功对照使用同一实例、应用和端点")
	}
	control, err := newProvider(validCfg).GetCredential()
	if err != nil {
		t.Fatal("合法 RSA 私钥对照失败")
	}
	assertCredential(t, control, validCfg.Scope)
	_, err = newProvider(invalidCfg).GetCredential()
	var oauthErr *sdkerrors.OAuth2Error
	if err == nil || !errors.As(err, &oauthErr) || oauthErr == nil || (oauthErr.HTTPStatus != 400 && oauthErr.HTTPStatus != 401 && oauthErr.HTTPStatus != 403) {
		t.Fatal("未观察到服务端对未登记私钥的结构化拒绝")
	}
	if !strings.HasPrefix(oauthErr.OAuthCode, "invalid_client") {
		t.Error("未登记私钥未被分类为客户端认证失败")
	}
}

func TestPCAInvalidCertificatesRejected(t *testing.T) {
	skipIfIntegrationDisabled(t)
	controlCfg := loadConfig(t, "pca")
	ensureCredentials(t, controlCfg)
	for _, variant := range []string{"untrusted", "expired", "wrong_subject"} {
		t.Run(variant, func(t *testing.T) {
			cfg := loadConfig(t, "pca_"+variant)
			ensureCredentials(t, cfg)
			if cfg.InstanceId != controlCfg.InstanceId || cfg.ClientId != controlCfg.ClientId || cfg.TokenEndpoint != controlCfg.TokenEndpoint {
				t.Fatal("负向证书必须与成功对照使用同一实例、应用和端点")
			}
			control, err := newProvider(controlCfg).GetCredential()
			if err != nil {
				t.Fatal("同链路合法 PCA 对照失败；不能把环境故障判为证书拒绝")
			}
			assertCredential(t, control, controlCfg.Scope)
			_, err = newProvider(cfg).GetCredential()
			if err == nil {
				t.Fatal("非法 PCA 材料被接受")
			}
			var oauthErr *sdkerrors.OAuth2Error
			if !errors.As(err, &oauthErr) || oauthErr == nil || (oauthErr.HTTPStatus != 400 && oauthErr.HTTPStatus != 401 && oauthErr.HTTPStatus != 403) {
				t.Fatal("未观察到服务端结构化认证拒绝；本地或网络错误不能代替信任校验")
			}
			if !strings.HasPrefix(oauthErr.OAuthCode, "invalid_client") && oauthErr.OAuthCode != "access_denied" {
				t.Error("拒绝错误不属于预期认证类别；原始响应未打印")
			}
		})
	}
}

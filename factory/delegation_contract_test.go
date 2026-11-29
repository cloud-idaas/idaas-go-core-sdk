package factory_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	"github.com/cloud-idaas/idaas-go-core-sdk/oauth2"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

// Verify public transport contracts only; synthetic actors do not establish
// backend signature/trust acceptance or the contents of a real act chain.
func TestPublicDelegationAndNestedExchangeContract(t *testing.T) {
	const accessType = "urn:ietf:params:oauth:token-type:access_token"
	forms := make(chan url.Values, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			t.Error("交换未使用 POST 表单")
		}
		if err := r.ParseForm(); err != nil {
			t.Error("交换表单无法解析")
		}
		forms <- r.PostForm
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(&credential.IDaaSTokenResponse{
			AccessToken: "synthetic-delegated-token-" + r.PostForm.Get("actor_token"),
			TokenType:   "Bearer", ExpiresIn: 300, IssuedTokenType: accessType, Scope: "read",
		}); err != nil {
			t.Error("测试响应写入失败")
		}
	}))
	defer server.Close()
	p, err := factory.NewTokenExchangeProvider(&config.IDaaSClientConfig{
		TokenEndpoint: server.URL, AllowInsecureEndpoint: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	auth := &oauth2.ClientAuthentication{Form: url.Values{"client_id": {"synthetic-client"}}}
	req := provider.TokenExchangeRequest{
		SubjectToken: "synthetic-original-subject", SubjectTokenType: accessType,
		ActorToken: "agent-one", ActorTokenType: constants.TokenTypeAGIActorToken,
		RequestedTokenType: accessType, Scope: "urn:contract|read", Audience: "urn:contract", Authentication: auth,
	}
	first, err := p.ExchangeToken(req)
	if err != nil {
		t.Fatal(err)
	}
	req.SubjectToken, req.ActorToken = first.GetAccessToken(), "agent-two"
	second, err := p.ExchangeToken(req)
	if err != nil {
		t.Fatal(err)
	}
	for i, subject := range []string{"synthetic-original-subject", first.GetAccessToken()} {
		form := <-forms
		actor := []string{"agent-one", "agent-two"}[i]
		if form.Get("subject_token") != subject || form.Get("actor_token") != actor ||
			form.Get("actor_token_type") != "urn:cloud:idaas:params:oauth:token-type:agi:actor-token" ||
			form.Get("subject_token_type") != accessType || form.Get("requested_token_type") != accessType ||
			form.Get("scope") != req.Scope || form.Get("audience") != req.Audience ||
			form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" {
			t.Fatal("公开入口未完整透传首层/嵌套委托参数")
		}
	}
	if first.GetAccessToken() == second.GetAccessToken() || first.GetAccessToken() != req.SubjectToken {
		t.Fatal("交换结果未独立交付，或嵌套调用改写了上次结果")
	}
}

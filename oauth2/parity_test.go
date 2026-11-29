package oauth2

import (
	"context"
	"net/url"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

func TestExchangeExtensionAndIssuedTypeContract(t *testing.T) {
	response := &domain.HttpResponse{StatusCode: 200, Body: []byte(`{"access_token":"token","token_type":"bearer","expires_in":60,"issued_token_type":"issued"}`)}
	client := &MockHttpClient{Response: response}
	u := NewOAuth2TokenUtil(client)
	auth := ClientAuthentication{Form: url.Values{"custom": {"auth"}}}
	r, e := u.TokenExchangeWithParametersWithContext(context.Background(), "https://token", auth, TokenExchangeParameters{SubjectToken: "subject", SubjectTokenType: "type", ActorToken: "actor", ActorTokenType: "actor-type", RequestedTokenType: "requested", Scope: "scope", Audience: "aud", AdditionalForm: url.Values{"resource": {"one", "two"}}})
	if e != nil || r.IssuedTokenType != "issued" || r.TokenType != "Bearer" {
		t.Fatal(r, e)
	}
	for _, key := range []string{"scope", "client_id", "subject_token", "audience", "custom"} {
		if _, e = u.TokenExchangeWithParametersWithContext(context.Background(), "https://token", auth, TokenExchangeParameters{SubjectToken: "subject", SubjectTokenType: "type", AdditionalForm: url.Values{key: {"override"}}}); e == nil {
			t.Fatal("reserved key accepted", key)
		}
	}
	response.Body = []byte(`{"access_token":"token","token_type":"Bearer","expires_in":60}`)
	if _, e = u.TokenExchangeWithClientAuthWithContext(context.Background(), "https://token", auth, "subject", "type", "", "", "", ""); !sdkerrors.HasCode(e, constants.IssuedTokenTypeNotFound) {
		t.Fatal(e)
	}
	if BasicAuthHeader("客户+id", "p:a ss+%") != "Basic 5a6i5oi3K2lkOnA6YSBzcysl" {
		t.Fatal("raw UTF8 basic contract")
	}
}

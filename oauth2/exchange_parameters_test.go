package oauth2

import (
	"context"
	"net/url"
	"reflect"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
)

type exchangeRequestCapture struct {
	MockHttpClient
	request *domain.HttpRequest
}

func (c *exchangeRequestCapture) ExecuteContext(ctx context.Context, request *domain.HttpRequest) (*domain.HttpResponse, error) {
	c.request = request
	return c.MockHttpClient.ExecuteContext(ctx, request)
}

func TestExchangeParametersPreserveNamedFields(t *testing.T) {
	client := &exchangeRequestCapture{MockHttpClient: MockHttpClient{Response: createSuccessTokenResponse(t)}}
	util := NewOAuth2TokenUtil(client)
	auth := ClientAuthentication{Form: url.Values{"client_id": {"client"}}, Headers: map[string]string{"Authorization": "explicit"}}
	params := TokenExchangeParameters{
		SubjectToken: "subject", SubjectTokenType: "subject-type",
		ActorToken: "actor", ActorTokenType: "actor-type", RequestedTokenType: "requested-type",
		Scope: "aud|read aud|write", Audience: "target", AdditionalForm: url.Values{"resource": {"first", "second"}},
	}
	if _, err := util.TokenExchangeWithParametersWithContext(context.Background(), "https://token.example.com", auth, params); err != nil {
		t.Fatal(err)
	}
	got, err := url.ParseQuery(client.request.Body.(string))
	if err != nil {
		t.Fatal(err)
	}
	want := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "client_id": {"client"},
		"subject_token": {"subject"}, "subject_token_type": {"subject-type"},
		"actor_token": {"actor"}, "actor_token_type": {"actor-type"}, "requested_token_type": {"requested-type"},
		"scope": {"aud|read aud|write"}, "audience": {"target"}, "resource": {"first", "second"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("encoded parameter names or values differ")
	}
	if client.request.URL != "https://token.example.com" || client.request.Headers["Authorization"] != "explicit" {
		t.Fatal("endpoint or authentication changed")
	}
	if !reflect.DeepEqual(auth.Form, url.Values{"client_id": {"client"}}) || !reflect.DeepEqual(params.AdditionalForm, url.Values{"resource": {"first", "second"}}) {
		t.Fatal("caller-owned parameters changed")
	}
}

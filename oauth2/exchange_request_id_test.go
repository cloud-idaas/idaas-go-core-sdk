package oauth2

import (
	"context"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

func TestExchangeValidationRetainsRequestID(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		headers    map[string][]string
	}{
		{"header", `{"access_token":"token","token_type":"Bearer","expires_in":60}`, map[string][]string{"X-Request-Id": {"request-test"}}},
		{"body", `{"access_token":"token","token_type":"Bearer","expires_in":60,"request_id":"request-test"}`, nil},
		{"blank", `{"access_token":"token","token_type":"Bearer","expires_in":60,"issued_token_type":" "}`, map[string][]string{"X-Ca-Request-Id": {"request-test"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := NewOAuth2TokenUtil(&MockHttpClient{Response: &domain.HttpResponse{StatusCode: 200, Headers: tc.headers, Body: []byte(tc.body)}})
			_, err := u.TokenExchangeWithClientAuthWithContext(context.Background(), "https://token", ClientAuthentication{}, "subject", "type", "", "", "", "")
			if !sdkerrors.HasCode(err, constants.IssuedTokenTypeNotFound) || sdkerrors.RequestIdOf(err) != "request-test" {
				t.Fatalf("code/request ID not preserved: %v (%q)", err, sdkerrors.RequestIdOf(err))
			}
		})
	}
}
func TestResponseValidationCallbackRetainsRequestID(t *testing.T) {
	u := NewOAuth2TokenUtil(&MockHttpClient{Response: &domain.HttpResponse{StatusCode: 200, Headers: map[string][]string{"X-Request-Id": {"callback-test"}}, Body: []byte(`{"access_token":"token","token_type":"Bearer","expires_in":60}`)}})
	var response credential.IDaaSTokenResponse
	err := u.postFormWithValidation(context.Background(), "https://token", "", nil, &response, func(*credential.IDaaSTokenResponse) error {
		return sdkerrors.NewCredentialError(constants.InvalidExpiresAt, "expired before delivery", nil)
	})
	if !sdkerrors.HasCode(err, constants.InvalidExpiresAt) || sdkerrors.RequestIdOf(err) != "callback-test" {
		t.Fatalf("callback request ID missing: %v", err)
	}
}

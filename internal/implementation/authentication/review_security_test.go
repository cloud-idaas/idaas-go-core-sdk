package authentication

import (
	"context"
	"strings"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/oauth2"
)

func TestReviewDeviceAuthorizationPendingCompatibility(t *testing.T) {
	const secret = "synthetic-opaque-only-for-tests"
	for _, tc := range []struct {
		name, body      string
		status          int
		custom, success bool
	}{
		{"non-standard-pending", "authorization pending " + secret, 400, false, true},
		{"custom-pending", "authorization pending", 400, true, true},
		{"non-pending", secret, 400, false, false},
		{"server-failure", "authorization pending " + secret, 500, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			polls := 0
			mock := &mockAuthHttpClient{executeFn: func(req *domain.HttpRequest) (*domain.HttpResponse, error) {
				if req.URL == "https://device.example.com" {
					return &domain.HttpResponse{StatusCode: 200, Body: makeBoundaryDeviceCodeJSON("synthetic-device", 10, 1)}, nil
				}
				polls++
				if polls == 1 {
					if tc.custom {
						return nil, sdkerrors.NewHttpError(constants.ClientError, tc.body, tc.status, nil)
					}
					return &domain.HttpResponse{StatusCode: tc.status, Body: []byte(tc.body)}, nil
				}
				return &domain.HttpResponse{StatusCode: 200, Body: makeBoundaryTokenJSON("synthetic-token", "synthetic-refresh", 3600)}, nil
			}}
			p := &HumanFederatedOidcTokenProvider{clientId: "synthetic-client", tokenEndpoint: "https://token.example.com", deviceAuthorizationEndpoint: "https://device.example.com", httpClient: mock, oauth2Util: oauth2.NewOAuth2TokenUtil(mock)}
			token, err := p.getTokenWithDeviceAuthorization(context.Background())
			if tc.success {
				if err != nil || token == nil || polls != 2 {
					t.Fatalf("pending response did not continue polling: calls=%d err=%v", polls, err)
				}
			} else if err == nil || token != nil || polls != 1 || strings.Contains(err.Error(), secret) {
				t.Fatal("failed response was retried or exposed its body")
			}
		})
	}
}

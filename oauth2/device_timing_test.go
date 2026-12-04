package oauth2_test

import (
	"context"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/oauth2"
)

type deviceTimingHTTP struct {
	sdkhttp.HttpClient
	body string
}

func (c *deviceTimingHTTP) Execute(r *domain.HttpRequest) (*domain.HttpResponse, error) {
	return c.ExecuteContext(context.Background(), r)
}
func (c *deviceTimingHTTP) ExecuteContext(context.Context, *domain.HttpRequest) (*domain.HttpResponse, error) {
	return &domain.HttpResponse{StatusCode: 200, Body: []byte(c.body)}, nil
}

func TestDeviceTimingDistinguishesOmissionFromInvalidZero(t *testing.T) {
	for _, field := range []string{"expires_in", "expires_at", "interval"} {
		for _, value := range []string{"0", "-1", "1", "null"} {
			t.Run(field+"="+value, func(t *testing.T) {
				client := &deviceTimingHTTP{body: `{"device_code":"synthetic","` + field + `":` + value + `}`}
				response, err := oauth2.NewOAuth2TokenUtil(client).GetDeviceCode("https://login.invalid/device", "human", "openid offline_access")
				if value == "0" || value == "-1" || value == "null" {
					if response != nil || !sdkerrors.HasCode(err, "InvalidDeviceCodeResponse") {
						t.Fatalf("invalid timing was accepted: %v", err)
					}
				} else if err != nil || response == nil {
					t.Fatalf("valid optional timing was rejected: %v", err)
				}
			})
		}
	}
	response, err := oauth2.NewOAuth2TokenUtil(&deviceTimingHTTP{body: `{"device_code":"synthetic"}`}).GetDeviceCode("https://login.invalid/device", "human", "openid offline_access")
	if err != nil || response == nil || response.ExpiresIn != 0 || response.Interval != 0 {
		t.Fatalf("omitted timing should retain default selection: %v", err)
	}
}

package oauth2

import (
	"encoding/json"
	stderrors "errors"
	"strconv"
	"strings"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

func TestReviewOAuthErrorsDoNotReflectResponsePayload(t *testing.T) {
	const secret = "synthetic-opaque-secret-only-for-tests"
	for _, status := range []int{400, 500} {
		for _, tc := range []struct {
			name, body string
			oauth      bool
		}{
			{"json", `{"client_secret":"` + secret + `"}`, false},
			{"nested", `{"nested":{"actor_token":"` + secret + `"}}`, false},
			{"text", secret, false},
			{"truncated-json", `{"password":"` + secret, false},
			{"standard", reviewErrorJSON("invalid_client", `error {"client_secret":"`+secret+`"}`), true},
			{"unlabeled", reviewErrorJSON("invalid_client", secret), true},
			{"code", reviewErrorJSON(secret, "diagnostic"), true},
		} {
			t.Run(tc.name+strconv.Itoa(status), func(t *testing.T) {
				err := parseOAuth2Error(&domain.HttpResponse{StatusCode: status, Headers: map[string][]string{"X-Request-Id": {"synthetic-request-id"}}, Body: []byte(tc.body)})
				if err == nil || strings.Contains(err.Error(), secret) {
					t.Fatal("response payload leaked into the error summary")
				}
				var oauthErr *sdkerrors.OAuth2Error
				if stderrors.As(err, &oauthErr) != tc.oauth {
					t.Fatal("error classification changed")
				}
				var withID interface{ RequestId() string }
				if !stderrors.As(err, &withID) || withID.RequestId() != "synthetic-request-id" {
					t.Fatal("request ID lost")
				}
				if tc.oauth && tc.name != "code" && !strings.Contains(oauthErr.FullDescription(), secret) {
					t.Fatal("explicit diagnostics were lost")
				}
				if !tc.oauth {
					var httpErr *sdkerrors.HttpError
					if !stderrors.As(err, &httpErr) || httpErr.RawBody != tc.body || strings.Contains(httpErr.ErrorMessage(), secret) {
						t.Fatal("non-standard diagnostics or safe summary lost")
					}
				}
				var serverErr *sdkerrors.ServerError
				if stderrors.As(err, &serverErr) && strings.Contains(serverErr.Message, secret) {
					t.Fatal("response leaked into ServerError.Message")
				}
			})
		}
	}
}

func reviewErrorJSON(code, description string) string {
	value, _ := json.Marshal(map[string]string{"error": code, "error_description": description})
	return string(value)
}

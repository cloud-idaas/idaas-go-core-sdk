package oauth2

import (
	"context"
	stderrors "errors"
	"strings"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

func TestPopHttp200Embedded401_RejectedAsClientOAuth2Error(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"string code 401", `{"code":"401","message":"Http request signature verify failed!"}`},
		{"numeric code 401", `{"code":401,"message":"Http request signature verify failed!"}`},
		{"Pascal Code 401", `{"Code":"401","Message":"Http request signature verify failed!","RequestId":"reqpre_pop_body"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &MockHttpClient{
				Response: &domain.HttpResponse{
					StatusCode: 200,
					Headers: map[string][]string{
						"X-IDaaS-Request-Id": {"reqpre_pop_header"},
						"Retry-After":        {"4"},
					},
					Body: []byte(tc.body),
				},
			}
			u := NewOAuth2TokenUtil(mock)
			resp, err := u.GetTokenByClientCredentialsWithContext(
				context.Background(),
				"https://idaas.example.com/oauth2/token",
				"client-1",
				"secret-1",
				"api://example|read",
			)
			if resp != nil || err == nil {
				t.Fatalf("expected POP 200 code=401 to fail, got resp=%v err=%v", resp, err)
			}
			var serverErr *sdkerrors.ServerError
			if stderrors.As(err, &serverErr) {
				t.Fatalf("POP 200 code=401 must not be ServerError: %T", err)
			}
			var oauthErr *sdkerrors.OAuth2Error
			if !stderrors.As(err, &oauthErr) {
				t.Fatalf("expected *OAuth2Error, got %T: %v", err, err)
			}
			if oauthErr.HTTPStatus != 401 || oauthErr.ErrorCode() != "401" {
				t.Fatalf("status=%d code=%q, want 401 / \"401\"", oauthErr.HTTPStatus, oauthErr.ErrorCode())
			}
			if m := retry.FromError(err); m.HTTPStatus() != 401 || m.ParseResult() != "valid" {
				t.Fatal("embedded 401 lost effective status or retry metadata", m)
			}
			wantReqID := "reqpre_pop_header"
			if strings.Contains(tc.body, "reqpre_pop_body") {
				wantReqID = "reqpre_pop_body"
			}
			if sdkerrors.RequestIdOf(err) != wantReqID {
				t.Fatalf("RequestId = %q, want %q", sdkerrors.RequestIdOf(err), wantReqID)
			}
			if strings.Contains(err.Error(), "signature verify failed") {
				t.Fatalf("raw POP message leaked into automatic summary: %s", err.Error())
			}
			classified := sdkerrors.Classify(err)
			if classified.Kind != sdkerrors.ErrorKindAuthDenied || classified.IsRetryable || classified.StatusCode != 401 {
				t.Fatalf("unexpected classification: %+v", classified)
			}
		})
	}
}

func TestSimulatedClassificationConflicts(t *testing.T) {
	for _, c := range []struct {
		status               int
		code                 string
		kind                 sdkerrors.ErrorKind
		throttled, retryable bool
	}{
		{503, "IAM.0003", sdkerrors.ErrorKindAuthDenied, false, false},
		{503, "APIGW.0308", sdkerrors.ErrorKindThrottling, true, true},
		{503, "IAM.0001", sdkerrors.ErrorKindTokenRejected, false, false},
		{503, "IAM.Unknown", sdkerrors.ErrorKindTransient, false, true},
		{429, "access_denied", sdkerrors.ErrorKindThrottling, true, true},
		{500, "UnauthorizedOperation", sdkerrors.ErrorKindAuthDenied, false, false},
	} {
		err := parseOAuth2Error(&domain.HttpResponse{StatusCode: c.status, Body: []byte(`{"error":"` + c.code + `","requestId":"reqpre_test"}`)})
		var server *sdkerrors.ServerError
		var client *sdkerrors.OAuth2Error
		if stderrors.As(err, &server) != (c.status >= 500) || (c.status < 500 && !stderrors.As(err, &client)) {
			t.Fatalf("%s: wrong type %T", c.code, err)
		}
		got := sdkerrors.Classify(sdkerrors.NewCacheError("Wrapper", "", err))
		if got.StatusCode != c.status || got.ErrorCode != c.code || got.Kind != c.kind || got.IsRetryable != c.retryable || got.IsThrottling != c.throttled || got.RequestId != "reqpre_test" {
			t.Fatalf("%s: %+v", c.code, got)
		}
	}
}

func TestRequestIdAndBoundedErrorCode_MultiEnvHeadersAndEmptyBody(t *testing.T) {
	// 1. POP 400 Throttling.User with X-IDaaS-Request-Id: reqpre_*
	throttledErr := parseOAuth2Error(&domain.HttpResponse{
		StatusCode: 400,
		Headers: map[string][]string{
			"x-idaas-request-id": {"reqpre_20261218_01"},
			"X-Acs-Request-Id":   {"acs-fallback"},
		},
		Body: []byte(`{"Code":"Throttling.User","Message":"User flow control secret=abc"}`),
	})
	var oauthErr *sdkerrors.OAuth2Error
	if !stderrors.As(throttledErr, &oauthErr) || oauthErr.ErrorCode() != "Throttling.User" {
		t.Fatalf("expected Throttling.User OAuth2Error, got %T %v", throttledErr, throttledErr)
	}
	if sdkerrors.RequestIdOf(throttledErr) != "reqpre_20261218_01" {
		t.Fatalf("RequestId = %q, want reqpre_20261218_01", sdkerrors.RequestIdOf(throttledErr))
	}
	if strings.Contains(throttledErr.Error(), "secret=abc") {
		t.Fatalf("Error() leaked message: %s", throttledErr.Error())
	}

	// 2. Empty body and HTML body still extract X-IDaaS-Request-Id / X-Acs-Request-Id across reqdaily_ / reqzdaily_
	for _, tc := range []struct {
		name     string
		status   int
		header   string
		reqId    string
		body     string
		wantCode string
	}{
		{"empty 502 idaas header", 502, "X-IDaaS-Request-Id", "reqdaily_empty_502", "", constants.ServerError},
		{"html 503 acs header", 503, "X-Acs-Request-Id", "reqzdaily_html_503", "<html>503</html>", constants.ServerError},
		{"unbounded prose error 400", 400, "X-IDaaS-Request-Id", "req_prose_400", `{"error":"free text sentence with spaces"}`, constants.OAuth2Failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := parseOAuth2Error(&domain.HttpResponse{
				StatusCode: tc.status,
				Headers: map[string][]string{
					tc.header: {tc.reqId},
				},
				Body: []byte(tc.body),
			})
			if sdkerrors.RequestIdOf(err) != tc.reqId {
				t.Fatalf("RequestId = %q, want %q", sdkerrors.RequestIdOf(err), tc.reqId)
			}
			var ie sdkerrors.IDaaSError
			if !stderrors.As(err, &ie) || ie.ErrorCode() != tc.wantCode {
				t.Fatalf("ErrorCode = %v, want %q", err, tc.wantCode)
			}
			if strings.Contains(err.Error(), "free text") || strings.Contains(err.Error(), "<html>") {
				t.Fatalf("raw body leaked into summary: %s", err.Error())
			}
		})
	}
}

func TestWireCodeSkipsOnlyUnsupportedCandidateTypes(t *testing.T) {
	for _, prefix := range []string{"{}", "false", "[]", "299", "600", "429.5", "null", `""`, `"unsafe value"`} {
		response := &domain.HttpResponse{StatusCode: 503, Body: []byte(`{"error":` + prefix + `,"Code":"Throttling"}`)}
		err := parseOAuth2Error(response)
		var server *sdkerrors.ServerError
		if !stderrors.As(err, &server) || server.StatusCode != 503 {
			t.Fatalf("%s lost HTTP boundary: %v", prefix, err)
		}
		got := sdkerrors.Classify(err)
		if prefix == `"unsafe value"` {
			if got.IsThrottling || strings.Contains(err.Error(), "unsafe") {
				t.Fatal("non-empty strings must pass validation before use")
			}
		} else if !got.IsThrottling || got.ErrorCode != "Throttling" {
			t.Fatalf("%s masked a valid later code: %+v", prefix, got)
		}
	}
}

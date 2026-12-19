package oauth2

import (
	"context"
	stderrors "errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

func checkTransportFailure(t *testing.T, err, original error, forbidden ...string) {
	t.Helper()
	var detail *sdkerrors.HttpError
	if !stderrors.As(err, &detail) || !stderrors.Is(err, original) {
		t.Fatal("expected an HTTP failure with the original cause")
	}
	for _, value := range []interface{}{err, *detail, detail.Cause, detail.ErrorMessage(), fmt.Errorf("wrapped: %w", err)} {
		for _, format := range []string{"%s", "%v", "%+v", "%#v"} {
			text := fmt.Sprintf(format, value)
			for _, marker := range forbidden {
				if strings.Contains(text, marker) {
					t.Fatalf("%s exposed transport diagnostics", format)
				}
			}
		}
	}
}

func TestTokenTransportFailureRedaction(t *testing.T) {
	const endpoint = "https://example.test/token"
	const secret, token, assertion = "fixture-secret", "fixture-token", "fixture-assertion"
	diagnostic := secret + " " + token + " " + assertion
	t.Run("legacy", func(t *testing.T) {
		source := stderrors.New(diagnostic)
		u := NewOAuth2TokenUtil(&MockHttpClient{Error: source})
		_, err := u.GetTokenByClientCredentials(endpoint, "client", secret, "")
		checkTransportFailure(t, err, source, secret, token, assertion)
		if sdkerrors.IsRetryable(err) {
			t.Fatal("opaque errors must not trigger retries")
		}
	})
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		t.Run(cause.Error(), func(t *testing.T) {
			source := &url.Error{Op: "POST", URL: endpoint + "?" + diagnostic, Err: cause}
			u := NewOAuth2TokenUtil(&MockHttpClient{Error: source})
			_, err := u.GetTokenByClientCredentials(endpoint, "client", secret, "")
			checkTransportFailure(t, err, source, secret, token, assertion)
			var original *url.Error
			if !stderrors.As(err, &original) || original != source || !stderrors.Is(err, cause) || sdkerrors.IsRetryable(err) != (cause == context.DeadlineExceeded) {
				t.Fatal("context or URL cause lost")
			}
		})
	}
	t.Run("invalid diagnostic fields", func(t *testing.T) {
		m := internalretry.Parse(403, nil, time.Now(), 0)
		source := sdkerrors.NewHttpError(diagnostic, diagnostic, 403, nil)
		u := NewOAuth2TokenUtil(receiveSnapshotClient{MockHttpClient: &MockHttpClient{Error: source}, metadata: m})
		_, err := u.GetTokenByClientCredentials(endpoint, "client", secret, "")
		checkTransportFailure(t, err, source, secret, token, assertion)
		if result := sdkerrors.Classify(err); result.Kind != sdkerrors.ErrorKindAuthDenied || result.IsRetryable {
			t.Fatal("redaction changed HTTP 403 classification")
		}
	})
	m := internalretry.Parse(503, map[string][]string{"Retry-After": {"2"}}, time.Now(), 0)
	typed := sdkerrors.NewHttpError("ReadTimeOut", diagnostic, 503, stderrors.New(secret)).WithRequestId("req_fixture")
	for _, source := range []error{stderrors.New(diagnostic), typed} {
		t.Run(fmt.Sprintf("snapshot/%T", source), func(t *testing.T) {
			u := NewOAuth2TokenUtil(receiveSnapshotClient{MockHttpClient: &MockHttpClient{Error: source}, metadata: m})
			_, err := u.GetTokenByClientCredentials(endpoint, "client", secret, "")
			checkTransportFailure(t, err, source, secret, token, assertion)
			c := sdkerrors.Classify(err)
			if retry.FromError(err) != m || c.StatusCode != 503 || !c.IsRetryable {
				t.Fatal("lost original retry snapshot")
			}
			if source == typed && (c.RequestId != "req_fixture" || c.ErrorCode != typed.Code || typed.Message != diagnostic || retry.FromError(typed) != (retry.Metadata{})) {
				t.Fatal("lost diagnostics or mutated input")
			}
		})
	}
}

func TestTokenTransportFailureDiagnostics(t *testing.T) {
	const invalidCode, invalidID = "9fixture-secret", "secret=value"
	const message = "synthetic untrusted diagnostic"
	for _, source := range []error{
		sdkerrors.NewHttpError(invalidCode, message, 401, nil).WithRequestId(invalidID),
		sdkerrors.NewServerError("ServerError", message, 0, nil),
		sdkerrors.NewClientError("ClientError", message, nil),
		fmt.Errorf("wrapped: %w", sdkerrors.NewServerError("ServerError", message, 0, nil)),
		fmt.Errorf("wrapped: %w", sdkerrors.NewClientError("ClientError", message, nil)),
	} {
		t.Run(fmt.Sprintf("%T", source), func(t *testing.T) {
			u := NewOAuth2TokenUtil(&MockHttpClient{Error: source})
			_, err := u.GetTokenByClientCredentials("https://example.test/token", "client", "fixture", "")
			before, after := sdkerrors.Classify(source), sdkerrors.Classify(err)
			if before.Kind != after.Kind || before.IsRetryable != after.IsRetryable || before.StatusCode != after.StatusCode {
				t.Error("transport classification changed")
			}
			if !stderrors.Is(err, source) || strings.Contains(err.Error(), message) || strings.Contains(err.Error(), invalidCode) || !sdkerrors.IsBoundedErrorCode(after.ErrorCode) {
				t.Error("unsafe transport diagnostics or missing explicit cause")
			}
			if after.RequestId != "" || sdkerrors.RequestIdOf(err) != "" || sdkerrors.RequestIdOf(sdkerrors.NewCacheError("Cache", "safe", err)) != "" {
				t.Error("untrusted request ID escaped the transport boundary")
			}
		})
	}
}

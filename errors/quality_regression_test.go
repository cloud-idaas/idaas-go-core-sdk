package errors_test

import (
	stderrors "errors"
	"fmt"
	"strings"
	"syscall"
	"testing"

	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

type multipleErrors []error

func (multipleErrors) Error() string     { return "multiple errors" }
func (m multipleErrors) Unwrap() []error { return m }

func TestErrorQueriesIgnoreTypedNil(t *testing.T) {
	var missing *sdkerrors.HttpError
	valid := sdkerrors.NewClientError("known", "safe", nil).WithRequestId("request-1")
	for _, err := range []error{nil, missing, sdkerrors.NewClientError("outer", "safe", missing), fmt.Errorf("wrapped: %w", missing), syscall.EINVAL} {
		if sdkerrors.HasCode(err, "known") || sdkerrors.RequestIdOf(err) != "" {
			t.Fatal("typed nil must not provide an error code or request ID")
		}
	}
	joined := multipleErrors{missing, valid}
	if !sdkerrors.HasCode(joined, "known") || sdkerrors.RequestIdOf(joined) != "request-1" {
		t.Fatal("typed nil hid a valid sibling error")
	}
}

func TestOAuthFormattingOmitsRawDiagnostics(t *testing.T) {
	const secret = "opaque-diagnostic-secret"
	err := sdkerrors.NewOAuth2Error(400, "invalid_grant", secret, secret, stderrors.New(secret))
	err.OAuthURI = "https://example.test/?secret=" + secret
	for _, value := range []interface{}{err, *err} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			if strings.Contains(fmt.Sprintf(format, value), secret) {
				t.Errorf("%s formatting leaked diagnostics for %T", format, value)
			}
		}
	}
	if err.FullDescription() != secret || err.ErrorMessage() != secret || err.RawBody != secret {
		t.Fatal("explicit diagnostics were lost")
	}
}

func TestChainedRequestIDPreservesOuterErrorType(t *testing.T) {
	cause := stderrors.New("cause")
	config := sdkerrors.NewConfigError("config", "safe", cause).WithRequestId("request-2")
	var asConfig *sdkerrors.ConfigError
	if !stderrors.As(config, &asConfig) || !stderrors.Is(config, cause) || sdkerrors.RequestIdOf(config) != "request-2" {
		t.Fatal("ConfigError lost its type, cause or request ID")
	}
	concurrent := sdkerrors.NewConcurrentOperationError("safe", cause).WithRequestId("request-3")
	var asConcurrent *sdkerrors.ConcurrentOperationError
	if !stderrors.As(concurrent, &asConcurrent) || !stderrors.Is(concurrent, cause) || sdkerrors.RequestIdOf(concurrent) != "request-3" {
		t.Fatal("ConcurrentOperationError lost its type, cause or request ID")
	}
}

package cache

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

type joinedRefreshError []error

func (joinedRefreshError) Error() string     { return "private message" }
func (e joinedRefreshError) Unwrap() []error { return e }

func TestBackoffDiagnosticRetainsOnlySafeSDKFields(t *testing.T) {
	const secret = "private server detail"
	const requestID = "req-fixture-123"
	for _, tc := range []struct {
		name string
		code string
		err  error
	}{
		{"http", "Http", sdkerrors.NewHttpError("Http", secret, 502, nil).WithRequestId(requestID)},
		{"server", "Server", sdkerrors.NewServerError("Server", secret, 503, nil).WithRequestId(requestID)},
		{"oauth", "invalid_grant", sdkerrors.NewOAuth2Error(400, "invalid_grant", secret, secret, nil).WithRequestId(requestID)},
		{"config", "Config", sdkerrors.NewConfigError("Config", secret, nil).WithRequestId(requestID)},
		{"concurrent", constants.ConcurrentOperationFailed, sdkerrors.NewConcurrentOperationError(secret, nil).WithRequestId(requestID)},
		{"client", "Client", sdkerrors.NewClientError("Client", secret, nil).WithRequestId(requestID)},
		{"credential", "Credential", sdkerrors.NewCredentialError("Credential", secret, nil).WithRequestId(requestID)},
		{"encoding", "Encoding", sdkerrors.NewEncodingError("Encoding", secret, nil).WithRequestId(requestID)},
		{"cache", "Cache", sdkerrors.NewCacheError("Cache", secret, sdkerrors.NewClientError("Client", secret, nil).WithRequestId(requestID))},
		{"unsafe code", "RefreshFailed", sdkerrors.NewClientError(secret, secret, nil).WithRequestId(requestID)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := snapshotBackoffDiagnostic(tc.err)
			if snapshot == nil {
				t.Fatal("known error diagnostics missing")
			}
			got := snapshot()
			if !sdkerrors.HasCode(got, tc.code) || sdkerrors.RequestIdOf(got) != requestID ||
				reflect.TypeOf(got) != reflect.TypeOf(tc.err) || strings.Contains(fmt.Sprintf("%#v", got), secret) {
				t.Fatalf("unexpected retained diagnostics: %v", got)
			}
		})
	}
}

type hintedRefreshError struct {
	metadata retry.Metadata
	cause    error
}

func (e *hintedRefreshError) Error() string                 { return "private server detail" }
func (e *hintedRefreshError) RetryMetadata() retry.Metadata { return e.metadata }
func (e *hintedRefreshError) Unwrap() error                 { return e.cause }

func TestBackoffDiagnosticRetainsHintsAcrossTruncation_GR16(t *testing.T) {
	m := internalretry.Parse(503, map[string][]string{"Retry-After": {"120"}}, time.Now(), 0)
	var deep error = sdkerrors.WithRetryMetadata(sdkerrors.NewHttpError("HTTP", "private server detail", 503, nil), m)
	for i := 0; i < 16; i++ {
		deep = sdkerrors.NewCacheError("Cache", "private server detail", deep)
	}
	for _, input := range []error{
		deep,
		&hintedRefreshError{m, sdkerrors.NewUnexpectedError("private server detail", sdkerrors.NewCacheError("Cache", "private server detail", nil))},
		&hintedRefreshError{m, nil},
		&hintedRefreshError{m, context.DeadlineExceeded},
		&hintedRefreshError{m, joinedRefreshError{sdkerrors.NewCacheError("Cache", "private server detail", nil), context.DeadlineExceeded}},
	} {
		snapshot := snapshotBackoffDiagnostic(input)
		first, second := snapshot(), snapshot()
		if retry.FromError(first) != m || retry.FromError(second) != m || (reflect.TypeOf(first).Comparable() && first == second) {
			t.Fatal("persistent snapshot lost hints or shared mutable error")
		}
		if strings.Contains(fmt.Sprintf("%v %+v %#v", first, first, first), "private server detail") {
			t.Fatal("snapshot retained private diagnostics")
		}
		err := first
		for nodes := 0; err != nil; nodes++ {
			if nodes >= 16 {
				t.Fatal("diagnostic leaf exceeded snapshot budget")
			}
			err = errors.Unwrap(err)
		}
	}
}

func TestBackoffDiagnosticBoundsCompleteBranchTree_GR16(t *testing.T) {
	m := internalretry.Parse(503, map[string][]string{"Retry-After": {"120"}}, time.Now(), 0)
	branches := make(joinedRefreshError, 13)
	for i := range branches {
		branches[i] = sdkerrors.NewCacheError("Cache", "private server detail", context.DeadlineExceeded)
	}
	snapshot := snapshotBackoffDiagnostic(&hintedRefreshError{m, branches})
	got := snapshot()
	if retry.FromError(got) != m || !errors.Is(got, context.DeadlineExceeded) {
		t.Fatal("branch snapshot lost deadline or timeout classification")
	}
	var count func(error) int
	count = func(err error) int {
		if err == nil {
			return 0
		}
		n := 1
		switch e := err.(type) {
		case interface{ Unwrap() []error }:
			for _, child := range e.Unwrap() {
				n += count(child)
			}
		case interface{ Unwrap() error }:
			n += count(e.Unwrap())
		}
		return n
	}
	if nodes := count(got); nodes > 16 {
		t.Fatalf("branched snapshot exceeded total node budget: %d", nodes)
	}
}

func TestBackoffDiagnosticLimitsForeignErrors(t *testing.T) {
	input := joinedRefreshError{nil, errors.New("private message"),
		sdkerrors.NewClientError("Client", "diagnostic\nprivate", nil).WithRequestId("unsafe request ID"),
		context.DeadlineExceeded}
	got := snapshotBackoffDiagnostic(input)()
	causes := got.(interface{ Unwrap() []error }).Unwrap()
	if len(causes) != 2 || !sdkerrors.HasCode(got, "Client") || sdkerrors.RequestIdOf(got) != "" ||
		!errors.Is(causes[1], context.DeadlineExceeded) || strings.Contains(fmt.Sprintf("%#v", got), "private") {
		t.Fatalf("unexpected joined diagnostics: %v", got)
	}

	loop := sdkerrors.NewCacheError("Cache", "", nil)
	loop.Cause = loop
	err := snapshotBackoffDiagnostic(loop)()
	for i := 0; i < 16; i++ {
		if err == nil {
			t.Fatalf("snapshot terminated before the diagnostic limit at %d", i)
		}
		err = errors.Unwrap(err)
	}
	if err != nil {
		t.Fatal("snapshot retained a cyclic cause")
	}
}

func TestBackoffDiagnosticKeepsSafeOAuthCodes(t *testing.T) {
	const requestID = "req-oauth-fixture"
	const private = "offline private oauth marker"
	for _, tc := range []struct {
		name, inputCode, wantCode string
		status                    int
	}{
		{"EIAM client error", "invalid_client_credential", "invalid_client_credential", 400},
		{"POP gateway throttling", "Throttling.User", "Throttling.User", 400},
		{"known server error", "temporarily_unavailable", "temporarily_unavailable", 503},
		{"bounded cloud server error", "UnauthorizedOperation", "UnauthorizedOperation", 500},
		{"unbounded server error", private, constants.OAuth2Failed, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			protocol := sdkerrors.NewOAuth2Error(tc.status, tc.inputCode, private, "", nil).WithRequestId(requestID)
			var original error = protocol
			if tc.status >= 500 {
				original = sdkerrors.NewServerError(tc.inputCode, "OAuth2 server error", tc.status, protocol).WithRequestId(requestID)
			}
			got := snapshotBackoffDiagnostic(original)()
			var cause *sdkerrors.OAuth2Error
			if !errors.As(got, &cause) || cause.OAuthCode != tc.wantCode || cause.HTTPStatus != tc.status ||
				sdkerrors.RequestIdOf(got) != requestID || cause.FullDescription() != "" {
				t.Fatalf("incomplete OAuth diagnostics: %v", got)
			}
			if tc.status >= 500 {
				var server *sdkerrors.ServerError
				if !errors.As(got, &server) || server.Code != tc.wantCode {
					t.Fatal("the server error did not retain the safe OAuth code")
				}
			}
			if strings.Contains(fmt.Sprintf("%v %+v %#v", got, got, got), private) {
				t.Fatal("backoff formatting exposed private OAuth response data")
			}
		})
	}
}

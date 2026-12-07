package cache

import (
	"context"
	stderrors "errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
)

const diagnosticSecret = "synthetic-refresh-secret"
const diagnosticToken = "synthetic-refresh-token"

func diagnosticError() error {
	return fmt.Errorf("upstream rejected client_secret=%s access_token=%s", diagnosticSecret, diagnosticToken)
}

func TestRefreshFailureFields(t *testing.T) {
	for _, tt := range []struct {
		name, class, code string
		err               error
		status            int
	}{
		{"missing", "refresh_failed", "RefreshFailed", nil, 0},
		{"plain", "refresh_failed", "RefreshFailed", diagnosticError(), 0},
		{"canceled", "canceled", constants.ClientRequestCanceled, context.Canceled, 0},
		{"wrapped-timeout", "timeout", "DeadlineExceeded", fmt.Errorf("%s: %w", diagnosticSecret, context.DeadlineExceeded), 0},
		{"network", "network", constants.DnsLookupFailed, sdkerrors.NewHttpError(constants.DnsLookupFailed, diagnosticSecret, 0, nil), 0},
		{"proxy-error", "network", constants.ProxyError, sdkerrors.NewHttpError(constants.ProxyError, diagnosticSecret, 0, nil), 0},
		{"connection-refused", "network", constants.ConnectionRefused, sdkerrors.NewHttpError(constants.ConnectionRefused, diagnosticSecret, 0, nil), 0},
		{"connect-error", "network", constants.ConnectError, sdkerrors.NewHttpError(constants.ConnectError, diagnosticSecret, 0, nil), 0},
		{"http-timeout", "timeout", constants.ReadTimeOut, sdkerrors.NewHttpError(constants.ReadTimeOut, diagnosticSecret, 504, nil), 504},
		{"proxy-timeout", "timeout", constants.ProxyConnectError, sdkerrors.NewHttpError(constants.ProxyConnectError, diagnosticSecret, 0, nil), 0},
		{"invalid-proxy-config", "refresh_failed", constants.InvalidProxyConfiguration, sdkerrors.NewConfigError(constants.InvalidProxyConfiguration, diagnosticSecret, nil), 0},
		{"response", "invalid_response", constants.InvalidExpiresAt, sdkerrors.NewCredentialError(constants.InvalidExpiresAt, diagnosticSecret, nil), 0},
		{"source", "credential_source", constants.ClientSecretNotFound, sdkerrors.NewCredentialError(constants.ClientSecretNotFound, diagnosticSecret, nil), 0},
		{"oauth", "oauth", "invalid_grant", &sdkerrors.OAuth2Error{OAuthCode: "invalid_grant", OAuthDescription: diagnosticSecret, RawBody: diagnosticToken, HTTPStatus: 400}, 400},
		{"unknown-oauth", "refresh_failed", "RefreshFailed", &sdkerrors.OAuth2Error{OAuthCode: diagnosticToken, OAuthDescription: diagnosticSecret, HTTPStatus: 401}, 401},
		{"unknown-code", "refresh_failed", "RefreshFailed", sdkerrors.NewHttpError(diagnosticSecret, diagnosticToken, 999, nil), 0},
		{"server", "refresh_failed", constants.ServerError, sdkerrors.NewServerError(constants.ServerError, diagnosticSecret, 503, nil), 503},
		{"invalid-server-status", "refresh_failed", constants.ServerError, sdkerrors.NewServerError(constants.ServerError, diagnosticSecret, -1, nil), 0},
		{"invalid-oauth-status", "oauth", "invalid_client", &sdkerrors.OAuth2Error{OAuthCode: "invalid_client", HTTPStatus: -1}, 0},
		{"cache", "refresh_failed", constants.RefreshPanicRecovered, sdkerrors.NewCacheError(constants.RefreshPanicRecovered, diagnosticSecret, nil), 0},
		{"typed-nil", "refresh_failed", "RefreshFailed", (*sdkerrors.CredentialError)(nil), 0},
		{"panicking-code", "refresh_failed", "RefreshFailed", &panickingDiagnosticCode{}, 0},
		{"panicking-unwrap", "refresh_failed", "RefreshFailed", panickingDiagnosticUnwrap{}, 0},
		{"cyclic", "refresh_failed", "RefreshFailed", cyclicDiagnosticError{}, 0},
		{"unformattable", "refresh_failed", "RefreshFailed", unformattableDiagnosticError{}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fields := refreshFailureFields(tt.err)
			assertSafeDiagnosticText(t, fmt.Sprint(fields))
			got := diagnosticFieldMap(fields)
			if got["error_class"] != tt.class || got["error_code"] != tt.code {
				t.Fatalf("fields = %v, want class=%s code=%s", fields, tt.class, tt.code)
			}
			if tt.status == 0 && got["http_status"] != nil || tt.status != 0 && got["http_status"] != tt.status {
				t.Fatalf("http_status = %v, want %d", got["http_status"], tt.status)
			}
		})
	}
}

type panickingDiagnosticCode struct{ sdkerrors.ClientError }

func (*panickingDiagnosticCode) ErrorCode() string { panic(diagnosticSecret) }

type panickingDiagnosticUnwrap struct{}

func (panickingDiagnosticUnwrap) Error() string { return diagnosticSecret }
func (panickingDiagnosticUnwrap) Unwrap() error { panic(diagnosticSecret) }

type cyclicDiagnosticError struct{}

func (cyclicDiagnosticError) Error() string   { return diagnosticSecret }
func (e cyclicDiagnosticError) Unwrap() error { return e }

type unformattableDiagnosticError struct{}

func (unformattableDiagnosticError) Error() string { panic("Error must not be called") }

type diagnosticRecord struct {
	ctx    context.Context
	text   string
	fields map[string]interface{}
}

type diagnosticLogger struct {
	logger.Logger
	records chan diagnosticRecord
}

func (l *diagnosticLogger) Warn(ctx context.Context, msg string, kv ...interface{}) {
	if l.Logger != nil {
		l.Logger.Warn(ctx, msg, kv...)
	}
	l.records <- diagnosticRecord{ctx, fmt.Sprint(msg, kv), diagnosticFieldMap(kv)}
}

func (l *diagnosticLogger) Error(ctx context.Context, msg string, kv ...interface{}) {
	if l.Logger != nil {
		l.Logger.Error(ctx, msg, kv...)
	}
	l.records <- diagnosticRecord{ctx, fmt.Sprint(msg, kv), diagnosticFieldMap(kv)}
}

func diagnosticFieldMap(kv []interface{}) map[string]interface{} {
	result := make(map[string]interface{})
	for i := 0; i+1 < len(kv); i += 2 {
		result[kv[i].(string)] = kv[i+1]
	}
	return result
}

func assertSafeDiagnosticText(t *testing.T, text string) {
	t.Helper()
	for _, secret := range []string{diagnosticSecret, diagnosticToken, "Error must not be called"} {
		if strings.Contains(text, secret) {
			t.Fatalf("diagnostics exposed synthetic sensitive text: %q", text)
		}
	}
}

type diagnosticContextKey struct{}

type diagnosticPanicClock struct{ calls int32 }

func (c *diagnosticPanicClock) Now() time.Time {
	if atomic.AddInt32(&c.calls, 1) == 1 {
		panic(diagnosticSecret + diagnosticToken)
	}
	return time.Unix(1700000000, 0)
}

func runDiagnosticScenario(t *testing.T, scenario string, forward logger.Logger) {
	t.Helper()
	previous := logger.Default()
	l := &diagnosticLogger{Logger: forward, records: make(chan diagnosticRecord, 4)}
	logger.SetDefault(l)
	t.Cleanup(func() { logger.SetDefault(previous) })
	ctx := context.WithValue(context.Background(), diagnosticContextKey{}, "synthetic-trace")
	failure := sdkerrors.NewClientError("extension-code", "extension diagnostic", diagnosticError()).WithRequestId("synthetic-request-id")
	s := NewCachedResultSupplier(func(context.Context) (*RefreshResult[string], error) {
		return nil, failure
	}, enums.StaleValueBehaviorAllow).WithBaseContext(ctx)
	var err error
	var wantCode, wantPhase string
	switch scenario {
	case "fallback":
		logStaleFallback(failure, "stale")
		wantPhase = "stale"
	case "background":
		s.doAsyncRefresh()
		wantPhase = "background"
	case "panic":
		s.refreshFunc = func(context.Context) (*RefreshResult[string], error) {
			panic(diagnosticSecret + diagnosticToken)
		}
		_, err = s.safeRefresh(ctx)
		wantCode, wantPhase = constants.UnexpectedError, "refresh"
	case "worker-panic":
		s.clock = &diagnosticPanicClock{}
		call := &inflightCall[string]{done: make(chan struct{})}
		err = s.runRefreshAndCommit(time.Second, s.generation, call, ctx)
		select {
		case <-call.done:
		default:
			t.Fatal("panic recovery did not release refresh waiters")
		}
		wantCode, wantPhase = constants.RefreshPanicRecovered, "worker"
	default:
		t.Fatalf("unknown scenario %s", scenario)
	}
	select {
	case record := <-l.records:
		assertSafeDiagnosticText(t, record.text)
		if record.fields["event"] != "cache.refresh" || record.fields["phase"] != wantPhase || record.fields["error_code"] == nil {
			t.Fatalf("missing failure diagnostics: %v", record.fields)
		}
		if scenario != "fallback" && record.ctx.Value(diagnosticContextKey{}) != "synthetic-trace" {
			t.Fatal("lost host trace context")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("refresh failure was not logged")
	}
	if wantCode != "" {
		if !sdkerrors.HasCode(err, wantCode) {
			t.Fatalf("panic code = %v, want %s", err, wantCode)
		}
		assertSafeDiagnosticText(t, fmt.Sprintf("%v %+v %#v", err, err, err))
	} else {
		// Ordinary plugin errors remain available, including typed causes and IDs.
		_, err = s.safeRefresh(ctx)
		var original *sdkerrors.ClientError
		if !stderrors.Is(err, failure) || !stderrors.As(err, &original) || original.RequestId() != "synthetic-request-id" {
			t.Fatal("lost explicit error diagnostics")
		}
	}
}

func TestRefreshLogsAreSafeWithAdapter(t *testing.T) {
	for _, scenario := range []string{"fallback", "background", "panic", "worker-panic"} {
		t.Run(scenario, func(t *testing.T) { runDiagnosticScenario(t, scenario, nil) })
	}
}

func TestRefreshLogsAreSafeByDefault(t *testing.T) {
	// A fresh process gives each case the actual, unused default hint logger.
	const childEnv = "IDAAS_TEST_REFRESH_LOG_SCENARIO"
	if scenario := os.Getenv(childEnv); scenario != "" {
		runDiagnosticScenario(t, scenario, logger.Default())
		return
	}
	for _, scenario := range []string{"fallback", "background", "panic", "worker-panic"} {
		t.Run(scenario, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestRefreshLogsAreSafeByDefault$")
			cmd.Env = append(os.Environ(), childEnv+"="+scenario)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("default logger probe failed: %v\n%s", err, output)
			}
			assertSafeDiagnosticText(t, string(output))
			if !strings.Contains(string(output), "event=\"cache.refresh\"") || !strings.Contains(string(output), "error_code=") {
				t.Fatalf("default logger lost diagnostic metadata: %s", output)
			}
		})
	}
}

package authentication

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

func TestMetadataSourceRetainsWrappedFailureClassifications(t *testing.T) {
	const marker = "synthetic-private-transport-marker"
	const requestID = "12345678-1234-1234-1234-123456789012"
	wrappers := []struct {
		name string
		wrap func(error) error
	}{
		{"direct", func(err error) error { return err }},
		{"fmt", func(err error) error { return fmt.Errorf(marker+": %w", err) }},
		{"url", func(err error) error { return &url.Error{Op: "GET", URL: "https://" + marker + ".invalid", Err: err} }},
	}
	for _, cloud := range []string{"gcp", "azure"} {
		for _, kind := range []string{"canceled", "deadline", "http"} {
			for _, wrapper := range wrappers {
				t.Run(cloud+"/"+kind+"/"+wrapper.name, func(t *testing.T) {
					var cause error
					switch kind {
					case "canceled":
						cause = context.Canceled
					case "deadline":
						cause = context.DeadlineExceeded
					case "http":
						detail := sdkerrors.NewHttpError("HTTP", marker, 503, nil).WithRequestId(requestID)
						detail.RawBody = marker
						cause = detail
					}
					var calls int32
					client := &metadataCallbackClient{failure: wrapper.wrap(cause), onCall: func() { atomic.AddInt32(&calls, 1) }}
					p, source := callbackMetadataProvider(cloud, client)
					defer source.Close()
					clock := &metadataTestClock{}
					clock.bind(source)
					for read := 0; read < 2; read++ {
						token, err := p.GetOidcTokenWithContext(context.Background())
						if token != "" || err == nil {
							t.Fatal("source failure returned a successful token")
						}
						if kind == "http" {
							var detail *sdkerrors.HttpError
							if !errors.As(err, &detail) || detail == cause || detail.StatusCode != 503 || detail.RequestId() != requestID || detail.RawBody != "" {
								t.Fatal("detached safe HTTP classification was lost")
							}
							detail.StatusCode = 401 // Neither the next reader nor source state may share this copy.
						} else if !errors.Is(err, cause) {
							t.Fatal("wrapped context classification was lost")
						}
						if strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), marker) {
							t.Fatal("source retained private transport details")
						}
					}
					if atomic.LoadInt32(&calls) != 1 {
						t.Fatal("reading a projected failure bypassed source cooldown")
					}
				})
			}
		}
	}
}

type metadataMultipleErrors []error

func (metadataMultipleErrors) Error() string     { return "synthetic-private-transport-marker" }
func (e metadataMultipleErrors) Unwrap() []error { return e }

type metadataHintWrapper struct {
	cause    error
	metadata retry.Metadata
}

func (metadataHintWrapper) Error() string                   { return "synthetic-private-transport-marker" }
func (e metadataHintWrapper) Unwrap() error                 { return e.cause }
func (e metadataHintWrapper) RetryMetadata() retry.Metadata { return e.metadata }

type metadataUnwrapError struct {
	cause         error
	calls         *int
	panicOnUnwrap bool
}

func (*metadataUnwrapError) Error() string { return "synthetic-private-transport-marker" }
func (e *metadataUnwrapError) Unwrap() error {
	*e.calls++
	if e.panicOnUnwrap {
		panic("synthetic-private-transport-marker")
	}
	return e.cause
}

func TestMetadataFailureSnapshotTraversesBoundedBranches(t *testing.T) {
	metadata := internalretry.Parse(503, map[string][]string{"Retry-After": {"120"}}, time.Now(), 0)
	detail := sdkerrors.NewHttpError("HTTP", "synthetic-private-transport-marker", 503, nil).WithRequestId("req-safe")
	var typedNil *metadataUnwrapError
	panicCalls := 0
	input := metadataMultipleErrors{typedNil, &metadataUnwrapError{calls: &panicCalls, panicOnUnwrap: true},
		fmt.Errorf("private: %w", detail), fmt.Errorf("private: %w", context.DeadlineExceeded)}
	first, second := copyMetadataFailure(input), copyMetadataFailure(input)
	for _, copied := range []error{first, second} {
		var safe *sdkerrors.HttpError
		if !errors.As(copied, &safe) || safe == detail || safe.StatusCode != 503 || safe.RequestId() != "req-safe" || !errors.Is(copied, context.DeadlineExceeded) {
			t.Fatal("safe sibling classifications were lost")
		}
		if strings.Contains(fmt.Sprintf("%v %+v %#v", copied, copied, copied), "synthetic-private-transport-marker") {
			t.Fatal("branch snapshot retained private details")
		}
	}
	if first == second || (panicCalls < 2 || panicCalls > 8) {
		t.Fatal("snapshots shared state or skipped unwrap panic protection")
	}
	var safe *sdkerrors.HttpError
	_ = errors.As(first, &safe)
	safe.StatusCode = 401
	_ = errors.As(second, &safe)
	if safe.StatusCode != 503 {
		t.Fatal("branch snapshots shared mutable SDK errors")
	}
	// An immutable entry hint survives even when a wide/cyclic tree is truncated.
	calls := 0
	loop := &metadataUnwrapError{calls: &calls}
	loop.cause = loop
	wide := metadataMultipleErrors{loop, detail}
	hinted := sdkerrors.WithRetryMetadata(sdkerrors.NewCredentialError("Source", "safe", wide), metadata)
	calls = 0 // Measure projection only, after preparing the hinted input.
	got := copyMetadataFailure(hinted)
	if calls > 15 || retry.FromError(got) != metadata {
		t.Fatal("projection exceeded its shared budget or lost entry metadata")
	}
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		got := copyMetadataFailure(metadataHintWrapper{cause: cause, metadata: metadata})
		if !errors.Is(got, cause) || retry.FromError(got) != metadata {
			t.Fatal("a context-only projection lost its immutable entry hint")
		}
	}
	// Empty children also consume traversal budget; an arbitrarily wide nil
	// prefix must not cause unbounded scanning to find a later classification.
	nils := append(make(metadataMultipleErrors, 100), detail)
	if copyMetadataCause(nils, 0) != nil {
		t.Fatal("nil branches bypassed the total traversal budget")
	}
	if copyMetadataCause(typedNil, 0) != nil || copyMetadataCause(fmt.Errorf("private: %w", context.Canceled), 15) != nil {
		t.Fatal("typed nil or depth boundary was not enforced")
	}
}

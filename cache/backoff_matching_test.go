package cache

import (
	"context"
	"errors"
	"testing"

	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

func TestBackoffCausesMatchNestedBranches_GR18(t *testing.T) {
	first := sdkerrors.NewHttpError("First", "safe", 503, context.Canceled).WithRequestId("req-first")
	second := sdkerrors.NewHttpError("Second", "safe", 429, nil)
	inner := backoffCauses{causes: []error{first, context.DeadlineExceeded}}
	outer := sdkerrors.NewCacheError("Outer", "safe", inner)
	root := backoffCauses{causes: []error{outer, second}}
	for _, target := range []error{context.Canceled, context.DeadlineExceeded, sdkerrors.NewCacheError("Outer", "safe", nil)} {
		if !errors.Is(root, target) {
			t.Fatal("nested cause or SDK sentinel did not match")
		}
	}
	var detail *sdkerrors.HttpError
	if !errors.As(root, &detail) || detail != first {
		t.Fatal("As lost the first depth-first SDK cause")
	}
	var classified sdkerrors.IDaaSError
	if !errors.As(root, &classified) || classified != outer || classified.RequestId() != "req-first" {
		t.Fatal("As lost the outermost SDK interface classification")
	}
	var missing *sdkerrors.OAuth2Error
	if root.Is(nil) || root.Is(errors.New("missing")) || root.As(&missing) {
		t.Fatal("absent cause matched")
	}
	if root.As(nil) || root.As(1) || root.As((*error)(nil)) {
		t.Fatal("invalid direct As target matched")
	}
}

type backoffCustomMatcher struct {
	detail   *sdkerrors.HttpError
	sentinel error
}

func (*backoffCustomMatcher) Error() string          { return "safe" }
func (e *backoffCustomMatcher) Is(target error) bool { return target == e.sentinel }
func (e *backoffCustomMatcher) As(target interface{}) bool {
	if detail, ok := target.(**sdkerrors.HttpError); ok {
		*detail = e.detail
		return true
	}
	return false
}

type backoffPanicMatcher struct{}

func (backoffPanicMatcher) Error() string       { return "safe" }
func (backoffPanicMatcher) Is(error) bool       { panic("synthetic callback panic") }
func (backoffPanicMatcher) As(interface{}) bool { panic("synthetic callback panic") }

type backoffCountingCause struct{ calls *int }

func (backoffCountingCause) Error() string   { return "safe" }
func (e backoffCountingCause) Unwrap() error { *e.calls++; return e }

func TestBackoffCausesBoundAndProtectMatching_GR18(t *testing.T) {
	detail := sdkerrors.NewHttpError("HTTP", "safe", 503, nil)
	sentinel := errors.New("synthetic sentinel")
	custom := &backoffCustomMatcher{detail: detail, sentinel: sentinel}
	root := backoffCauses{causes: []error{backoffPanicMatcher{}, custom}}
	if !errors.Is(root, sentinel) {
		t.Fatal("custom Is matcher lost after a panicking sibling")
	}
	var found *sdkerrors.HttpError
	if !errors.As(root, &found) || found != detail {
		t.Fatal("custom As matcher lost after a panicking sibling")
	}
	var typedNil *sdkerrors.HttpError
	nils := backoffCauses{causes: []error{typedNil, detail}}
	if !errors.Is(nils, detail) {
		t.Fatal("typed nil prevented sibling matching")
	}
	found = detail
	if !errors.As(nils, &found) || found != nil {
		t.Fatal("typed nil As semantics changed")
	}
	count := 0
	bounded := backoffCauses{causes: []error{backoffCountingCause{&count}, detail}}
	if bounded.Is(sentinel) || count > 16 {
		t.Fatal("Is traversal exceeded its total node budget")
	}
	count = 0
	if bounded.As(&found) || count > 16 {
		t.Fatal("As traversal exceeded its total node budget")
	}
	loop := backoffCauses{}
	loop.causes = []error{&loop}
	if loop.Is(sentinel) || loop.As(&found) {
		t.Fatal("nested aggregate reset the matching budget")
	}
}

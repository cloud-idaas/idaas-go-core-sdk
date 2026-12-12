package retry

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

type budgetBranches []error

func (budgetBranches) Error() string     { return "synthetic branches" }
func (e budgetBranches) Unwrap() []error { return e }

type budgetWrapper struct{ cause error }

func (budgetWrapper) Error() string   { return "synthetic wrapper" }
func (e budgetWrapper) Unwrap() error { return e.cause }

type budgetHint struct {
	metadata Metadata
	calls    *int
}

func (*budgetHint) Error() string { return "synthetic hint" }
func (e *budgetHint) RetryMetadata() Metadata {
	*e.calls++
	return e.metadata
}

func TestFromErrorCountsAllBranchesAgainstBudget(t *testing.T) {
	metadata := Parse(503, map[string][]string{"Retry-After": {"120"}}, time.Now(), 0)
	var typedNil *budgetHint
	for _, prefix := range []struct {
		name  string
		value error
	}{{"nil", nil}, {"typed-nil", typedNil}, {"ordinary", errors.New("synthetic")}} {
		for _, size := range []int{0, 62, 63, 100000} {
			t.Run(fmt.Sprintf("%s/%d", prefix.name, size), func(t *testing.T) {
				calls := 0
				branches := make(budgetBranches, size)
				for i := range branches {
					branches[i] = prefix.value
				}
				branches = append(branches, &budgetHint{metadata: metadata, calls: &calls})
				got := FromError(branches)
				// The root consumes one visit; at most 63 children can be read.
				if size < 63 {
					if got != metadata || calls != 1 {
						t.Fatal("an eligible hint inside the budget was lost")
					}
				} else if got != (Metadata{}) || calls != 0 {
					t.Fatal("a prefix bypassed the total traversal budget")
				}
			})
		}
	}
}

func TestFromErrorCountsDepthTruncatedBranches(t *testing.T) {
	metadata := Parse(503, map[string][]string{"Retry-After": {"120"}}, time.Now(), 0)
	for _, size := range []int{46, 47, 100000} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			calls := 0
			branches := make(budgetBranches, size)
			for i := range branches {
				branches[i] = errors.New("synthetic")
			}
			var nested error = branches
			for depth := 0; depth < 15; depth++ {
				nested = budgetWrapper{cause: nested}
			}
			// Root + 15 wrappers + nested multi consume 17 visits. Children
			// at depth 17 are truncated but must still consume a visit each.
			got := FromError(budgetBranches{nested, &budgetHint{metadata: metadata, calls: &calls}})
			if size < 47 {
				if got != metadata || calls != 1 {
					t.Fatal("a later shallow sibling inside the budget was lost")
				}
			} else if got != (Metadata{}) || calls != 0 {
				t.Fatal("depth-truncated children bypassed the total budget")
			}
		})
	}
}

func TestFromErrorPreservesDepthAndHintPriority(t *testing.T) {
	metadata := Parse(503, map[string][]string{"Retry-After": {"120"}}, time.Now(), 0)
	for _, depth := range []int{16, 17} {
		t.Run(fmt.Sprint(depth), func(t *testing.T) {
			calls := 0
			var input error = &budgetHint{metadata: metadata, calls: &calls}
			for i := 0; i < depth; i++ {
				input = budgetWrapper{cause: input}
			}
			got := FromError(input)
			if depth == 16 {
				if got != metadata || calls != 1 {
					t.Fatal("the supported depth boundary lost its hint")
				}
			} else if got != (Metadata{}) || calls != 0 {
				t.Fatal("the depth limit invoked a truncated accessor")
			}
		})
	}
	firstCalls, secondCalls := 0, 0
	first := Parse(429, nil, time.Now(), 0) // Missing Retry-After is still an authoritative snapshot.
	got := FromError(budgetBranches{&budgetHint{metadata: first, calls: &firstCalls}, &budgetHint{metadata: metadata, calls: &secondCalls}})
	if got != first || firstCalls != 1 || secondCalls != 0 {
		t.Fatal("traversal changed the first nonzero snapshot's priority")
	}
}

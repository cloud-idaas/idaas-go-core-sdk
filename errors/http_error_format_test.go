package errors

import (
	stderrors "errors"
	"fmt"
	"strings"
	"testing"
)

func TestHttpErrorFormattingOmitsExplicitDiagnostics(t *testing.T) {
	for _, cause := range []error{nil, stderrors.New("safe transport failure")} {
		err := NewHttpError("MetadataError", "upstream rejected request", 401, cause)
		err.RawBody = "synthetic-private-response"
		for _, value := range []interface{}{err, *err} {
			for _, format := range []string{"%v", "%+v", "%#v"} {
				got := fmt.Sprintf(format, value)
				if got != err.Error() || strings.Contains(got, err.RawBody) {
					t.Fatalf("unsafe error formatting with %s: %s", format, got)
				}
			}
		}
		if err.RawBody != "synthetic-private-response" || err.Unwrap() != cause {
			t.Fatal("explicit diagnostics or cause chain changed")
		}
	}
}

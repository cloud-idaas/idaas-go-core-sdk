package errors

import (
	"fmt"
	"strings"
	"testing"
)

func TestServerErrorFormattingPreservesSafeSummary(t *testing.T) {
	const marker = "synthetic private diagnostic"
	for _, code := range []string{"server_error", "InternalError.SystemError", marker} {
		cause := NewOAuth2Error(503, code, marker, marker, nil)
		err := NewServerError(code, "upstream rejected request", 503, cause)
		for _, value := range []interface{}{err, *err} {
			for _, format := range []string{"%v", "%+v", "%#v"} {
				got := fmt.Sprintf(format, value)
				if got != err.Error() || strings.Contains(got, marker) {
					t.Errorf("%T %s did not preserve the safe summary", value, format)
				}
			}
		}
		if err.ErrorCode() != code || err.Unwrap() != cause || cause.FullDescription() != marker {
			t.Fatal("explicit diagnostics changed")
		}
	}
	err := NewServerError("ServerError", "no cause", 503, nil)
	if fmt.Sprintf("%#v", *err) != err.Error() {
		t.Fatal("nil-cause formatting changed")
	}
}

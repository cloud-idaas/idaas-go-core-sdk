package credential

import (
	"fmt"
	"strings"
	"testing"
)

func TestCredentialFormattingDoesNotExposeShortCredentialOracle(t *testing.T) {
	token := IDaaSTokenResponse{AccessToken: "abcDEFz", RefreshToken: "uvwXYZq", TokenType: "Bearer", ExpiresIn: 3600}
	for _, value := range []interface{}{token, &token} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			got := fmt.Sprintf(format, value)
			if strings.Contains(got, "abcDEF") || strings.Contains(got, "uvwXYZ") || strings.Contains(got, "sha256=") {
				t.Fatalf("credential oracle exposed by %s: %s", format, got)
			}
			if strings.Count(got, "***(len=7)") != 2 {
				t.Fatalf("credential fields were not safely summarized: %s", got)
			}
		}
	}
}

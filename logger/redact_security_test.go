package logger

import "testing"

func TestRedactDoesNotIdentifyEqualLengthCredentialCandidates(t *testing.T) {
	want := "***(len=7)"
	for last := byte(32); last < 127; last++ {
		candidate := "abcDEF" + string(last)
		if got := Redact(candidate); got != want {
			t.Fatalf("summary distinguishes a seven-byte credential candidate: %q", got)
		}
		got := RedactKV([]interface{}{"client_secret", candidate})
		if got[1] != want {
			t.Fatalf("structured log distinguishes a credential candidate: %v", got)
		}
	}
}

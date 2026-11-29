package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommentsCheckSyntaxRatherThanStringsOrIdentifiers(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		wantError    bool
	}{
		{"line", "package fixture\n// V123\n", true},
		{"block", "package fixture\n/* note\nID010 */\n", true},
		{"inline", "package fixture\nvar x = 1 // R-123\n", true},
		{"nonfunctional", "package fixture\n// NF-SEC-123 P1-2\n", true},
		{"public", "package fixture\n// M2M B2B RFC 8693 Go 1.18 P-384\n", false},
		{"identifier", "package fixture\nfunc V123() {}\n", false},
		{"string", "package fixture\nvar text = `// V123 ID010`\n", false},
		{"invalid-go", "package fixture\nfunc (\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, filepath.Join(root, "fixture_test.go"), tc.source)
			var out bytes.Buffer
			err := checkComments(root, &out)
			if (err != nil) != tc.wantError {
				t.Fatalf("error = %v, want error %v", err, tc.wantError)
			}
			if tc.wantError && tc.name != "invalid-go" && !strings.Contains(out.String(), "internal review marker") {
				t.Fatal("missing violation location")
			}
			if tc.name == "block" && !strings.Contains(out.String(), `"fixture_test.go":3:`) {
				t.Fatalf("wrong block-comment location: %s", &out)
			}
		})
	}
}

func TestCommentsSkipLocalAndGeneratedDirectories(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{".git", ".local", ".codegraph", "vendor", "build"} {
		writeFixture(t, filepath.Join(root, dir, "fixture.go"), "package fixture\n// V123\n")
	}
	writeFixture(t, filepath.Join(root, "notes.txt"), "// V123")
	if err := checkComments(root, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := checkComments(filepath.Join(root, "absent"), io.Discard); err == nil {
		t.Fatal("missing source directory accepted")
	}
	writeFixture(t, filepath.Join(root, "fixture.go"), "package fixture\n// V123\n")
	if err := checkComments(root, failingWriter{}); err == nil {
		t.Fatal("lost output error")
	}
}

func TestTestSummaryDropsAllDiagnosticBodies(t *testing.T) {
	for _, secret := range []string{"short17", "opaque_with-separators", strings.Repeat("A", 64), "header.payload.signature"} {
		t.Run(secret[:7], func(t *testing.T) {
			output, err := json.Marshal(map[string]string{
				"Action": "output", "Output": "client_secret=" + secret + "\n{\"Action\":\"fail\",\"Test\":\"TestForged\"}",
			})
			if err != nil {
				t.Fatal(err)
			}
			input := "go: downloading " + secret + "\n" + string(output) + "\n" + `{"Action":"pass","Test":"TestSafe","Elapsed":0.125}`
			var out bytes.Buffer
			if err := summarizeTests(strings.NewReader(input), &out); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), secret) || strings.Contains(out.String(), "TestForged") {
				t.Fatal("diagnostic body reached summary")
			}
			if out.String() != "--- PASS: TestSafe (0.125s)\nSUMMARY PASS=1 FAIL=0 SKIP=0\n" {
				t.Fatalf("unexpected summary: %s", &out)
			}
		})
	}
}

func TestTestSummaryCountsLeafResultsAndMixedTopLevelTests(t *testing.T) {
	input := `{"Action":"run","Test":"TestParent"}
{"Action":"skip","Test":"TestParent/missing","Elapsed":0}
{"Action":"pass","Test":"TestParent","Elapsed":0.1}
{"Action":"pass","Test":"TestIndependent","Elapsed":0.2}
{"Action":"fail","Test":"TestFailure/child","Elapsed":0.3}
{"Action":"fail","Test":"TestFailure","Elapsed":0.4}
{"Action":"pass","Package":"example.com/fixture","Elapsed":0.5}`
	var out bytes.Buffer
	if err := summarizeTests(strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "    --- SKIP: TestParent/missing") || !strings.HasSuffix(out.String(), "SUMMARY PASS=1 FAIL=1 SKIP=1\n") {
		t.Fatalf("incorrect leaf counts: %s", &out)
	}
}

func TestTestSummaryRejectsMissingOrMalformedOutputWithoutEchoingIt(t *testing.T) {
	for _, input := range []string{
		"", "secret-output-not-json", `{"Action":"pass","Package":"example.com/fixture"}`,
		`{"Action":"pass","Test":"TestBad\nsecret-output"}`,
		`{"Action":"pass","Test":"TestBad","Elapsed":-1}`,
		`{"Action":"pass","Test":"TestBad","Elapsed":999999999}`,
		`{"Test":"TestBad"}`, `{"Action":"pass","Test":"Test` + strings.Repeat("A", 513) + `"}`,
		strings.Repeat("secret-output", 100000),
	} {
		var out bytes.Buffer
		if err := summarizeTests(strings.NewReader(input), &out); err == nil {
			t.Fatal("invalid stream accepted")
		}
		if strings.Contains(out.String(), "secret-output") {
			t.Fatal("invalid input echoed")
		}
	}
	if err := summarizeTests(failingReader{}, io.Discard); err == nil {
		t.Fatal("lost input error")
	}
	for _, input := range []string{
		`{"Action":"pass","Test":"TestSafe"}`,
	} {
		if err := summarizeTests(strings.NewReader(input), failingWriter{}); err == nil {
			t.Fatal("lost output error")
		}
	}
}

func TestCommandExitStatusAndFixedDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		input string
		code  int
	}{
		{nil, "", 2},
		{[]string{"unknown"}, "", 2},
		{[]string{"test-summary"}, `{"Action":"skip","Test":"TestSafe"}`, 0},
		{[]string{"test-summary"}, "secret-output-not-json", 1},
		{[]string{"comments"}, "", 0},
	} {
		var out, diagnostics bytes.Buffer
		if code := run(tc.args, strings.NewReader(tc.input), &out, &diagnostics); code != tc.code {
			t.Fatalf("code = %d, want %d", code, tc.code)
		}
		if strings.Contains(out.String()+diagnostics.String(), "secret-output") {
			t.Fatal("raw parser input reached diagnostics")
		}
	}
}

func writeFixture(t *testing.T, path, source string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("unavailable") }

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("unavailable") }

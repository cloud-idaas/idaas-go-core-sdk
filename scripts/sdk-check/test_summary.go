package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

var testName = regexp.MustCompile(`^(Test|Example|Fuzz|Benchmark)[A-Za-z0-9_]*(/[A-Za-z0-9_#=.,+\-]+)*$`)

type testEvent struct {
	Action  string
	Test    string
	Elapsed float64
}

// summarizeTests discards Output, package names and all unstructured diagnostics.
// Only go test's terminal test metadata reaches the output stream.
func summarizeTests(in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	results := make(map[string]string)
	invalid := false
	for scanner.Scan() {
		// Go writes dependency-download notices to stderr outside the JSON stream.
		if strings.HasPrefix(scanner.Text(), "go: downloading ") {
			continue
		}
		var event testEvent
		if json.Unmarshal(scanner.Bytes(), &event) != nil || event.Action == "" {
			invalid = true
			continue
		}
		if event.Test == "" || (event.Action != "pass" && event.Action != "fail" && event.Action != "skip") {
			continue
		}
		if len(event.Test) > 512 || !testName.MatchString(event.Test) || event.Elapsed < 0 || event.Elapsed > 365*24*60*60 {
			invalid = true
			continue
		}
		results[event.Test] = event.Action
		indent := ""
		if strings.Contains(event.Test, "/") {
			indent = "    "
		}
		if _, err := fmt.Fprintf(out, "%s--- %s: %s (%.3fs)\n", indent, strings.ToUpper(event.Action), event.Test, event.Elapsed); err != nil {
			return err
		}
	}
	if scanner.Err() != nil || invalid || len(results) == 0 {
		return errors.New("invalid or incomplete test output")
	}
	counts := map[string]int{"pass": 0, "fail": 0, "skip": 0}
	for name, result := range results {
		parent := false
		for other := range results {
			if strings.HasPrefix(other, name+"/") {
				parent = true
				break
			}
		}
		if !parent {
			counts[result]++
		}
	}
	_, err := fmt.Fprintf(out, "SUMMARY PASS=%d FAIL=%d SKIP=%d\n", counts["pass"], counts["fail"], counts["skip"])
	return err
}

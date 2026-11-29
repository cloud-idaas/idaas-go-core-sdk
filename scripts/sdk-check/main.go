// Command sdk-check validates repository comments and filters go test output.
package main

import (
	"fmt"
	"io"
	"os"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, in io.Reader, out, diagnostics io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(diagnostics, "usage: sdk-check comments | test-summary")
		return 2
	}
	var err error
	switch args[0] {
	case "comments":
		err = checkComments(".", out)
	case "test-summary":
		err = summarizeTests(in, out)
	default:
		fmt.Fprintln(diagnostics, "unknown repository check")
		return 2
	}
	if err != nil {
		// Diagnostics must not include input records or parser errors.
		fmt.Fprintln(diagnostics, "repository check failed")
		return 1
	}
	return 0
}

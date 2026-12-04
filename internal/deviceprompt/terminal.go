// Package deviceprompt displays device authorization details on a terminal.
package deviceprompt

import (
	"fmt"
	"os"

	"golang.org/x/term"
)

// ForTerminal returns a prompt bound to output, or nil for non-terminal output.
func ForTerminal(output *os.File) func(string, string) {
	if output == nil || !term.IsTerminal(int(output.Fd())) {
		return nil
	}
	return func(verificationURI, userCode string) {
		if verificationURI != "" {
			fmt.Fprintln(output, "To complete authentication, open this URL:", verificationURI)
		}
		if userCode != "" {
			fmt.Fprintln(output, "If prompted, enter this code:", userCode)
		}
	}
}

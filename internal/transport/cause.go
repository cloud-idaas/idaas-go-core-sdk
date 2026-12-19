// Package transport isolates custom HTTP diagnostics from automatic summaries.
package transport

// Cause allows explicit errors.Is/As without rendering untrusted transport text.
// Automatic request ID lookup stops here, after checking the sanitized outer error.
type Cause struct{ original error }

// Protect keeps the original error out of formatted and serialized output.
func Protect(err error) Cause { return Cause{original: err} }

func (Cause) Error() string      { return "HTTP operation failed" }
func (e Cause) GoString() string { return e.Error() }
func (e Cause) Unwrap() error    { return e.original }

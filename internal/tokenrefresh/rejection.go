// Package tokenrefresh identifies refresh failures that invalidate cached tokens.
package tokenrefresh

// Rejection carries an authoritative denial to the cache. The cache returns
// Cause to callers so the original error type and code remain available.
type Rejection struct {
	Cause error
}

func (r Rejection) Error() string { return r.Cause.Error() }

func (r Rejection) Unwrap() error { return r.Cause }

// Package retry carries bounded, immutable scheduling hints between SDK modules.
package retry

import internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"

// Metadata is an immutable snapshot of the final response's scheduling hints.
// Its zero value means no visible response.
// Use HTTPStatus, Source, and ParseResult for diagnostics. NotBefore returns a
// process-local deadline and reports whether the response had a valid hint.
// The deadline cannot be serialized or compared with Unix time.
type Metadata = internalretry.Metadata

// Snapshot samples the SDK's clocks at the first visible response boundary.
// Call it when the final response headers become visible, before reading its body.
func Snapshot(status int, headers map[string][]string) Metadata {
	return internalretry.Snapshot(status, headers)
}

// FromError reads a scheduling snapshot from a bounded error chain.
func FromError(err error) Metadata {
	return internalretry.FromError(err)
}

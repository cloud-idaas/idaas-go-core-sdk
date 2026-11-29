package enums

// FailureMode controls fallback after a Core token refresh failure.
// Both modes reject credentials at or beyond their hard deadline.
type FailureMode string

const (
	FailureModeStrict  FailureMode = "STRICT"
	FailureModeLenient FailureMode = "LENIENT"
	// Legacy aliases remain available to callers upgrading Core independently.
	FailureModeFailFast   FailureMode = "FAIL_FAST"   // STRICT
	FailureModeFailOpen   FailureMode = "FAIL_OPEN"   // LENIENT
	FailureModeFailClosed FailureMode = "FAIL_CLOSED" // STRICT
)

// Package retry implements response sampling and refresh scheduling.
package retry

import (
	"math"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"
)

var processStart = time.Now()

// MonotonicNow returns a process-local duration, shared by all SDK components.
// It must not be serialized or compared with Unix timestamps.
func MonotonicNow() time.Duration { return time.Since(processStart) }

// Metadata is an immutable snapshot. Its zero value means no visible response.
type Metadata struct {
	status    int
	notBefore time.Duration
	source    string
	result    string
}

// HTTPStatus returns a visible status in 100..599, or zero if unavailable.
func (m Metadata) HTTPStatus() int { return m.status }

// EmbeddedUnauthorized preserves the original header snapshot and monotonic
// deadline while correcting the status of an embedded POP authorization error.
func EmbeddedUnauthorized(m Metadata) Metadata {
	m.status = http.StatusUnauthorized
	return m
}

// Source returns seconds or http-date for a successfully parsed hint.
func (m Metadata) Source() string { return m.source }

// ParseResult returns missing, invalid, valid, or empty for the zero value.
func (m Metadata) ParseResult() string { return m.result }

// NotBefore returns the process-local deadline when the hint was valid.
func (m Metadata) NotBefore() (time.Duration, bool) { return m.notBefore, m.result == "valid" }

// Snapshot samples the SDK's clocks at the first visible response boundary.
func Snapshot(status int, headers map[string][]string) Metadata {
	return Parse(status, headers, time.Now(), MonotonicNow())
}

// Parse accepts a single Retry-After field of at most 128 bytes, before OWS
// trimming. All arithmetic rejects overflow; malformed hints never mask errors.
func Parse(status int, headers map[string][]string, wall time.Time, mono time.Duration) Metadata {
	m := Metadata{result: "missing"}
	if status >= 100 && status <= 599 {
		m.status = status
	}
	var value string
	fields := 0
	for k, values := range headers {
		if strings.EqualFold(k, "Retry-After") {
			fields++
			if fields != 1 || len(values) != 1 {
				m.result = "invalid"
				return m
			}
			value = values[0]
		}
	}
	if fields == 0 {
		return m
	}
	m.result = "invalid"
	if len(value) > 128 || strings.ContainsAny(value, "\r\n") || mono < 0 {
		return m
	}
	value = strings.Trim(value, " \t")
	if value == "" {
		return m
	}
	integer := true
	for i := range value {
		if value[i] < '0' || value[i] > '9' {
			integer = false
			break
		}
	}
	var delay time.Duration
	if integer {
		seconds, err := strconv.ParseUint(value, 10, 64)
		if err != nil || seconds > uint64((math.MaxInt64-int64(mono))/int64(time.Second)) {
			return m
		}
		delay = time.Duration(seconds) * time.Second
		m.source = "seconds"
	} else {
		date, err := http.ParseTime(value)
		if err != nil {
			return m
		}
		if date.After(wall) {
			if date.After(wall.Add(time.Duration(math.MaxInt64 - int64(mono)))) {
				return m
			}
			delay = date.Sub(wall)
		}
		m.source = "http-date"
	}
	m.notBefore, m.result = mono+delay, "valid"
	return m
}

// FromError reads optional hints with bounded work even for hostile error trees,
// typed nils, cycles, and third-party accessors that panic.
func FromError(err error) Metadata {
	nodes := 0
	var walk func(error, int) Metadata
	walk = func(e error, depth int) (m Metadata) {
		defer func() { _ = recover() }()
		if nodes >= 64 {
			return m
		}
		// Every attempted visit consumes budget, including empty children and
		// depth-truncated branches, so a wide tree cannot bypass the limit.
		nodes++
		if e == nil || depth > 16 {
			return m
		}
		v := reflect.ValueOf(e)
		switch v.Kind() {
		case reflect.Ptr, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface:
			if v.IsNil() {
				return m
			}
		}
		if hint, ok := e.(interface{ RetryMetadata() Metadata }); ok {
			m = hint.RetryMetadata()
			if m != (Metadata{}) {
				return m
			}
		}
		switch cause := e.(type) {
		case interface{ Unwrap() []error }:
			for _, child := range cause.Unwrap() {
				if nodes >= 64 {
					break
				}
				if found := walk(child, depth+1); found != (Metadata{}) {
					return found
				}
			}
		case interface{ Unwrap() error }:
			return walk(cause.Unwrap(), depth+1)
		}
		return Metadata{}
	}
	return walk(err, 0)
}

const maxServerRetryAfter = 60 * time.Second

// NextRetryAt computes one failed flight's absolute deadline. The caller decides
// whether a failure permits server hints; pass zero Metadata for local-only
// cooling. u and v are independent samples in [0,1]. No sleeping is performed.
func NextRetryAt(failures uint32, completed time.Duration, metadata Metadata, u, v float64) time.Duration {
	b := time.Second
	switch failures {
	case 0, 1:
	case 2:
		b = 2 * time.Second
	case 3:
		b = 4 * time.Second
	case 4:
		b = 8 * time.Second
	default:
		b = 10 * time.Second
	}
	u, v = unit(u), unit(v)
	local := saturatingAdd(completed, b+ceilMillis(float64(b)*0.2*u))
	if server, ok := metadata.NotBefore(); ok {
		maxServer := saturatingAdd(completed, maxServerRetryAfter)
		if server > maxServer {
			server = maxServer
		}
		if server > local {
			return saturatingAdd(server, ceilMillis(float64(b)*0.2*v))
		}
	}
	return local
}

func unit(v float64) float64 {
	if math.IsNaN(v) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}
func ceilMillis(nanos float64) time.Duration {
	return time.Duration(math.Ceil(nanos/float64(time.Millisecond))) * time.Millisecond
}
func saturatingAdd(a, b time.Duration) time.Duration {
	if a > time.Duration(math.MaxInt64)-b {
		return time.Duration(math.MaxInt64)
	}
	return a + b
}

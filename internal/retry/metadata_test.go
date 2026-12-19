package retry

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestParseRetryAfter(t *testing.T) {
	wall := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	future := wall.Add(120 * time.Second)
	tests := []struct {
		name, value string
		valid       bool
		delay       time.Duration
	}{
		{"zero", "0", true, 0}, {"seconds", "120", true, 120 * time.Second},
		{"leading zero", "00120", true, 120 * time.Second},
		{"ows", " \t120\t ", true, 120 * time.Second},
		{"128 bytes", strings.Repeat(" ", 125) + "120", true, 120 * time.Second},
		{"129 bytes", strings.Repeat(" ", 126) + "120", false, 0},
		{"rfc1123", future.Format(http.TimeFormat), true, 120 * time.Second},
		{"rfc850", future.Format(time.RFC850), true, 120 * time.Second},
		{"asctime", future.Format(time.ANSIC), true, 120 * time.Second},
		{"past", wall.Add(-time.Second).Format(http.TimeFormat), true, 0},
		{"long", "3600", true, time.Hour}, {"empty", "", false, 0},
		{"negative", "-1", false, 0}, {"plus", "+1", false, 0}, {"fraction", "1.5", false, 0},
		{"list", "1, 2", false, 0}, {"crlf", "120\r\n", false, 0},
		{"unicode", "１２", false, 0}, {"uint overflow", "18446744073709551616", false, 0},
		{"duration overflow", "9223372037", false, 0},
		{"date overflow", wall.AddDate(300, 0, 0).Format(http.TimeFormat), false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := Parse(503, map[string][]string{"rEtRy-AfTeR": {tt.value}}, wall, 10*time.Second)
			deadline, valid := m.NotBefore()
			if valid != tt.valid || valid && deadline != 10*time.Second+tt.delay {
				t.Fatalf("got %v/%v want delay %v valid %v", deadline, valid, tt.delay, tt.valid)
			}
			if m.HTTPStatus() != 503 {
				t.Fatal("status lost")
			}
			if valid && (m.ParseResult() != "valid" || m.Source() == "") {
				t.Fatal("missing safe parse result")
			}
		})
	}
	for _, headers := range []map[string][]string{
		{"Retry-After": {"1", "2"}}, {"Retry-After": {"1"}, "retry-after": {"1"}}, {"Retry-After": nil},
	} {
		if got := Parse(429, headers, wall, 0); got.ParseResult() != "invalid" {
			t.Fatalf("duplicate accepted: %+v", got)
		}
	}
	if got := Parse(999, nil, wall, 0); got.HTTPStatus() != 0 || got.ParseResult() != "missing" {
		t.Fatalf("invalid status: %+v", got)
	}
	if got := Parse(503, map[string][]string{"Retry-After": {"1"}}, wall, -1); got.ParseResult() != "invalid" {
		t.Fatal("negative monotonic accepted")
	}
	if got := Snapshot(429, map[string][]string{"Retry-After": {"1"}}); got.HTTPStatus() != 429 {
		t.Fatal("snapshot lost status")
	}
	if MonotonicNow() < 0 {
		t.Fatal("negative process clock")
	}
}

type hintedError struct {
	hint  Metadata
	child error
}

func (e *hintedError) Error() string           { return "safe" }
func (e *hintedError) RetryMetadata() Metadata { return e.hint }
func (e *hintedError) Unwrap() error           { return e.child }

type panicError struct{}

func (panicError) Error() string           { return "safe" }
func (panicError) RetryMetadata() Metadata { panic("untrusted accessor") }

type multiError []error

func (multiError) Error() string     { return "safe" }
func (m multiError) Unwrap() []error { return m }

type panicUnwrap struct{}

func (panicUnwrap) Error() string { return "safe" }
func (panicUnwrap) Unwrap() error { panic("untrusted unwrap") }

func TestFromErrorBoundedAndSafe(t *testing.T) {
	m := Parse(503, map[string][]string{"Retry-After": {"120"}}, time.Now(), 0)
	hint := &hintedError{hint: m}
	if got := FromError(fmt.Errorf("wrap: %w", hint)); got != m {
		t.Fatal("lost wrapped hint")
	}
	if got := FromError(multiError{errors.New("plain"), hint}); got != m {
		t.Fatal("lost branched hint")
	}
	var typedNil *hintedError
	cycle := &hintedError{}
	cycle.child = cycle
	for _, err := range []error{nil, typedNil, panicError{}, panicUnwrap{}, cycle, multiError{panicError{}, nil}} {
		if got := FromError(err); got != (Metadata{}) {
			t.Fatalf("unsafe result: %+v", got)
		}
	}
	wide := make(multiError, 100)
	for i := range wide {
		wide[i] = errors.New("plain")
	}
	wide[99] = hint
	if FromError(wide) != (Metadata{}) {
		t.Fatal("node bound exceeded")
	}
}

func TestNextRetryAtRangesAndServerDeadline(t *testing.T) {
	for n, b := range []time.Duration{1, 2, 4, 8, 10, 10} {
		for _, u := range []float64{0, 1} {
			want := 100*time.Second + b*time.Second + time.Duration(float64(b*time.Second)*.2*u)
			if got := NextRetryAt(uint32(n+1), 100*time.Second, Metadata{}, u, 0); got != want {
				t.Fatalf("failure %d u %v got %v want %v", n+1, u, got, want)
			}
		}
	}
	uncapped := Parse(503, map[string][]string{"Retry-After": {"30"}}, time.Now(), 0)
	for _, v := range []float64{0, 1} {
		if got := NextRetryAt(5, 0, uncapped, 0, v); got != 30*time.Second+time.Duration(v*float64(2*time.Second)) {
			t.Fatal("uncapped server deadline or jitter lost", got)
		}
	}
	metadata := Parse(503, map[string][]string{"Retry-After": {"120"}}, time.Now(), 0)
	for _, v := range []float64{0, 1} {
		if got := NextRetryAt(5, 0, metadata, 0, v); got != 60*time.Second+time.Duration(v*float64(2*time.Second)) {
			t.Fatal("server deadline not capped at 60s or jitter lost", got)
		}
	}
	if got := NextRetryAt(1, 0, metadata, 1, .00001); got != 60*time.Second+time.Millisecond {
		t.Fatal("jitter must round up", got)
	}
	if got := NextRetryAt(1, 120*time.Second, metadata, 0, 1); got != 121*time.Second {
		t.Fatal("server should not dominate local", got)
	}
	if got := NextRetryAt(0, 0, Metadata{}, math.NaN(), math.Inf(1)); got != time.Second {
		t.Fatal("NaN not bounded", got)
	}
	if got := NextRetryAt(1, 0, Metadata{}, -1, 0); got != time.Second {
		t.Fatal("negative sample not bounded", got)
	}
	if got := NextRetryAt(1, 0, Metadata{}, 2, 0); got != 1200*time.Millisecond {
		t.Fatal("large sample not bounded", got)
	}
	if got := NextRetryAt(1, time.Duration(math.MaxInt64-1), Metadata{}, 1, 0); got != time.Duration(math.MaxInt64) {
		t.Fatal("overflow", got)
	}
}

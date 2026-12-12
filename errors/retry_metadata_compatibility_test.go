package errors

import (
	"context"
	stderrors "errors"
	"reflect"
	"testing"
	"time"

	internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

func TestRetryMetadataPureWrappersAndDiagnosticCopies(t *testing.T) {
	m := internalretry.Parse(503, map[string][]string{"Retry-After": {"120"}}, time.Now(), 0)
	source := WithRetryMetadata(NewHttpError("ReadTimeOut", "safe", 503, nil), m)
	for _, original := range []error{
		NewCacheError("Cache", "safe", nil), NewUnexpectedError("safe", nil),
		NewCacheError("Cache", "safe", context.DeadlineExceeded),
		NewUnexpectedError("safe", NewCacheError("Cache", "safe", nil)),
	} {
		if WithRetryMetadata(original, m) != original {
			t.Fatal("plain attachment inserted a missing carrier")
		}
		copied := CopyRetryMetadata(original, source)
		if reflect.TypeOf(copied) != reflect.TypeOf(original) || retry.FromError(copied) != m || retry.FromError(original) != (retry.Metadata{}) {
			t.Fatal("diagnostic snapshot changed type, lost metadata or mutated source")
		}
		if stderrors.Is(original, context.DeadlineExceeded) && !stderrors.Is(copied, context.DeadlineExceeded) {
			t.Fatal("safe context classification lost")
		}
	}
	if CopyRetryMetadata(nil, source) != nil {
		t.Fatal("metadata manufactured an error for nil target")
	}
	unknown := NewCacheError("Cache", "safe", &plainRetryError{})
	if WithRetryMetadata(unknown, m) != unknown || CopyRetryMetadata(unknown, source) != unknown {
		t.Fatal("unknown wrapper was rewritten")
	}
	loop := NewCacheError("Cache", "safe", nil)
	loop.Cause = loop
	if WithRetryMetadata(loop, m) != loop {
		t.Fatal("bounded attachment changed an unsupported cycle")
	}
	var deep error = NewHttpError("HTTP", "safe", 503, nil)
	for i := 0; i < 17; i++ {
		deep = NewCacheError("Cache", "safe", deep)
	}
	if WithRetryMetadata(deep, m) != deep {
		t.Fatal("attachment wrote a snapshot beyond the reader's depth limit")
	}
	snapshot := CopyRetryMetadata(loop, source)
	for nodes := 0; snapshot != nil; nodes++ {
		if nodes >= 16 {
			t.Fatal("diagnostic snapshot exceeded its node budget")
		}
		snapshot = stderrors.Unwrap(snapshot)
	}
	var typedNil *CacheError
	if CopyRetryMetadata(typedNil, source) != typedNil {
		t.Fatal("typed nil changed")
	}
}

func TestRetryMetadataAuthorityIsWholeSnapshot(t *testing.T) {
	old := internalretry.Parse(503, map[string][]string{"Retry-After": {"120"}}, time.Now(), 0)
	missing := internalretry.Parse(429, nil, time.Now(), time.Second)
	err := NewCacheError("Cache", "safe", WithRetryMetadata(NewHttpError("HTTP", "safe", 503, nil), old))
	snapshot := WithRetryMetadata(err, missing)
	if retry.FromError(snapshot) != missing || retry.FromError(err) != old {
		t.Fatal("new response did not replace the complete old snapshot")
	}
	if WithRetryMetadata(snapshot, retry.Metadata{}) != snapshot {
		t.Fatal("zero snapshot erased existing metadata")
	}
}

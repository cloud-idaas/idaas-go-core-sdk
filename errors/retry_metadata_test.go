package errors

import (
	"reflect"
	"testing"
	"time"

	internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

func TestRetryMetadataCopiesSDKErrorTypes(t *testing.T) {
	m := internalretry.Parse(503, map[string][]string{"Retry-After": {"120"}}, time.Now(), 0)
	tests := []error{
		NewClientError("safe", "safe", nil), NewServerError("safe", "safe", 503, nil), NewHttpError("safe", "safe", 503, nil),
		NewOAuth2Error(503, "server_error", "secret", "secret", nil), NewCredentialError("safe", "safe", nil),
		NewEncodingError("safe", "safe", nil),
		NewCacheError("safe", "safe", NewHttpError("safe", "safe", 503, nil)),
		NewUnexpectedError("safe", NewHttpError("safe", "safe", 503, nil)),
		NewConfigError("safe", "safe", nil), NewConcurrentOperationError("safe", nil),
	}
	for _, original := range tests {
		t.Run(reflect.TypeOf(original).String(), func(t *testing.T) {
			snapshot := WithRetryMetadata(original, m)
			if reflect.TypeOf(snapshot) != reflect.TypeOf(original) || snapshot == original {
				t.Fatal("error identity not copied")
			}
			if retry.FromError(snapshot) != m || retry.FromError(original) != (retry.Metadata{}) {
				t.Fatal("hint lost or original mutated")
			}
			copy2 := CopyRetryMetadata(original, snapshot)
			if retry.FromError(copy2) != m {
				t.Fatal("safe snapshot lost hint")
			}
			if WithRetryMetadata(original, retry.Metadata{}) != original || WithRetryMetadata(snapshot, m) != snapshot {
				t.Fatal("unchanged metadata altered error identity")
			}
		})
	}
	var typedNil *HttpError
	if WithRetryMetadata(nil, m) != nil || WithRetryMetadata(typedNil, m) != typedNil {
		t.Fatal("nil changed")
	}
	plain := &plainRetryError{}
	if WithRetryMetadata(plain, m) != plain {
		t.Fatal("unknown error replaced")
	}
	oauth := WithRetryMetadata(NewOAuth2Error(503, "server_error", "secret", "secret", nil), m).(*OAuth2Error)
	safe := oauth.Sanitized(nil)
	if retry.FromError(safe) != m || safe.RawBody != "" || safe.OAuthDescription != "" {
		t.Fatal("sanitized protocol snapshot lost hint or leaked diagnostics")
	}
}

type plainRetryError struct{}

func (*plainRetryError) Error() string { return "safe" }

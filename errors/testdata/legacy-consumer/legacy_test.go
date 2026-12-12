package consumer

import (
	"encoding/json"
	"errors"
	"testing"

	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

func TestLegacyPublicErrorLayoutAndBehavior(t *testing.T) {
	cause := errors.New("synthetic")
	cache := sdkerrors.CacheError{"local", "synthetic", cause}
	unexpected := sdkerrors.IDaaSUnexpectedError{"synthetic", cause}
	if cache.Cause != cause || unexpected.Cause != cause || errors.Unwrap(&cache) != cause || errors.Unwrap(&unexpected) != cause {
		t.Fatal("public cause or unwrap changed")
	}
	if !errors.Is(&cache, cause) || !errors.Is(&unexpected, cause) || !cache.Is(&sdkerrors.CacheError{"local", "synthetic", nil}) {
		t.Fatal("legacy Is semantics changed")
	}
	var cacheType *sdkerrors.CacheError
	if !errors.As(&cache, &cacheType) || cacheType != &cache {
		t.Fatal("legacy As semantics changed")
	}
	for _, tc := range []struct {
		err        error
		text, json string
	}{
		{sdkerrors.NewCacheError("local", "synthetic", nil), "[local] synthetic", `{"Code":"local","Message":"synthetic","Cause":null}`},
		{sdkerrors.NewUnexpectedError("synthetic", nil), "[UnexpectedError] synthetic", `{"Message":"synthetic","Cause":null}`},
	} {
		encoded, err := json.Marshal(tc.err)
		if err != nil || tc.err.Error() != tc.text || string(encoded) != tc.json || errors.Unwrap(tc.err) != nil {
			t.Fatalf("legacy nil-Cause behavior changed: %s / %s", tc.err, encoded)
		}
	}
	if sdkerrors.NewCacheError("local", "synthetic", cause).Cause != cause || sdkerrors.NewUnexpectedError("synthetic", cause).Cause != cause {
		t.Fatal("constructors changed Cause identity")
	}
}

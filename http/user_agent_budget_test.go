package http

import (
	"strings"
	"sync"
	"testing"
)

func TestOversizedCoreBuildVersionFallsBackWithinBudget(t *testing.T) {
	oldStamp, oldVersion := sdkVersion, resolvedVersion
	sdkVersion, resolvedVersion, resolveOnce = strings.Repeat("v", 600), "", sync.Once{}
	defer func() { sdkVersion, resolvedVersion, resolveOnce = oldStamp, oldVersion, sync.Once{} }()
	value := BuildUserAgent()
	if len(value) > 512 || !strings.HasPrefix(value, "idaas-go-core-sdk/unknown Go/") {
		t.Fatalf("oversized build version did not fall back safely: length=%d", len(value))
	}
}

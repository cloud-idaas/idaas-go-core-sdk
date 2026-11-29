//go:build integration

package integration

import (
	"fmt"
	"regexp"
	"testing"

	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

// Diagnostic only: a passing diagnostic means metadata was collected, not that
// the failed authentication is accepted. Existing acceptance assertions remain.
func TestLiveECSInitializationDiagnostics(t *testing.T) {
	cfg := liveECSConfig(t)
	factory.Reset()
	t.Cleanup(factory.Reset)
	err := factory.InitWithConfig(cfg)
	code := "unclassified"
	if classified, ok := sdkerrors.AsIDaaSError(err); ok && regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`).MatchString(classified.ErrorCode()) {
		code = classified.ErrorCode()
	}
	t.Logf("ECS_DIAGNOSTIC error_type=%s code=%s", fmt.Sprintf("%T", err), code)
}

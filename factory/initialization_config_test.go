package factory

import (
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

func TestInitializationPreparationRejectsHTTPUnderTLSEnforcement(t *testing.T) {
	cfg := validTestConfig()
	cfg.AllowInsecureEndpoint = true
	if _, err := prepareInitializationConfig(cfg, false, false, true); !sdkerrors.HasCode(err, constants.InsecureTLSDisallowed) {
		t.Fatalf("TLS enforcement allowed insecure endpoint policy: %v", err)
	}
	if !cfg.AllowInsecureEndpoint {
		t.Fatal("validation mutated caller configuration")
	}
}

func TestInitializationReportsIgnoredBetaSettings(t *testing.T) {
	cfg := validTestConfig()
	cfg.MetricsEnabled = true
	cfg.LogLevel = "debug"
	log := &recordingLogger{}
	logInitializationWarnings(cfg, log)
	if log.warnCount("metricsEnabled is parsed but ignored") != 1 || log.warnCount("logLevel is parsed but ignored") != 1 {
		t.Fatal("ignored settings must be observable without changing their behavior")
	}
}

package http

import (
	"runtime/debug"
	"strings"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
)

func TestModuleUserAgentVersion(t *testing.T) {
	const target = "github.com/cloud-idaas/idaas-go-akless-aws-adapter"
	for _, tc := range []struct {
		name, stamped string
		info          *debug.BuildInfo
		want          string
	}{
		{"missing", "", nil, "unknown"},
		{"stamp", " v1.2.3-beta.4 ", nil, "v1.2.3-beta.4"},
		{"empty build info", "(devel)", &debug.BuildInfo{}, "unknown"},
		{"unknown stamp", "unknown", &debug.BuildInfo{Main: debug.Module{Path: target, Version: "v1.2.3"}}, "v1.2.3"},
		{"main module", "0.0.0-dev", &debug.BuildInfo{Main: debug.Module{Path: target, Version: "v1.2.3"}}, "v1.2.3"},
		{"own dependency", "", &debug.BuildInfo{Deps: []*debug.Module{nil, {Path: modulePath, Version: "v9.9.9"}, {Path: target, Version: "v1.2.3"}}}, "v1.2.3"},
		{"stamp overrides dependency", "v2.3.4", &debug.BuildInfo{Deps: []*debug.Module{{Path: target, Version: "v1.2.3"}}}, "v2.3.4"},
		{"versioned replacement", "", &debug.BuildInfo{Deps: []*debug.Module{{Path: target, Version: "v1.2.3", Replace: &debug.Module{Version: "v2.3.4"}}}}, "v2.3.4"},
		{"local replacement", "", &debug.BuildInfo{Deps: []*debug.Module{{Path: target, Version: "v1.2.3", Replace: &debug.Module{Path: "../local"}}}}, "unknown"},
		{"development dependency", "", &debug.BuildInfo{Deps: []*debug.Module{{Path: target, Version: "(devel)"}}}, "unknown"},
		{"no matching module", "", &debug.BuildInfo{Deps: []*debug.Module{{Path: modulePath, Version: "v9.9.9"}}}, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := moduleUserAgentVersion(target, tc.stamped, tc.info); got != tc.want {
				t.Errorf("module version = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBuildUserAgentWithModule(t *testing.T) {
	disabled := false
	h := &config.HttpConfiguration{UserAgentHostnameEnabled: &disabled, UserAgentApplicationName: "test-app"}
	base, err := BuildUserAgentWithConfiguration(h)
	if err != nil {
		t.Fatal(err)
	}
	const module = "github.com/cloud-idaas/idaas-go-akless-aws-adapter"
	got, err := BuildUserAgentWithModule(h, module, "v2.3.4-beta.1+build.5")
	if err != nil || got != "idaas-go-akless-aws-adapter/v2.3.4-beta.1+build.5 "+base {
		t.Fatalf("combined module UA mismatch: got=%q want=%q error=%v", got, "idaas-go-akless-aws-adapter/v2.3.4-beta.1+build.5 "+base, err)
	}
	if strings.Count(got, "idaas-go-core-sdk/") != 1 || strings.Contains(got, "hostname/") {
		t.Fatal("combined UA duplicated Core or ignored hostname opt-out")
	}

	// Valid UserAgent override replaces the module UA completely.
	overrideUA, err := BuildUserAgentWithModule(&config.HttpConfiguration{UserAgent: "custom-module-ua/1.0"}, module, "v2.3.4")
	if err != nil || overrideUA != "custom-module-ua/1.0" {
		t.Fatalf("module UA override mismatch: got=%q err=%v", overrideUA, err)
	}

	// Invalid module paths still return configuration error.
	for _, tc := range []struct {
		name, path, version string
		h                   *config.HttpConfiguration
	}{
		{"empty module", "", "v1", h},
		{"trailing slash", module + "/", "v1", h},
		{"dot", ".", "v1", h},
		{"parent", "..", "v1", h},
		{"duplicate Core", modulePath, "v1", h},
		{"invalid repository", "example.test/bad repo", "v1", h},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value, err := BuildUserAgentWithModule(tc.h, tc.path, tc.version)
			if err == nil || value != "" {
				t.Fatal("invalid module path accepted")
			}
		})
	}

	// Invalid/oversized version or metadata falls back/sanitizes cleanly without blocking.
	for _, tc := range []struct {
		name, version string
		h             *config.HttpConfiguration
		wantSubstr    string
	}{
		{"version controls", "v1\r\nInjected:bad", h, "idaas-go-akless-aws-adapter/unknown idaas-go-core-sdk/"},
		{"version product separator", "v1/bad", h, "idaas-go-akless-aws-adapter/unknown idaas-go-core-sdk/"},
		{"version whitespace", "v1 bad", h, "idaas-go-akless-aws-adapter/unknown idaas-go-core-sdk/"},
		{"oversized version", strings.Repeat("x", maxUserAgentLength), h, "idaas-go-akless-aws-adapter/unknown idaas-go-core-sdk/"},
		{"invalid metadata", "v1", &config.HttpConfiguration{UserAgentHostnameEnabled: &disabled, UserAgentApplicationName: "bad\nlabel"}, "app/badlabel"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value, err := BuildUserAgentWithModule(tc.h, module, tc.version)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(value) > maxUserAgentLength || !strings.Contains(value, tc.wantSubstr) {
				t.Fatalf("got %q, expected substr %q within 512 bytes", value, tc.wantSubstr)
			}
		})
	}
}

func TestUserAgentProductToken(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{{"", false}, {"v1.2.3-beta+build_1", true}, {"VERSION", true}, {"bad/token", false}, {"bad token", false}, {"bad\u00e9", false}} {
		if userAgentProductToken(tc.value) != tc.want {
			t.Errorf("product token validation mismatch for %q", tc.value)
		}
	}
}

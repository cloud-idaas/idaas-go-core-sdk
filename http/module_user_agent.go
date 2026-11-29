package http

import (
	"path"
	"runtime/debug"
	"strings"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

// BuildUserAgentWithModule appends an SDK module's repository name and its own
// version to Core's configured User-Agent. modulePath is the SDK's Go module
// path; its final element must be the repository name. A non-development
// stampedVersion takes precedence over build metadata. Local replacements and
// unavailable versions use 0.0.0-dev rather than claiming a released version.
// Call this at client construction to snapshot hostname and diagnostic labels.
func BuildUserAgentWithModule(h *config.HttpConfiguration, modulePath, stampedVersion string) (string, error) {
	name := path.Base(modulePath)
	if modulePath == "" || strings.HasSuffix(modulePath, "/") || name == "." || name == ".." || name == sdkName || !userAgentProductToken(name) {
		return "", sdkerrors.NewConfigError(constants.InvalidParameter, "User-Agent module must identify an SDK repository other than Core", nil)
	}
	base, err := BuildUserAgentWithConfiguration(h)
	if err != nil {
		return "", err
	}
	info, _ := debug.ReadBuildInfo()
	version := moduleUserAgentVersion(modulePath, stampedVersion, info)
	if !userAgentProductToken(version) {
		return "", sdkerrors.NewConfigError(constants.InvalidParameter, "User-Agent module version must be a product token", nil)
	}
	value := base + " " + name + "/" + version
	if err := config.ValidateUserAgentValue(value); err != nil {
		return "", err
	}
	return value, nil
}

func moduleUserAgentVersion(modulePath, stamped string, info *debug.BuildInfo) string {
	if v := strings.TrimSpace(stamped); v != "" && v != defaultSdkVersion && v != "(devel)" {
		return v
	}
	if info == nil {
		return defaultSdkVersion
	}
	var selected *debug.Module
	if info.Main.Path == modulePath {
		selected = &info.Main
	} else {
		for _, dep := range info.Deps {
			if dep != nil && dep.Path == modulePath {
				selected = dep
				break
			}
		}
	}
	if selected != nil {
		if selected.Replace != nil {
			selected = selected.Replace
		}
		if v := strings.TrimSpace(selected.Version); v != "" && v != "(devel)" {
			return v
		}
	}
	return defaultSdkVersion
}

func userAgentProductToken(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._+-", r) {
			continue
		}
		return false
	}
	return true
}

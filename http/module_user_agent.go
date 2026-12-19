package http

import (
	"context"
	"fmt"
	"path"
	"runtime/debug"
	"strings"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
)

// BuildUserAgentWithModule composes a module-initiated User-Agent placing
// <module>/<module-version> first, followed by idaas-go-core-sdk/<core-version>,
// Go/<ver> OS(<goos>; <goarch>), and optional sanitized diagnostic metadata.
// A non-development stampedVersion takes precedence over build metadata.
// Local replacements and unavailable versions fall back to "unknown".
func BuildUserAgentWithModule(h *config.HttpConfiguration, modulePath, stampedVersion string) (string, error) {
	name := path.Base(modulePath)
	if modulePath == "" || strings.HasSuffix(modulePath, "/") || len(name) > maxUserAgentFieldLength || name == "." || name == ".." || name == sdkName || !userAgentProductToken(name) {
		return "", sdkerrors.NewConfigError(constants.InvalidParameter, "User-Agent module must identify an SDK repository other than Core", nil)
	}
	info, _ := debug.ReadBuildInfo()
	version := moduleUserAgentVersion(modulePath, stampedVersion, info)
	coreComponent := fmt.Sprintf("%s/%s", sdkName, resolveSdkVersion())
	prefix := buildUserAgentPrefix([]string{name + "/" + version, coreComponent})
	if len(prefix) > maxUserAgentLength && version != defaultSdkVersion {
		logger.Default().Warn(context.Background(),
			"module User-Agent prefix exceeded 512-byte limit; falling back version to unknown",
			"event", "http.userAgent.invalidVersion",
		)
		version = defaultSdkVersion
	}
	return composeUserAgent([]string{name + "/" + version, coreComponent}, h), nil
}

func moduleUserAgentVersion(modulePath, stamped string, info *debug.BuildInfo) string {
	if s := strings.TrimSpace(stamped); s != "" && !isUnstampedVersion(s) {
		if len(s) <= maxUserAgentFieldLength && userAgentProductToken(s) {
			return s
		}
		logger.Default().Warn(context.Background(),
			"invalid stamped SDK version; falling back to unknown",
			"event", "http.userAgent.invalidVersion",
		)
		return defaultSdkVersion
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
		if v := strings.TrimSpace(selected.Version); !isUnstampedVersion(v) && len(v) <= maxUserAgentFieldLength && userAgentProductToken(v) {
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

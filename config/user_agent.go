package config

import (
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

// Deprecated: Preserved for legacy Wave 2 modules. New Core User-Agent builders enforce 128/512 caps internally.
const MaxUserAgentFieldLength = 256

// Deprecated: Preserved for legacy Wave 2 modules. New Core User-Agent builders enforce 128/512 caps internally.
const MaxUserAgentLength = 2048

// ValidateUserAgentConfiguration rejects control/non-ASCII bytes and legacy 256-byte field overflows.
// Deprecated: Preserved for legacy Wave 2 compatibility; Core HTTP builders sanitize metadata without blocking.
func ValidateUserAgentConfiguration(h *HttpConfiguration) error {
	if h == nil {
		return nil
	}
	for _, value := range []string{h.UserAgentHostname, h.UserAgentApplicationName, h.UserAgentApplicationVersion, h.UserAgentDeploymentEnvironment} {
		if len(value) > MaxUserAgentFieldLength {
			return errors.NewConfigError(constants.InvalidParameter, "User-Agent metadata field exceeds 256 bytes", nil)
		}
		for i := 0; i < len(value); i++ {
			if value[i] < 32 || value[i] > 126 {
				return errors.NewConfigError(constants.InvalidParameter, "User-Agent metadata must contain printable ASCII characters", nil)
			}
		}
	}
	return nil
}

// ValidateUserAgentValue bounds a header value against the legacy 2048-byte limit and printable ASCII bytes.
// Deprecated: Preserved for legacy Wave 2 compatibility; Core HTTP builders enforce the 512-byte limit internally.
func ValidateUserAgentValue(value string) error {
	if len(value) > MaxUserAgentLength {
		return errors.NewConfigError(constants.InvalidParameter, "User-Agent exceeds 2048 bytes", nil)
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 32 || value[i] > 126 {
			return errors.NewConfigError(constants.InvalidParameter, "User-Agent must contain printable ASCII characters", nil)
		}
	}
	return nil
}

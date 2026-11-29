package config

import (
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

const MaxUserAgentFieldLength = 256
const MaxUserAgentLength = 2048

// ValidateUserAgentConfiguration rejects control/non-ASCII bytes before HTTP.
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

// ValidateUserAgentValue bounds the final header, including runtime/plugin data.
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

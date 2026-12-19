package diagnostic

import (
	"regexp"

	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// ValidIdentifier accepts bounded diagnostic codes and request IDs.
func ValidIdentifier(value string) bool {
	return identifier.MatchString(value) && errors.RedactDescription(value) == value
}

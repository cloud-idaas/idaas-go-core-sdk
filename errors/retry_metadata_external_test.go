package errors_test

import (
	"os/exec"
	"testing"

	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

func TestLegacyExternalErrorConsumer(t *testing.T) {
	// Unkeyed external literals are valid legacy Go source. Vet discourages them,
	// so compile this compatibility fixture separately from normal SDK vet checks.
	cmd := exec.Command("go", "test", "-vet=off", "./testdata/legacy-consumer/legacy_test.go")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("legacy external consumer failed: %v\n%s", err, output)
	}
}

func TestExistingKeyedErrorLiteralsRemainUsable(t *testing.T) {
	errors := []error{
		&sdkerrors.ClientError{Code: "safe", Message: "safe"},
		&sdkerrors.ServerError{Code: "safe", Message: "safe", StatusCode: 503},
		&sdkerrors.HttpError{Code: "safe", Message: "safe", StatusCode: 429},
		&sdkerrors.OAuth2Error{HTTPStatus: 503, OAuthCode: "server_error"},
		&sdkerrors.CredentialError{Code: "safe", Message: "safe"},
		&sdkerrors.EncodingError{Code: "safe", Message: "safe"},
		&sdkerrors.CacheError{Code: "safe", Message: "safe"},
		&sdkerrors.IDaaSUnexpectedError{Message: "safe"},
	}
	for _, err := range errors {
		if err.Error() == "" {
			t.Fatal("empty summary")
		}
	}
}

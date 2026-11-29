package authentication

import (
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/util"
)

// metadataResponseError keeps upstream content out of routine error summaries.
// The bounded body remains available only through explicit diagnostics.
func metadataResponseError(code, message string, response *domain.HttpResponse) *errors.HttpError {
	err := errors.NewHttpError(code, message, response.StatusCode, nil)
	err.RawBody = util.TruncateForError(response.Body, 512)
	return err
}

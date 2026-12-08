package http

import (
	"net/http"

	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/diagnostic"
)

// httpFailureCause keeps original typed diagnostics available through Unwrap,
// without rendering request URLs or arbitrary transport text in routine logs.
type httpFailureCause struct{ cause error }

func (e httpFailureCause) Error() string    { return "HTTP operation failed" }
func (e httpFailureCause) String() string   { return e.Error() }
func (e httpFailureCause) GoString() string { return e.String() }
func (e httpFailureCause) Unwrap() error    { return e.cause }

func protectHTTPFailure(cause error) error {
	if cause == nil {
		return nil
	}
	return httpFailureCause{cause: cause}
}

func newHTTPFailure(code, message string, status int, cause error) *errors.HttpError {
	return errors.NewHttpError(code, message, status, protectHTTPFailure(cause))
}

// A failed or rejected body is unavailable for diagnostics, but its headers
// have already arrived. Honor the service-specific header before common ones.
func responseBodyFailure(resp *http.Response, failure *errors.HttpError) *errors.HttpError {
	response := domain.HttpResponse{Headers: resp.Header}
	return failure.WithRequestId(response.RequestIdMatching(diagnostic.ValidIdentifier, "X-Acs-Request-Id"))
}

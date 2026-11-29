package http

import "github.com/cloud-idaas/idaas-go-core-sdk/errors"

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

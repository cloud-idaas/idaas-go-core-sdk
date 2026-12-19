package oauth2

import (
	"context"
	"io"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/internal/transport"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

func tokenTransportFailure(err error, metadata retry.Metadata) error {
	if metadata == (retry.Metadata{}) {
		// These fixed sentinels contain no transport text. Preserve direct equality.
		switch err {
		case io.EOF, io.ErrUnexpectedEOF, context.Canceled, context.DeadlineExceeded:
			return err
		}
	}
	// Preserve the existing fallback for errors that cannot carry the snapshot.
	attached := errors.WithRetryMetadata(err, metadata)
	detail := errors.Classify(attached)
	code := detail.ErrorCode
	if !errors.IsBoundedErrorCode(code) {
		// TransportError is retryable. Don't promote opaque failures to retries.
		code = constants.ClientError
		if detail.IsRetryable || (metadata != (retry.Metadata{}) && retry.FromError(attached) != metadata) {
			code = "TransportError"
		}
	}
	status := detail.StatusCode
	if status == 0 {
		status = metadata.HTTPStatus()
	}
	id := detail.RequestId
	if !errors.IsValidRequestId(id) {
		id = ""
	}
	const message = "Token HTTP request failed"
	cause := transport.Protect(err)
	failure := errors.NewHttpError(code, message, status, cause).WithRequestId(id)
	// Without a status the SDK can rely on the protocol type alone. Preserve
	// that fallback even for a wrapped client or server error.
	if status == 0 {
		switch detail.Kind {
		case errors.ErrorKindInvalidRequest:
			return errors.NewClientError(code, message, cause).WithRequestId(id)
		case errors.ErrorKindTransient:
			if !errors.IsRetryable(failure) {
				return errors.NewServerError(code, message, 0, cause).WithRequestId(id)
			}
		}
	}
	return failure
}

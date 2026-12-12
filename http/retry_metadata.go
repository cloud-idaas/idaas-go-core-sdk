package http

import (
	"context"

	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

// RetryMetadataClient is an optional transport extension. Metadata must describe
// the final response and be sampled as soon as its headers are visible, before
// reading its body. Existing HttpClient implementations need not implement it.
type RetryMetadataClient interface {
	ExecuteContextWithRetryMetadata(context.Context, *domain.HttpRequest) (*domain.HttpResponse, retry.Metadata, error)
}

// ExecuteContextWithRetryMetadata preserves a transport's receive-time snapshot.
// For older custom transports it samples at their return boundary; clock jumps
// before that first visible boundary cannot be reconstructed.
func ExecuteContextWithRetryMetadata(client HttpClient, ctx context.Context, request *domain.HttpRequest) (*domain.HttpResponse, retry.Metadata, error) {
	// Exact SDK types use the private receive-time path. An external client
	// embedding DefaultHttpClient still controls its ExecuteContext dispatch.
	switch transport := client.(type) {
	case *DefaultHttpClient:
		return transport.executeWithRetryMetadata(ctx, request)
	case *userAgentClient:
		return transport.executeWithRetryMetadata(ctx, request)
	case RetryMetadataClient:
		return transport.ExecuteContextWithRetryMetadata(ctx, request)
	}
	resp, err := client.ExecuteContext(ctx, request)
	metadata := retry.FromError(err)
	if metadata == (retry.Metadata{}) && resp != nil {
		metadata = retry.Snapshot(resp.StatusCode, resp.Headers)
	}
	return resp, metadata, errors.WithRetryMetadata(err, metadata)
}

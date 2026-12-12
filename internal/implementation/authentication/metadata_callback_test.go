package authentication

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

type metadataCallbackError struct {
	callback func()
	unwrap   bool
}

func (*metadataCallbackError) Error() string { return "synthetic transport failure" }
func (e *metadataCallbackError) RetryMetadata() retry.Metadata {
	if !e.unwrap {
		e.callback()
	}
	return retry.Metadata{}
}
func (e *metadataCallbackError) Unwrap() error {
	if e.unwrap {
		e.callback()
	}
	return nil
}

type metadataCallbackClient struct {
	sdkhttp.HttpClient
	failure error
	onCall  func()
}

func (c *metadataCallbackClient) ExecuteContextWithRetryMetadata(context.Context, *domain.HttpRequest) (*domain.HttpResponse, retry.Metadata, error) {
	if c.onCall != nil {
		c.onCall()
	}
	return nil, retry.Metadata{}, c.failure
}

func callbackMetadataProvider(cloud string, client *metadataCallbackClient) (provider.OidcTokenProvider, *metadataSource) {
	if cloud == "gcp" {
		p := NewGcpVmOidcTokenProvider(client, "https://issuer.invalid")
		return p, &p.metadataSource
	}
	p := NewAzureVmOidcTokenProvider(client)
	return p, &p.metadataSource
}

func TestMetadataErrorAccessorsRunOutsideSourceLock_GR17(t *testing.T) {
	for _, cloud := range []string{"gcp", "azure"} {
		for _, unwrap := range []bool{false, true} {
			accessor := "metadata"
			if unwrap {
				accessor = "unwrap"
			}
			t.Run(cloud+"/"+accessor, func(t *testing.T) {
				client := &metadataCallbackClient{}
				p, source := callbackMetadataProvider(cloud, client)
				defer source.Close()
				var underLock, calls int32
				client.failure = &metadataCallbackError{unwrap: unwrap, callback: func() {
					atomic.AddInt32(&calls, 1)
					if !source.mu.TryLock() {
						atomic.StoreInt32(&underLock, 1)
						return
					}
					source.mu.Unlock()
				}}
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				if _, err := p.GetOidcTokenWithContext(ctx); err == nil || ctx.Err() != nil {
					t.Fatalf("source failure did not complete within budget: %v", err)
				}
				if atomic.LoadInt32(&calls) == 0 || atomic.LoadInt32(&underLock) != 0 {
					t.Fatal("injected error accessor was skipped or ran under the source lock")
				}
			})
		}
	}
}

func TestMetadataErrorAccessorCanCloseSource_GR17(t *testing.T) {
	for _, cloud := range []string{"gcp", "azure"} {
		for _, unwrap := range []bool{false, true} {
			accessor := "metadata"
			if unwrap {
				accessor = "unwrap"
			}
			t.Run(cloud+"/"+accessor, func(t *testing.T) {
				client := &metadataCallbackClient{}
				p, source := callbackMetadataProvider(cloud, client)
				started := make(chan *metadataFlight, 1)
				client.onCall = func() {
					source.mu.Lock()
					flight := source.inflight
					source.mu.Unlock()
					started <- flight
				}
				client.failure = &metadataCallbackError{unwrap: unwrap, callback: func() { _ = source.Close() }}
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				token, err := p.GetOidcTokenWithContext(ctx)
				if token != "" || !errors.Is(err, context.Canceled) || ctx.Err() != nil {
					t.Fatalf("reentrant Close did not complete: %v", err)
				}
				flight := <-started
				select {
				case <-flight.done:
				case <-ctx.Done():
					t.Fatal("closed source stranded its worker")
				}
				source.mu.Lock()
				invalid := source.failure != nil || source.failures != 0 || source.cachedToken != "" || source.inflight != nil
				source.mu.Unlock()
				if invalid {
					t.Fatal("closed source published a result or failure")
				}
				if _, err := p.GetOidcTokenWithContext(ctx); !errors.Is(err, context.Canceled) {
					t.Fatal("subsequent read of closed source did not terminate")
				}
			})
		}
	}
}

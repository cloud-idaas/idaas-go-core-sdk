package authentication

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
)

func TestMetadataFailureSnapshotDoesNotRetainTransportCause(t *testing.T) {
	cause := errors.New("controlled metadata transport failure")
	client := &mockGcpHttpClient{executeFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
		return nil, cause
	}}
	_, err := NewGcpVmOidcTokenProvider(client, "https://issuer.example.test").GetOidcTokenWithContext(context.Background())
	if err == nil || errors.Is(err, cause) || strings.Contains(err.Error(), cause.Error()) {
		t.Fatal("shared metadata failure must not retain arbitrary transport errors or text")
	}
}

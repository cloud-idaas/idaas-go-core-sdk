package authentication

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
)

func TestMetadataErrorWrapsCauseOnce(t *testing.T) {
	cause := errors.New("controlled metadata transport failure")
	client := &mockGcpHttpClient{executeFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
		return nil, cause
	}}
	_, err := NewGcpVmOidcTokenProvider(client, "https://issuer.example.test").GetOidcTokenWithContext(context.Background())
	if !errors.Is(err, cause) || strings.Count(err.Error(), cause.Error()) != 1 {
		t.Fatal("metadata error must retain its cause without repeating the cause text")
	}
}

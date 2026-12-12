package oauth2

import (
	"context"
	stderrors "errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

type receiveSnapshotClient struct {
	*MockHttpClient
	metadata retry.Metadata
}

func TestOAuthProjectionKeepsOptionalTransportErrorHints(t *testing.T) {
	m := internalretry.Parse(503, map[string][]string{"Retry-After": {"120"}}, time.Now(), 0)
	for _, input := range []error{io.ErrUnexpectedEOF, sdkerrors.NewCacheError("Remote", "safe", nil)} {
		u := NewOAuth2TokenUtil(receiveSnapshotClient{MockHttpClient: &MockHttpClient{Error: input}, metadata: m})
		_, err := u.GetTokenByClientCredentials("https://fixture.invalid/token", "client", "secret", "")
		if retry.FromError(err) != m || !stderrors.Is(err, input) {
			t.Fatal("transport hint or cause lost")
		}
	}
	u := NewOAuth2TokenUtil(receiveSnapshotClient{MockHttpClient: &MockHttpClient{Error: io.EOF}})
	_, err := u.GetTokenByClientCredentials("https://fixture.invalid/token", "client", "secret", "")
	if err != io.EOF {
		t.Fatal("zero snapshot changed legacy error identity")
	}
}

func (c receiveSnapshotClient) ExecuteContextWithRetryMetadata(ctx context.Context, request *domain.HttpRequest) (*domain.HttpResponse, retry.Metadata, error) {
	resp, err := c.MockHttpClient.ExecuteContext(ctx, request)
	return resp, c.metadata, err
}

func TestOAuthProjectionPreservesReceiveSnapshot(t *testing.T) {
	// The response date is deliberately in the past at projection time. Only the
	// transport's receive snapshot knows it originally meant a 120-second wait.
	wall := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	headers := map[string][]string{"Retry-After": {"Sat, 01 Jan 2000 00:02:00 GMT"}}
	for _, status := range []int{429, 503} {
		for _, body := range []string{"", "not-json secret-fixture", string([]byte{0xff}), `{"error":"temporarily_unavailable","error_description":"secret-fixture"}`} {
			t.Run(fmt.Sprintf("%d/%q", status, body), func(t *testing.T) {
				metadata := internalretry.Parse(status, headers, wall, 0)
				client := receiveSnapshotClient{MockHttpClient: &MockHttpClient{Response: &domain.HttpResponse{StatusCode: status, Headers: headers, Body: []byte(body)}}, metadata: metadata}
				u := NewOAuth2TokenUtil(client)
				_, err := u.GetTokenByClientCredentials("https://fixture.invalid/token", "client", "secret", "")
				if err == nil || retry.FromError(err) != metadata {
					t.Fatalf("projection changed fixed hint: %v", err)
				}
				deadline, valid := retry.FromError(err).NotBefore()
				if !valid || deadline != 120*time.Second {
					t.Fatal("HTTP date re-parsed after body")
				}
				if strings.Contains(err.Error(), "secret-fixture") {
					t.Fatal("body leaked")
				}
			})
		}
	}
	metadata := internalretry.Parse(503, headers, wall, 0)
	readError := sdkerrors.NewHttpError("ReadTimeOut", "response unavailable", 503, nil)
	u := NewOAuth2TokenUtil(receiveSnapshotClient{MockHttpClient: &MockHttpClient{Error: readError}, metadata: metadata})
	_, err := u.GetTokenByClientCredentials("https://fixture.invalid/token", "client", "secret", "")
	if retry.FromError(err) != metadata || retry.FromError(readError) != (retry.Metadata{}) {
		t.Fatal("read failure lost hint or mutated original")
	}
}

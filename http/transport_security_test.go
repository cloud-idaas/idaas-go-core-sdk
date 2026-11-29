package http

import (
	"context"
	stderrors "errors"
	"fmt"
	stdhttp "net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

type failingSecretTransport struct{ cause error }

func (f failingSecretTransport) RoundTrip(*stdhttp.Request) (*stdhttp.Response, error) {
	return nil, f.cause
}

func TestTransportErrorsOmitEndpointAndCauseSecrets(t *testing.T) {
	const secret = "opaque-endpoint-and-cause-secret"
	cause := stderrors.New(secret)
	client := NewDefaultHttpClient(2000, 2000)
	client.client.Transport = failingSecretTransport{cause}
	defer client.CloseIdleConnections()
	_, err := client.ExecuteContext(context.Background(), &domain.HttpRequest{URL: "https://example.test/token?credential=" + secret, Method: enums.HttpMethodGet})
	if err == nil || !stderrors.Is(err, cause) {
		t.Fatal("transport cause was not retained")
	}
	var original *url.Error
	if !stderrors.As(err, &original) || !strings.Contains(original.URL, secret) {
		t.Fatal("explicit URL error diagnostics were lost")
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if strings.Contains(fmt.Sprintf(format, err), secret) {
			t.Errorf("routine error formatting %s leaked a credential", format)
		}
		var detail *sdkerrors.HttpError
		if !stderrors.As(err, &detail) || strings.Contains(fmt.Sprintf(format, detail.Cause), secret) {
			t.Errorf("formatted transport cause %s leaked a credential", format)
		}
	}
}

func TestMalformedRequestURLsDoNotLeakSecrets(t *testing.T) {
	const secret = "opaque-url-secret"
	for _, query := range []map[string][]string{nil, {"credential": {secret}}} {
		client := NewDefaultHttpClient(2000, 2000)
		_, err := client.Execute(&domain.HttpRequest{URL: "https://example.test/%zz?credential=" + secret, Method: enums.HttpMethodGet, QueryParams: query})
		client.CloseIdleConnections()
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Fatal("malformed URL diagnostics were reflected in a routine error")
		}
	}
}

package authentication

import (
	"context"
	stderrors "errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
)

func TestMetadataErrorBodyIsExplicitDiagnosticOnly(t *testing.T) {
	const marker = "synthetic-sensitive-marker"
	for _, cloud := range []string{"aws", "ecs"} {
		for _, phase := range []string{"token", "pkcs7"} {
			t.Run(cloud+"/"+phase, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/"+phase {
						w.WriteHeader(401)
						_, _ = fmt.Fprint(w, marker+strings.Repeat("x", 1024))
						return
					}
					_, _ = fmt.Fprint(w, "synthetic-metadata-token")
				}))
				defer server.Close()
				client := sdkhttp.NewDefaultHttpClient(2000, 2000)
				defer client.CloseIdleConnections()
				var err error
				if cloud == "aws" {
					p := NewAwsEc2AttestedDocumentProvider(client, 0)
					p.tokenUrl, p.pkcs7Url = server.URL+"/token", server.URL+"/pkcs7"
					_, err = p.GetAttestedDocumentWithContext(context.Background())
				} else {
					p := NewAlibabaCloudEcsAttestedDocumentProvider(client, "instance", 0)
					p.tokenUrl, p.pkcs7UrlTemplate = server.URL+"/token", server.URL+"/pkcs7?audience=%s"
					_, err = p.GetAttestedDocumentWithContext(context.Background())
				}
				var detail *sdkerrors.HttpError
				if !stderrors.As(err, &detail) || detail.StatusCode != 401 || detail.ErrorCode() == "" {
					t.Fatalf("HTTP classification lost: %v", err)
				}
				if strings.Contains(err.Error(), marker) || strings.Contains(detail.ErrorMessage(), marker) {
					t.Fatal("upstream credential leaked into ordinary error text")
				}
				for _, value := range []interface{}{detail, *detail} {
					for _, format := range []string{"%v", "%+v", "%#v"} {
						if strings.Contains(fmt.Sprintf(format, value), marker) {
							t.Fatal("upstream credential leaked through error formatting")
						}
					}
				}
				if !strings.Contains(detail.RawBody, marker) || len(detail.RawBody) > 600 {
					t.Fatal("bounded explicit diagnostics were lost")
				}
			})
		}
	}
}

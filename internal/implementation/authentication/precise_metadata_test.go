package authentication

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

func TestMetadataFailureClassification(t *testing.T) {
	for _, vendor := range []string{"Ec2", "Ecs"} {
		for _, phase := range []string{"MetadataToken", "IdentityDocument"} {
			n := 0
			client := &mockAuthHttpClient{executeFn: func(*domain.HttpRequest) (*domain.HttpResponse, error) {
				n++
				body := " "
				if phase == "IdentityDocument" && n == 1 {
					body = "metadata"
				}
				return &domain.HttpResponse{StatusCode: 200, Body: []byte(body)}, nil
			}}
			var err error
			if vendor == "Ec2" {
				_, err = NewAwsEc2AttestedDocumentProvider(client, 0).GetAttestedDocument()
			} else {
				_, err = NewAlibabaCloudEcsAttestedDocumentProvider(client, "instance", 0).GetAttestedDocument()
			}
			c := errors.Classify(err)
			if !c.IsRetryable || c.IsThrottling || c.ErrorCode != "Empty"+vendor+phase {
				t.Fatal(vendor, phase, c)
			}
		}
	}
	path := filepath.Join(t.TempDir(), "token")
	source := NewFileOidcTokenProvider(path)
	if _, err := source.GetOidcToken(); errors.Classify(err).Kind != errors.ErrorKindConfiguration {
		t.Fatal("missing OIDC file", err)
	}
	if err := os.WriteFile(path, []byte(makeFakeJwtForFile(time.Now().Add(-time.Minute).Unix())), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := source.GetOidcToken(); errors.Classify(err).Kind != errors.ErrorKindTransient {
		t.Fatal("expired projected token", err)
	}
}

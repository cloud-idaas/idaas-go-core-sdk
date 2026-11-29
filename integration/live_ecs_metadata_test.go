//go:build integration

package integration

import (
	"context"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/internal/implementation/authentication"
)

// Isolate the SDK's real IMDSv2 source from a blocked IDaaS ingress. ASN.1 checks
// establish CMS shape only; they do not stand in for server signature/trust checks.
func TestLiveECSMetadataSource(t *testing.T) {
	cfg := liveECSConfig(t)
	client := newHttpClientFromConfig(cfg)
	if closer, ok := client.(interface{ CloseIdleConnections() }); ok {
		defer closer.CloseIdleConnections()
	}
	source := authentication.NewAlibabaCloudEcsAttestedDocumentProvider(client, cfg.InstanceId, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	first, err := source.GetAttestedDocumentWithContext(ctx)
	if err != nil || strings.TrimSpace(first) == "" {
		t.Fatal("SDK did not fetch a real ECS signed document")
	}
	var data []byte
	if block, _ := pem.Decode([]byte(first)); block != nil {
		data = block.Bytes
	} else {
		data, err = base64.StdEncoding.DecodeString(strings.TrimSpace(first))
	}
	var info struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}
	if err != nil {
		t.Fatal("metadata document was not valid CMS encoding")
	}
	rest, err := asn1.Unmarshal(data, &info)
	if err != nil || len(rest) != 0 || !info.Type.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}) {
		t.Fatal("metadata document was not a CMS SignedData envelope")
	}
	t.Log("ECS_STAGE=sdk_real_imdsv2_signed_document_fetched")
	time.Sleep(1100 * time.Millisecond)
	second, err := source.GetAttestedDocumentWithContext(ctx)
	if err != nil || second == "" || second == first {
		t.Fatal("same metadata provider did not request a fresh signed document")
	}
	t.Log("ECS_STAGE=sdk_real_metadata_source_refetched")
}

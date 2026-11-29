//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
)

// No credentials are sent. The reserved .invalid name exercises the actual OS
// resolver; the same production client must then fetch the real public JWKS.
func TestLiveDNSFailureAndPublicEndpointRecovery(t *testing.T) {
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_REAL_DNS") != "on" {
		t.Skip("explicit real DNS and public HTTPS endpoint probe required")
	}
	cfg := loadConfig(t, "client_secret_basic")
	u, err := url.Parse(cfg.IssuerEndpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || net.ParseIP(u.Hostname()) != nil || u.Hostname() == "localhost" {
		t.Fatal("verified remote HTTPS issuer required")
	}
	client := sdkhttp.NewDefaultHttpClient(5000, 10000)
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	response, err := client.ExecuteContext(ctx, &domain.HttpRequest{Method: enums.HttpMethodGet, URL: "https://sdk-dns-negative.invalid/"})
	var dns *net.DNSError
	if response != nil || !sdkerrors.HasCode(err, constants.DnsLookupFailed) || !errors.As(err, &dns) || !dns.IsNotFound {
		t.Fatal("reserved DNS name did not produce the precise NXDOMAIN classification and typed cause")
	}
	t.Log("DNS_STAGE=real_nxdomain_classified_with_typed_cause")
	u.Path += "/jwks"
	u.RawPath, u.RawQuery, u.Fragment = "", "", ""
	response, err = client.ExecuteContext(ctx, &domain.HttpRequest{Method: enums.HttpMethodGet, URL: u.String()})
	var jwks struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err != nil || response == nil || response.StatusCode != 200 || json.Unmarshal(response.Body, &jwks) != nil || len(jwks.Keys) == 0 {
		t.Fatal("same HTTP client did not recover to the real verified HTTPS JWKS endpoint")
	}
	t.Log("DNS_STAGE=same_client_real_https_jwks_recovered")
}

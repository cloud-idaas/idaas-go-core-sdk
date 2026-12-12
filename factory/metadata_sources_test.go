package factory

import (
	"context"
	"encoding/base64"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/oauth2"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

type metadataOwnerHTTP struct {
	endpoint, token      string
	cloud                enums.ClientDeployEnvironmentEnum
	imds, tokens, closes int64
	started, release     chan struct{}
	startOnce            sync.Once
	sourceCtx            context.Context
	failToken            bool
}

func (c *metadataOwnerHTTP) Execute(req *domain.HttpRequest) (*domain.HttpResponse, error) {
	return c.ExecuteContext(context.Background(), req)
}
func (c *metadataOwnerHTTP) ExecuteContext(ctx context.Context, req *domain.HttpRequest) (*domain.HttpResponse, error) {
	if req.URL == c.endpoint {
		atomic.AddInt64(&c.tokens, 1)
		if c.failToken {
			return &domain.HttpResponse{StatusCode: 503}, nil
		}
		return &domain.HttpResponse{StatusCode: 200, Body: []byte(`{"issued_token_type":"urn:ietf:params:oauth:token-type:access_token","access_token":"synthetic-machine","token_type":"Bearer","expires_in":3600}`)}, nil
	}
	atomic.AddInt64(&c.imds, 1)
	if c.started != nil {
		c.startOnce.Do(func() { c.sourceCtx = ctx; close(c.started) })
	}
	if c.release != nil {
		<-c.release
	}
	body := []byte(c.token)
	if c.cloud == enums.ClientDeployEnvironmentAzureVm {
		body = []byte(fmt.Sprintf(`{"access_token":%q,"expires_on":%q}`, c.token, fmt.Sprint(time.Now().Add(time.Hour).Unix())))
	}
	return &domain.HttpResponse{StatusCode: 200, Body: body}, nil
}
func (c *metadataOwnerHTTP) Get(url string, headers map[string]string) (*domain.HttpResponse, error) {
	return c.Execute(&domain.HttpRequest{URL: url, Headers: headers})
}
func (c *metadataOwnerHTTP) Post(url string, headers map[string]string, body interface{}) (*domain.HttpResponse, error) {
	return c.Execute(&domain.HttpRequest{URL: url, Headers: headers, Body: body})
}
func (c *metadataOwnerHTTP) CloseIdleConnections() { atomic.AddInt64(&c.closes, 1) }

func metadataOwnerFixture(cloud enums.ClientDeployEnvironmentEnum) (*config.IDaaSClientConfig, *metadataOwnerHTTP) {
	cfg := validTestConfig()
	cfg.AuthnConfiguration.AuthnMethod = enums.TokenAuthnMethodOidc
	cfg.AuthnConfiguration.ClientDeployEnvironment = cloud
	cfg.AuthnConfiguration.ApplicationFederatedCredentialName = "metadata-federation"
	token := "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(time.Hour).Unix()))) + ".signature"
	return cfg, &metadataOwnerHTTP{endpoint: cfg.TokenEndpoint, token: token, cloud: cloud}
}

func TestStandaloneMetadataSourceOwnership_GR13(t *testing.T) {
	for _, cloud := range []enums.ClientDeployEnvironmentEnum{enums.ClientDeployEnvironmentGoogleVm, enums.ClientDeployEnvironmentAzureVm} {
		for name, create := range map[string]func(*config.IDaaSClientConfig, http.HttpClient) (provider.ManagedTokenExchangeProvider, error){
			"plain": NewTokenExchangeProvider,
			"proxy": func(cfg *config.IDaaSClientConfig, client http.HttpClient) (provider.ManagedTokenExchangeProvider, error) {
				return NewTokenExchangeProviderWithProxy(cfg, client, nil)
			},
		} {
			t.Run(string(cloud)+"/"+name, func(t *testing.T) {
				cfg, client := metadataOwnerFixture(cloud)
				p, err := create(cfg, client)
				if err != nil {
					t.Fatal(err)
				}
				defer p.Close()
				if client.imds != 0 || client.tokens != 0 {
					t.Fatal("constructor performed I/O")
				}
				explicit := provider.TokenExchangeRequest{SubjectToken: "synthetic-subject", Authentication: &oauth2.ClientAuthentication{}}
				if _, err := p.ExchangeToken(explicit); err != nil || client.imds != 0 || client.tokens != 1 {
					t.Fatalf("explicit authentication fetched metadata: %v", err)
				}
				request := provider.TokenExchangeRequest{SubjectToken: "synthetic-subject"}
				var wg sync.WaitGroup
				for i := 0; i < 20; i++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						if _, err := p.ExchangeToken(request); err != nil {
							t.Error(err)
						}
					}()
				}
				wg.Wait()
				if client.imds != 1 || client.tokens != 21 {
					t.Fatalf("IMDS=%d token requests=%d", client.imds, client.tokens)
				}
				if _, err := p.ExchangeToken(request); err != nil || client.imds != 1 || client.tokens != 22 {
					t.Fatalf("sequential source reuse failed: %v", err)
				}
				other, err := create(cfg, client)
				if err != nil {
					t.Fatal(err)
				}
				defer other.Close()
				if _, err := other.ExchangeToken(request); err != nil || client.imds != 2 {
					t.Fatalf("independent instance shared an owner: %v", err)
				}
				Reset()
				_ = p.Close()
				_ = p.Close()
				if _, err := p.ExchangeToken(request); err == nil {
					t.Fatal("closed provider accepted exchange")
				}
				if _, err := other.ExchangeToken(request); err != nil || client.imds != 2 || client.tokens != 24 {
					t.Fatalf("Reset or other Close cancelled independent source: %v", err)
				}
				if client.closes != 0 {
					t.Fatal("borrowed HTTP client was closed")
				}
			})
		}
	}
}

func TestStandaloneExplicitAuthenticationSkipsImplicitValidation_GR13(t *testing.T) {
	cfg, client := metadataOwnerFixture(enums.ClientDeployEnvironmentGoogleVm)
	cfg.IssuerEndpoint = ""
	p, err := NewTokenExchangeProvider(cfg, client)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err := p.ExchangeToken(provider.TokenExchangeRequest{SubjectToken: "subject", Authentication: &oauth2.ClientAuthentication{}}); err != nil || client.imds != 0 {
		t.Fatalf("explicit call invoked implicit GCP validation: %v", err)
	}
	if _, err := p.ExchangeToken(provider.TokenExchangeRequest{SubjectToken: "subject"}); err == nil || client.imds != 0 {
		t.Fatal("implicit GCP call must validate the missing issuer locally")
	}
}

func TestStandaloneMetadataWaiterCancellationAndClose_GR06_GR13(t *testing.T) {
	for _, closeOwner := range []bool{false, true} {
		t.Run(fmt.Sprint(closeOwner), func(t *testing.T) {
			cfg, client := metadataOwnerFixture(enums.ClientDeployEnvironmentAzureVm)
			client.started, client.release = make(chan struct{}), make(chan struct{})
			p, err := NewTokenExchangeProvider(cfg, client)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			request := provider.TokenExchangeRequest{SubjectToken: "subject"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			first := make(chan error, 1)
			go func() { _, err := p.ExchangeTokenWithContext(ctx, request); first <- err }()
			<-client.started
			if closeOwner {
				_ = p.Close()
			} else {
				cancel()
			}
			if err := <-first; err == nil {
				t.Fatal("cancelled request succeeded")
			}
			if !closeOwner && client.sourceCtx.Err() != nil {
				t.Fatal("one waiter cancelled the shared worker")
			}
			close(client.release)
			_, err = p.ExchangeToken(request)
			if closeOwner {
				if err == nil || atomic.LoadInt64(&client.tokens) != 0 {
					t.Fatal("closed provider started a token exchange")
				}
			} else if err != nil || atomic.LoadInt64(&client.imds) != 1 || atomic.LoadInt64(&client.tokens) != 1 {
				t.Fatalf("remaining waiter could not use source: %v", err)
			}
			if client.closes != 0 {
				t.Fatal("borrowed HTTP client was closed")
			}
		})
	}
}

func TestFactoryGenerationSharesAndReleasesMetadata_GR06(t *testing.T) {
	for _, cloud := range []enums.ClientDeployEnvironmentEnum{enums.ClientDeployEnvironmentGoogleVm, enums.ClientDeployEnvironmentAzureVm} {
		t.Run(string(cloud), func(t *testing.T) {
			Reset()
			defer Reset()
			cfg, client := metadataOwnerFixture(cloud)
			f := GetInstance().WithHttpClient(client)
			if err := f.Initialize(cfg); err != nil {
				t.Fatal(err)
			}
			owner := f.metadataOwner
			a, err := f.GetIDaaSCredentialProviderByScope("api://test.example.com|a")
			if err != nil {
				t.Fatal(err)
			}
			if closer, ok := a.(interface{ Close() error }); ok {
				_ = closer.Close()
			}
			if _, err := f.GetIDaaSCredentialProviderByScope("api://test.example.com|b"); err != nil {
				t.Fatal(err)
			}
			x, err := f.GetIDaaSTokenExchangeCredentialProviderByScope(cfg.Scope)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := x.ExchangeToken(provider.TokenExchangeRequest{SubjectToken: "subject"}); err != nil {
				t.Fatal(err)
			}
			if client.imds != 1 || client.tokens != 4 {
				t.Fatalf("factory source not shared: IMDS=%d tokens=%d", client.imds, client.tokens)
			}
			f.Reset()
			if _, err := owner.GetOidcTokenWithContext(context.Background()); err == nil {
				t.Fatal("Reset left generation source open")
			}
			if client.closes != 0 {
				t.Fatal("Reset closed borrowed HTTP")
			}
			cfg, failedClient := metadataOwnerFixture(cloud)
			failedClient.failToken = true
			f.WithHttpClient(failedClient)
			if err := f.Initialize(cfg); err == nil || f.metadataOwner != nil || f.IsInitialized() {
				t.Fatal("failed initialization retained owned metadata source")
			}
			if failedClient.imds != 1 || failedClient.closes != 0 {
				t.Fatal("failed initialization lost resource ownership")
			}
		})
	}
}

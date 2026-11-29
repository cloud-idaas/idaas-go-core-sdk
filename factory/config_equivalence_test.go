package factory

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
)

func TestPublicFileAndObjectConfigurationEquivalence(t *testing.T) {
	t.Setenv("CLOUD_IDAAS_CLIENT_SECRET", "synthetic-secret")
	t.Cleanup(Reset)
	for _, tt := range []struct {
		name     string
		method   enums.TokenAuthnMethod
		identity enums.AuthenticationIdentityEnum
		invalid  bool
	}{
		{"canonical", enums.TokenAuthnMethodClientSecretBasic, enums.AuthenticationIdentityClient, false},
		{"mixed case", " CLIENT_SECRET_BASIC ", " client ", false},
		{"default identity", "client_secret_basic", " \t ", false},
		{"unknown method", " INVALID ", "client", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validTestConfig()
			cfg.AuthnConfiguration.AuthnMethod = tt.method
			cfg.AuthnConfiguration.IdentityType = tt.identity
			data, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			var normalized interface{}
			for _, fromFile := range []bool{false, true} {
				Reset()
				var calls int32
				client := &parityHTTP{fn: func(context.Context, *domain.HttpRequest) (*domain.HttpResponse, error) {
					atomic.AddInt32(&calls, 1)
					return &domain.HttpResponse{StatusCode: 200, Body: []byte(`{"access_token":"synthetic","token_type":"Bearer","expires_in":3600}`)}, nil
				}}
				GetInstance().WithHttpClient(client)
				if fromFile {
					err = Init(path)
				} else {
					err = InitWithConfig(cfg)
				}
				if (err != nil) != tt.invalid {
					t.Fatalf("fromFile=%v: %v", fromFile, err)
				}
				if tt.invalid {
					if atomic.LoadInt32(&calls) != 0 {
						t.Fatal("invalid configuration reached the token endpoint")
					}
					continue
				}
				if _, err := GetIDaaSCredentialProvider(); err != nil || atomic.LoadInt32(&calls) != 1 {
					t.Fatalf("first token readiness or cache reuse differed: %v", err)
				}
				actual := GetInstance().GetConfig().AuthnConfiguration
				if actual.AuthnMethod != enums.TokenAuthnMethodClientSecretBasic || actual.IdentityType != enums.AuthenticationIdentityClient {
					t.Fatal("published configuration is not canonical")
				}
				if fromFile && !reflect.DeepEqual(normalized, actual) {
					t.Fatal("file and object published different authentication configurations")
				}
				normalized = actual
			}
			if cfg.AuthnConfiguration.AuthnMethod != tt.method || cfg.AuthnConfiguration.IdentityType != tt.identity {
				t.Fatal("initialization mutated caller configuration")
			}
		})
	}
}

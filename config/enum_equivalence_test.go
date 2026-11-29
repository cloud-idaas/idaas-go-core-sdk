package config

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
)

func TestFileAndObjectEnumsHaveIdenticalValidation(t *testing.T) {
	for _, tt := range []struct {
		name, method, identity, deployment string
		invalid                            bool
	}{
		{"canonical", "client_secret_basic", "CLIENT", "", false},
		{"method", " CLIENT_SECRET_BASIC ", "CLIENT", "", false},
		{"identity", "client_secret_basic", " client ", "", false},
		{"default identity", "client_secret_basic", " \t ", "", false},
		{"oidc deployment", " OIDC ", " client ", " kubernetes ", false},
		{"pkcs7 deployment", " PKCS7 ", " client ", " aws_ec2 ", false},
		{"unknown method", " invalid-method ", "CLIENT", "", true},
		{"public client prohibited", " NONE ", "CLIENT", "", true},
		{"unknown identity", "client_secret_basic", " invalid ", "", true},
		{"unknown deployment", "oidc", "CLIENT", " invalid ", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			object := &IDaaSClientConfig{
				ClientId: "client", InstanceId: "instance", Scope: "resource|read",
				IssuerEndpoint: "https://issuer.example", TokenEndpoint: "https://issuer.example/token",
				AuthnConfiguration: &IdentityAuthenticationConfiguration{
					AuthnMethod: enums.TokenAuthnMethod(tt.method), IdentityType: enums.AuthenticationIdentityEnum(tt.identity),
					ClientDeployEnvironment: enums.ClientDeployEnvironmentEnum(tt.deployment),
					ClientSecretEnvVarName:  "SYNTHETIC_SECRET", ApplicationFederatedCredentialName: "federated",
					OidcTokenFilePath: "/synthetic/serviceaccount/token",
				},
			}
			data, err := json.Marshal(object)
			if err != nil {
				t.Fatal(err)
			}
			var file IDaaSClientConfig
			if err := json.Unmarshal(data, &file); err != nil {
				t.Fatal(err)
			}
			validator := NewConfigValidator()
			objectErr, fileErr := validator.Validate(object), validator.Validate(&file)
			if (objectErr != nil) != tt.invalid || (fileErr != nil) != tt.invalid {
				t.Fatalf("object=%v, file=%v, invalid=%v", objectErr, fileErr, tt.invalid)
			}
			if !reflect.DeepEqual(object.AuthnConfiguration, file.AuthnConfiguration) {
				t.Fatal("file and object authentication configuration normalized differently")
			}
			if !tt.invalid && object.AuthnConfiguration.IdentityType != enums.AuthenticationIdentityClient {
				t.Fatal("CLIENT default or canonical identity was lost")
			}
		})
	}
}

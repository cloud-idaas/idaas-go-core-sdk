package provider_test

import (
	"reflect"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

func TestPluginMethodsReturnStandardTokenResponse(t *testing.T) {
	want := reflect.TypeOf((*credential.IDaaSTokenResponse)(nil))
	for _, contract := range []reflect.Type{
		reflect.TypeOf((*provider.PluginCredentialProvider)(nil)).Elem(),
		reflect.TypeOf((*provider.PluginCredentialProviderWithContext)(nil)).Elem(),
		reflect.TypeOf((*provider.PluginCredentialProviderWithConfig)(nil)).Elem(),
	} {
		for i := 0; i < contract.NumMethod(); i++ {
			method := contract.Method(i)
			if method.Name == "GetName" {
				continue
			}
			if got := method.Type.Out(0); got != want {
				t.Errorf("%s.%s returns %s, want %s", contract.Name(), method.Name, got, want)
			}
		}
	}
}

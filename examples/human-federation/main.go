// Human login -> target application -> PAM STS -> GetCallerIdentity.
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/client"
	sts "github.com/alibabacloud-go/sts-20150401/v2/client"
	"github.com/alibabacloud-go/tea/tea"
	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/pam"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

func run() error {
	path, role, endpoint := os.Getenv("CLOUD_IDAAS_CONFIG_PATH"), os.Getenv("ALIBABA_CLOUD_ROLE_ARN"), os.Getenv("ALIBABA_CLOUD_STS_ENDPOINT")
	if path == "" || role == "" || endpoint == "" {
		return errors.New("configuration, role and regional STS endpoint are required")
	}
	defer factory.Reset()
	if err := factory.Init(path); err != nil {
		return err
	}
	provider, err := pam.GetAlibabaCloudCredentialsProvider(role)
	if err != nil {
		return err
	}
	defer provider.Close()
	credentials, err := provider.GetCredential()
	if err != nil {
		return err
	}
	client, err := sts.NewClient(&openapi.Config{
		AccessKeyId: credentials.AccessKeyId, AccessKeySecret: credentials.AccessKeySecret,
		SecurityToken: credentials.SecurityToken, Endpoint: tea.String(endpoint), Protocol: tea.String("https"),
	})
	if err != nil {
		return err
	}
	response, err := client.GetCallerIdentity()
	if err != nil {
		return err
	}
	expected := strings.Replace(role, ":role/", ":assumed-role/", 1) + "/"
	if response == nil || response.Body == nil || !strings.HasPrefix(tea.StringValue(response.Body.Arn), expected) {
		return errors.New("caller identity returned a different role")
	}
	fmt.Println("GetCallerIdentity confirmed the expected Akless role.")
	return nil
}

func main() {
	if err := run(); err != nil {
		// Third-party errors may contain response bodies. Do not print them.
		fmt.Fprintln(os.Stderr, "Human federation verification failed; check configuration and authorization")
		os.Exit(1)
	}
}

package provider

import (
	"context"

	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
)

type IDaaSCredentialProvider interface {
	// GetCredential 等价于 GetCredentialWithContext(context.Background())。
	// 请求链路中优先用 GetCredentialWithContext(ctx) 以支持取消与 deadline。
	GetCredential() (credential.IDaaSCredential, error)

	// GetCredentialWithContext cancels this caller's wait when ctx is done.
	// A shared cache refresh runs under the provider lifecycle and refresh budget;
	// canceling one waiter does not interrupt work needed by other callers.
	GetCredentialWithContext(ctx context.Context) (credential.IDaaSCredential, error)
}

package constants

import "time"

// 认证相关常量
//
// 与阿里云 Java SDK AuthenticationConstants / HttpConstants 保持一致。
const (
	// K8sServiceAccountTokenPath Kubernetes Service Account Token 默认路径
	// 参考 https://kubernetes.io/docs/concepts/security/service-accounts/#get-a-token
	K8sServiceAccountTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"

	// AlibabaCloudAckOidcTokenPathEnv 阿里云 ACK RRSA OIDC Token 文件路径环境变量名
	// 参考 https://help.aliyun.com/zh/ack/ack-managed-and-ack-dedicated/user-guide/use-rrsa-to-authorize-pods-to-access-different-cloud-services
	AlibabaCloudAckOidcTokenPathEnv = "ALIBABA_CLOUD_OIDC_TOKEN_FILE"

	// EcsMetadataServiceUrl 阿里云 ECS 元数据服务（IMDSv2）token 接口
	// 通过 PUT 请求 + X-aliyun-ecs-metadata-token-ttl-seconds 头获取临时 metadata token
	EcsMetadataServiceUrl = "http://100.100.100.200/latest/api/token"

	// EcsPkcs7AttestedDocumentUrlTemplate 阿里云 ECS PKCS7 attested document 接口（IMDSv2）
	// %s 处填入 URL-encoded 的 audience JSON：{"aud": idaasInstanceId, "signingTime": <unix秒>}
	EcsPkcs7AttestedDocumentUrlTemplate = "http://100.100.100.200/latest/dynamic/instance-identity/pkcs7?audience=%s"

	// EcsMetadataUrl 兼容别名，指向 EcsMetadataServiceUrl（同一 IMDSv2 token URL）
	EcsMetadataUrl = EcsMetadataServiceUrl

	// DefaultEcsAttestedDocumentTtlSeconds attested document 默认有效期（秒）
	// 与 Java SDK 保持一致：默认 3600s，合法范围 (1200, 1314000]
	DefaultEcsAttestedDocumentTtlSeconds = 3600

	// MinEcsAttestedDocumentTtlSeconds attested document 最小有效期（秒，不含）
	MinEcsAttestedDocumentTtlSeconds = 1200

	// MaxEcsAttestedDocumentTtlSeconds attested document 最大有效期（秒，含）
	MaxEcsAttestedDocumentTtlSeconds = 1314000

	// DefaultScope 默认 scope（注：HUMAN Device Code 流程使用 "openid offline_access"，
	// 定义在 implementation/authentication/human_federated_oidc_provider.go 中）
	DefaultScope = "openid profile email"

	// Ec2MetadataServiceUrl AWS EC2 元数据服务（IMDSv2）token 接口
	Ec2MetadataServiceUrl = "http://169.254.169.254/latest/api/token"

	// Ec2Pkcs7Url returns the SHA256/RSA-2048 identity signature in a PKCS7 envelope via IMDSv2.
	Ec2Pkcs7Url = "http://169.254.169.254/latest/dynamic/instance-identity/rsa2048"

	// DefaultEc2MetadataTokenTtlSeconds AWS EC2 IMDSv2 metadata token 默认有效期（秒）
	DefaultEc2MetadataTokenTtlSeconds = 21600

	// GcpVmIdentityTokenUrlTemplate GCP VM 元数据服务 ID token 接口。
	// 必须携带请求头 Metadata-Flavor: Google。%s 填 URL-encoded audience（一般=IDaaS issuer endpoint）；
	// format=full 使 token 含 VM 实例信息（project_id/instance_id/instance_name）。
	// 参考：https://cloud.google.com/compute/docs/instances/verifying-instance-identity
	GcpVmIdentityTokenUrlTemplate = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=%s&format=full"

	// HeaderMetadataFlavor Google Cloud 元数据服务必须携带的请求头名
	HeaderMetadataFlavor = "Metadata-Flavor"

	// HeaderMetadataFlavorValueGoogle Google Cloud 元数据服务必须携带的请求头值
	HeaderMetadataFlavorValueGoogle = "Google"

	// AzureVmIdentityTokenUrlTemplate Azure VM IMDS Managed Identity ID Token 接口。
	// 必须携带请求头 Metadata: true。%s 填 URL-encoded resource。响应 JSON 含 access_token(JWT)、expires_on。
	// 参考：https://learn.microsoft.com/azure/active-directory/managed-identities-azure-resources/how-to-use-vm-token
	AzureVmIdentityTokenUrlTemplate = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=%s"

	// AzureVmManagementResource Azure VM Managed Identity 请求 token 时固定的 resource 值
	// 用于获取访问 Azure Resource Manager API 的令牌
	AzureVmManagementResource = "https://management.azure.com/"

	// HeaderMetadata Azure IMDS 必须携带的请求头名
	HeaderMetadata = "Metadata"

	// HeaderMetadataValueTrue Azure IMDS 必须携带的请求头值
	HeaderMetadataValueTrue = "true"

	// TokenRefreshBufferSeconds Token 过期前主动刷新的缓冲时间（秒）
	// 所有 OIDC/PKCS7 provider 统一使用此值，避免在 token 即将过期时仍返回旧值
	TokenRefreshBufferSeconds = 600 // 10 minutes

	// DefaultAzureImdsTimeout Azure IMDS Managed Identity token 请求默认超时。
	// IMDS 本机链路通常亚秒级;5s 兼顾慢实例/网络抖动,过长会让调用方在
	// 元数据服务异常时长时间挂起。可经 WithImdsTimeout 覆盖。
	DefaultAzureImdsTimeout = 5 * time.Second

	// DefaultHumanAuthenticateClientId HUMAN 身份认证（Device Code 流程）默认 clientId
	// 与阿里云 Java SDK 保持一致
	DefaultHumanAuthenticateClientId = "iap_developer"
)

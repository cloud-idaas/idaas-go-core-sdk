package enums

// ClientDeployEnvironmentEnum 部署环境枚举，对应 authnConfiguration.clientDeployEnvironment。
// 各认证方式仅支持适用的环境；枚举值不代表该组合已实现。
// 不支持的组合在配置校验时返回 UnsupportedClientDeployEnvironment。
type ClientDeployEnvironmentEnum string

const (
	// ClientDeployEnvironmentCommon 通用环境：仅支持基于环境变量的 client assertion
	ClientDeployEnvironmentCommon ClientDeployEnvironmentEnum = "COMMON"
	// ClientDeployEnvironmentComputer 个人电脑/工作站（开发模式）
	ClientDeployEnvironmentComputer ClientDeployEnvironmentEnum = "COMPUTER"
	// ClientDeployEnvironmentKubernetes Kubernetes 集群（OIDC 认证使用 SA Token）
	ClientDeployEnvironmentKubernetes ClientDeployEnvironmentEnum = "KUBERNETES"
	// ClientDeployEnvironmentAlibabaCloudEcs 阿里云 ECS 实例（PKCS7 认证使用元数据服务签名）
	ClientDeployEnvironmentAlibabaCloudEcs ClientDeployEnvironmentEnum = "ALIBABA_CLOUD_ECS"
	// ClientDeployEnvironmentAlibabaCloudEci 阿里云 ECI 弹性容器实例
	ClientDeployEnvironmentAlibabaCloudEci ClientDeployEnvironmentEnum = "ALIBABA_CLOUD_ECI"
	// ClientDeployEnvironmentAlibabaCloudAck 阿里云 ACK 容器服务
	ClientDeployEnvironmentAlibabaCloudAck ClientDeployEnvironmentEnum = "ALIBABA_CLOUD_ACK"
	// ClientDeployEnvironmentAwsEc2 AWS EC2 实例
	ClientDeployEnvironmentAwsEc2 ClientDeployEnvironmentEnum = "AWS_EC2"
	// ClientDeployEnvironmentAwsEks AWS EKS 服务（Elastic Kubernetes Service）
	ClientDeployEnvironmentAwsEks ClientDeployEnvironmentEnum = "AWS_EKS"
	// ClientDeployEnvironmentGoogleVm Google Cloud VM
	ClientDeployEnvironmentGoogleVm ClientDeployEnvironmentEnum = "GOOGLE_VM"
	// ClientDeployEnvironmentHuaweiCloudEcs 华为云 ECS
	ClientDeployEnvironmentHuaweiCloudEcs ClientDeployEnvironmentEnum = "HUAWEI_CLOUD_ECS"
	// ClientDeployEnvironmentAzureVm Azure 虚拟机（OIDC 认证使用 IMDS Managed Identity 获取 ID Token）
	ClientDeployEnvironmentAzureVm ClientDeployEnvironmentEnum = "AZURE_VM"
	// ClientDeployEnvironmentCustom 自定义环境（用户需手动指定 provider）
	ClientDeployEnvironmentCustom ClientDeployEnvironmentEnum = "CUSTOM"
)

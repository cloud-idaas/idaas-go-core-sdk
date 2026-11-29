# 多云 M2M 认证测试

先完成[集成测试环境准备](../integration/README.md#准备)，为所选场景复制并填写
`integration/testdata/<name>.example.json` 到 `integration/testdata/.local/<name>.json`。
所有配置均需实例、应用、HTTPS 端点、已授权 scope 和 `applicationFederatedCredentialName`。
用例按配置的 `scope` 校验返回权限，不要求固定的业务权限；`.all` 只检查展开后的权限非空。

M2M（Machine-to-Machine）表示应用以自身身份认证。这里由云平台或 Kubernetes
提供外部身份证明，IDaaS 根据应用中的联邦信任规则校验后签发 Access Token。
`applicationFederatedCredentialName` 填该信任规则的名称，不是云账号密钥或令牌内容。

## 身份字段说明

- issuer：外部令牌的签发者；OIDC 信任需与真实令牌匹配，不要直接照抄 IDaaS 端点。
- audience／subject：令牌的接收方和主体身份，分别受云平台及所选信任规则约束。
- IMDSv2：云实例元数据服务的会话令牌访问方式；元数据令牌用于读取实例身份，不是业务 API 的 Access Token。
- Managed Identity／Service Account：Azure 托管身份／GCP 服务账号；Kubernetes 的 ServiceAccount（SA）是集群工作负载身份。
- origin：URL 的协议、主机及必要端口部分，不包含路径；例如 `https://idaas.example.com/oauth2` 的 origin 为 `https://idaas.example.com`。

## 场景配置

| 场景 | 模板名 | `authnMethod` / `clientDeployEnvironment` | 身份及信任要求 |
| --- | --- | --- | --- |
| AWS EC2 | `pkcs7_aws_ec2` | `PKCS7` / `AWS_EC2` | 真实 EC2、可用 IMDSv2；信任对应 AWS 账号及地域的 RSA-2048 证书 |
| Kubernetes | `oidc_kubernetes` | `OIDC` / `KUBERNETES` | Pod 的 SA Token，或显式文件；信任集群 issuer，匹配 audience/subject |
| Azure VM | `oidc_azure_vm` | `OIDC` / `AZURE_VM` | 已绑定 Managed Identity；SDK 请求 ARM resource，信任该身份令牌的 issuer/subject |
| GCE VM | `oidc_google_vm` | `OIDC` / `GOOGLE_VM` | 可用 Service Account；audience 为配置 `issuer` 的 origin，subject 为令牌的身份标识 |

AWS 使用 `/latest/dynamic/instance-identity/rsa2048`，不回退 SHA1/DSA。
升级前核对[对应地域的 RSA-2048 证书](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/regions-certs.html)。
阿里云 ECS 的 PKCS7 步骤见[ECS 指南](pkcs7-ecs-m2m-test-manual.md)。

Kubernetes 文件来源顺序为显式路径 → 所选环境变量中的路径 → 默认 SA 挂载路径。
`COMPUTER` 模式没有默认 SA 回落，必须提供文件来源。
凭据文件使用私有目录和 `0600` 权限，不在终端打印 JWT。

## 运行

从仓库根目录执行，按表替换测试名称：

```bash
set -o pipefail
go test -count=1 -json -tags integration \
  -run '^TestPkcs7AwsEc2$' ./integration 2>&1 |
  go run ./scripts/sdk-check test-summary
```

| 场景 | 测试名称 |
| --- | --- |
| AWS EC2 | `TestPkcs7AwsEc2` |
| Kubernetes | `TestOidcKubernetes` |
| Azure VM | `TestOidcAzureVm` |
| GCE VM | `TestOidcGoogleVm` |

缺配置、缺凭据、元数据不可用时会 SKIP；先核对运行环境，再检查联邦信任。
Azure 探活实际请求 Managed Identity Token；GCE 元数据地址仅在相应云环境中可用。
OAuth 拒绝应核对 issuer、audience、subject、信任材料和应用授权，不要通过关闭 TLS 排障。

## Refresh Token 续期

`client_credentials` 不提供用户续期流程。`TestRefreshTokenRenewal` 使用
`.local/client_secret_basic.json` 和 `IDAAS_REFRESH_TOKEN`，
可用上面的状态过滤命令选择该测试。

Refresh Token 应来自允许续期的用户授权流程；缺少时测试跳过。
此公共客户端形式仅带 `client_id`，不满足要求额外 confidential-client 认证的服务端。
自然轮换、撤销和 Device Code 测试见[进阶手册](integration-test-manual.md)。

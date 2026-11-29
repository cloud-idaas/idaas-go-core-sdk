# ECS PKCS7 认证测试

SDK 使用阿里云 ECS 的实例身份文档获取 M2M Token。需要在目标 ECS 上执行，
并在 IDaaS 应用中配置对应的 PKCS7 联邦凭证和已授权 scope。

## 认证过程

M2M 表示机器间认证。SDK 先通过 IMDSv2（实例元数据服务的会话令牌访问方式）
读取当前 ECS 的签名身份文档，再提交给 IDaaS；IDaaS 校验应用配置的联邦信任并签发 Access Token。
PKCS7 是签名文档格式，不是需要用户填写的密钥。
元数据令牌仅用于访问实例元数据，最终 Access Token 才用于目标业务 API，二者不可混用。
`applicationFederatedCredentialName` 是应用中已登记的联邦凭证名称；
`clientDeployEnvironment` 用来选择获取实例身份证明的环境，当前 ECS 必须填 `ALIBABA_CLOUD_ECS`。

## 前置条件

- SDK 代码和 Go 工具链已就绪，版本要求见[贡献指南](../CONTRIBUTING.md#toolchains)。
- 实例可以访问 IMDSv2 `100.100.100.200` 和 IDaaS HTTPS 端点。
- 系统时钟已同步。
- 使用专用测试应用，联邦凭证信任当前 ECS；不需要 Client Secret 或私钥。

探活只检查状态，不输出元数据令牌：

```sh
curl -fsS -o /dev/null -w 'HTTP %{http_code}\n' --max-time 3 -X PUT \
  -H 'x-aliyun-ecs-metadata-token-ttl-seconds: 60' \
  http://100.100.100.200/latest/api/token
```

## 配置与运行

从仓库根目录执行：

```sh
umask 077
mkdir -p integration/testdata/.local
chmod 700 integration/testdata/.local
cp integration/testdata/pkcs7.example.json integration/testdata/.local/pkcs7.json
```

在 `pkcs7.json` 中填写实例、应用、端点、scope，并核对：

```json
{
  "identityType": "CLIENT",
  "authnMethod": "PKCS7",
  "applicationFederatedCredentialName": "your-federated-credential",
  "clientDeployEnvironment": "ALIBABA_CLOUD_ECS"
}
```

上面是 `authnConfiguration` 内容；公共字段见 [README](../README_zh.md#配置文件说明)。
scope 使用应用实际获授权的 `audience|permission`，不固定为某个业务权限。

```sh
bash scripts/run-integration-on-ecs.sh
```

脚本默认执行 `TestPkcs7`。常用参数：

| 参数 | 用途 |
| --- | --- |
| `-m client_secret_basic,pca` | 切换认证场景 |
| `-m all` | 批量认证 |
| `-n` | 只显示计划命令，不探活、不执行 |
| `-k` | 跳过脚本探活，不改变测试本身的环境要求 |
| `-u` | 执行前 `git pull --ff-only` |

状态日志位于 `/tmp/idaas-integration-<时间戳>.<随机后缀>`，权限 `0600`。
只保留用例名、PASS/FAIL/SKIP、耗时和计数；不显示或保存测试正文、令牌预览及服务端描述。
退出码为 `0`（完成，可能含 SKIP）、`1`（测试／状态处理失败）、`2`（前置检查失败）。

## 排查

| 现象 | 检查 |
| --- | --- |
| IMDS 超时／无路由 | 是否为目标 ECS、实例元数据选项及本地出站策略 |
| IMDS 拒绝 | 是否允许 IMDSv2，SDK 会先 PUT 获取元数据令牌 |
| SKIP | 缺配置、探活失败或运行环境不满足；不等于认证成功 |
| DNS／TLS／连接失败 | IDaaS 域名、CA、系统时钟和出站访问 |
| OAuth 拒绝 | 应用认证方式、联邦凭证名称、实例身份信任和 scope |

直接 `go test -v` 的诊断可能含敏感信息，不要保存原始输出。
其他测试及状态过滤命令见[集成测试手册](integration-test-manual.md)；
AWS EC2 使用不同的元数据来源，见[多云说明](m2m-multi-cloud-test-manual.md)。

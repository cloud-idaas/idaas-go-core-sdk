# 集成测试

集成包需要 `integration` 构建标签。真实服务测试使用专用 IDaaS 测试实例；
本地协议测试使用合成凭据。缺配置、缺凭据或不在对应云环境的用例会跳过，SKIP 不代表验收通过。

## 如何选择测试

首次接入先运行与应用认证方式匹配的基础用例，确认配置和联邦信任；再按部署环境选择云身份测试。
缓存、轮换和撤销用例验证的是长时间运行或外部状态变化，需要单独的准备和运行时间。
“本地协议测试”用模拟服务验证 SDK 行为；“真实服务测试”向 IDaaS／云服务发请求，二者结果不能互相替代。

## 准备

以下命令从仓库根目录执行，只复制需要的模板：

```sh
umask 077
mkdir -p integration/testdata/.local
chmod 700 integration/testdata/.local
cp integration/testdata/client_secret_post.example.json \
  integration/testdata/.local/client_secret_post.json
cp integration/testdata/credentials.env.example \
  integration/testdata/.local/credentials.env
```

填写实例端点、应用、已授权的 `scope` 和认证配置。
凭据可通过 `.local/credentials.env` 或环境变量提供，环境变量优先。
真实配置、密钥和令牌不得提交到 Git。
`*.example.json` 是不含真实材料的模板；`.local/` 是你填写后的私有配置目录。
配置中的 `...EnvVarName` 填环境变量名，`credentials.env` 提供这些变量的实际值。
`scope` 中的 audience 是目标资源、permission 是资源权限；联邦凭证名称引用应用中已登记的信任规则。

## 运行

常用认证场景使用封装脚本；它只显示和保存测试名、状态、耗时及计数：

```sh
bash scripts/run-integration-on-ecs.sh -m client_secret_post
bash scripts/run-integration-on-ecs.sh -m all
```

脚本支持 `client_secret_basic`、`client_secret_post`、`client_secret_jwt`、
`private_key_jwt`、`pca`、`pkcs7`、`oidc`、`all`。
阿里云 ECS 默认场景为 `pkcs7`；其他云及专项用例见[测试手册](../docs/integration-test-manual.md)。
密钥／信任轮换和动态 JWKS 恢复需要外部协调器，通过本轮私有控制目录中的阶段文件握手；
不要依赖下面状态输出中不会保留的测试日志，文件名和顺序见手册对应小节。

直接运行真实测试时，先过滤 JSON 状态。原始测试正文可能含敏感诊断，不要直接保存、上传或交给 `tee`：

```bash
set -o pipefail
go test -count=1 -json -tags integration \
  -run '^TestClientSecretPost$' ./integration 2>&1 |
  go run ./scripts/sdk-check test-summary
```

离线检查：

```sh
IDAAS_IT=off go test -count=1 -tags integration -short ./integration
```

## 场景导航

| 目标 | 说明 |
| --- | --- |
| 基础认证、交换、工厂和刷新 | [用例索引](../docs/integration-test-manual.md#基础用例) |
| ECS PKCS7 | [ECS 操作步骤](../docs/pkcs7-ecs-m2m-test-manual.md) |
| EC2、Kubernetes、Azure、GCE | [多云配置](../docs/m2m-multi-cloud-test-manual.md) |
| 缓存故障、自定义来源、密钥轮换、HUMAN | [进阶用例](../docs/integration-test-manual.md#缓存与凭据来源) |
| 本地 Kubernetes 实验 | [隔离环境](local-kubernetes/README.md) |

## 结果判定

- PASS：仅代表该用例及其断言通过；本地模拟不替代真实 IDaaS 认证。
- SKIP：检查配置、凭据、显式开关或运行环境；整包退出 0 不等于真实场景全部执行。
- FAIL：按配置、网络、认证或断言失败处理，不放宽 TLS、OAuth 错误码或有效期断言。

`-short` 或 `IDAAS_IT=off/0/false/no` 可关闭真实请求。时钟替换、工厂状态和轮换用例应顺序运行。
`.all` 的响应只检查展开后的权限非空；精确权限集及多 scope 隔离需要相应授权配置。

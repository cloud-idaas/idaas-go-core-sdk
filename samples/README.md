# 运行样例

需要 Go 1.21 及以上。`samples` 是独立模块，通过本地 `replace` 使用仓库根目录源码，不单独发布。

## 准备

从仓库根目录执行：

```sh
cp samples/idaas-config.example.json /path/to/config.json
# 编辑实例端点、应用 ID、scope 和认证方式
cd samples
go build ./...
```

配置及各认证方式所需字段见[主 README](../README_zh.md#配置文件说明)。
样例配置优先级为 `-config` → `CLOUD_IDAAS_CONFIG_PATH` → `~/.cloud_idaas/client-config.json`。

示例中的 `/path/to/...` 都是需要替换的本地配置文件路径，不是下载地址。
`IDAAS_CLIENT_SECRET`、`IDAAS_PRIVATE_KEY` 等是环境变量名，必须与配置引用的名称一致；
配置中的 `...EnvVarName` 填变量名，环境变量的值才是密钥、私钥或文件路径。
生产环境应由密钥管理系统或运行环境注入，不要把真实值直接抄进命令历史。

| 程序目录 | 功能与输出 |
| --- | --- |
| `obtain-token` | 以机器身份获取 Access Token（调用业务 API 的令牌）；支持单配置或多配置验证 |
| `device-code` | 用户在浏览器输入用户码并授权，程序轮询取得登录凭证 |
| `refresh-token` | 用 Refresh Token 申请新令牌；Refresh Token 不能直接用于业务 API |
| `token-exchange` | 用 subject token（待交换的已有令牌）请求新令牌；最终权限由服务端策略决定 |

程序只展示令牌的遮蔽预览及类型、有效时长等信息，不应将样例输出作为生产日志。
代码中的 `credentialProvider` 表示获取与刷新凭证的提供者，`cred` 表示一次获取结果；
交换程序的 `subjectToken` 是输入，`tokenExchangeProvider` 是执行交换的提供者。

## 获取机器令牌

```sh
export IDAAS_CLIENT_SECRET='your-client-secret'
go run ./obtain-token -config /path/to/config.json
```

通过配置切换 Client Secret、RSA 私钥、PCA、OIDC 或 PKCS7。私钥环境变量支持 PEM 原文或文件路径：

```sh
export IDAAS_PRIVATE_KEY='/absolute/path/to/private-key.pem'
go run ./obtain-token -config /path/to/private-key.json
```

`private-key.json` 是你准备的 `private_key_jwt` 配置文件名，其
`privateKeyEnvVarName` 应填写 `IDAAS_PRIVATE_KEY`；该变量的值才是私钥文件路径。
批量验证可重复传入 `-config`，或传入逗号分隔的路径，例如
`-config basic.json -config private-key.json`。每份配置独立初始化，程序最后汇总结果。

PCA 还需匹配的叶子证书、1–5 张中间 CA 证书和联邦凭证名。
OIDC／PKCS7 的运行环境见[多云测试说明](../docs/m2m-multi-cloud-test-manual.md)。

## Device Code 登录

```sh
go run ./device-code -config /path/to/human-device.json
```

配置使用 `identityType=HUMAN`、`humanAuthenticateClientId` 和顶层 `deviceAuthorizationEndpoint`，
省略 `authnMethod`。按终端提示完成浏览器授权。服务端应用应自行实现展示回调，
不要把验证 URI 或用户码写入日志；见[HUMAN 配置](../README_zh.md#人类-device-code-登录配置示例)。

## Refresh Token 续期

```sh
export IDAAS_REFRESH_TOKEN='your-refresh-token'
go run ./refresh-token -config /path/to/config.json
```

该样例调用 `OAuth2TokenUtil.RefreshToken`，携带 `client_id` 和 Refresh Token。
M2M `client_credentials` 通常不下发 Refresh Token；使用允许续期的用户授权流程取得的值。
若服务端要求 confidential-client 认证，此样例的公共客户端续期形式不适用。

## 令牌交换

```sh
export IDAAS_CLIENT_SECRET='your-client-secret'
export IDAAS_SUBJECT_TOKEN='your-subject-token'
go run ./token-exchange -config /path/to/config.json
```

该样例先初始化机器凭证工厂，再执行交换。仅做独立交换时，使用
`factory.NewTokenExchangeProvider`；参数和生命周期见[交换说明](../docs/core-parity-migration.md#authentication-and-exchange)。
`IDAAS_SUBJECT_TOKEN` 保存待交换令牌，不是 Client Secret；客户端密钥用于证明调用应用身份，
两者用途不同。样例省略 subject 类型时按 Access Token 处理。

## 插件接入

插件需要由调用程序注册；Core 样例不会自动导入外部插件。
官方阿里云插件的安装与可执行样例见[插件仓库](https://github.com/cloud-idaas/idaas-go-core-alibabacloud-authentication-plugin)。

## 凭据保护

样例只展示令牌的遮蔽结果。不要将密钥写进源码、共享配置、shell 历史或报告。
`authnMethod` 必须与应用的 Token Endpoint 认证配置一致；scope 必须是该应用已获授权的权限。

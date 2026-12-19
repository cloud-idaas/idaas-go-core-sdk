# IDaaS Go Core SDK

[![Go Version](https://img.shields.io/badge/go-1.18%2B-blue)](https://go.dev/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)

用于 IDaaS 机器身份认证、Device Code 人类登录和 RFC 8693 令牌交换的 Go SDK。
支持 Client Secret、私钥、Private CA、OIDC、PKCS7 和凭证插件。

[English](README.md)

## 核心概念

| 名词 | 含义 |
| --- | --- |
| 机器身份（M2M）／`CLIENT` | 应用或工作负载以自身身份认证，无需用户参与；客户端密钥、云实例身份等用于证明该身份 |
| 人类身份／`HUMAN` | 用户通过浏览器授权；本 SDK 使用 Device Code 流程完成登录 |
| 凭证提供者（Provider）／凭证（Credential） | 提供者负责获取、缓存和刷新；一次获取返回的凭证包含令牌及有效期等信息 |
| Access Token／Refresh Token | 前者用于访问受保护 API；后者用于向授权服务申请新令牌，不直接用于业务 API，也并非所有流程都会下发 |
| scope、audience、permission | scope 是请求的授权范围；audience 标识目标 API／资源，permission 标识在该资源上的权限，格式见下文 |
| 联邦凭证 | IDaaS 应用中登记的外部身份信任规则；`applicationFederatedCredentialName` 引用其名称，不是令牌或密钥内容 |
| OIDC | OpenID Connect；这里使用外部身份源签发的身份令牌向 IDaaS 认证 |
| PKCS7／PCA | PKCS7 方式使用带签名的云实例身份文档；PCA（Private CA）方式使用私有 CA 签发的证书及其配对私钥 |

## 环境要求

Go 1.18 及以上。常规样例和可选 slog 适配器需要 Go 1.21，人员联邦样例需要 Go 1.25。

## 安装 Go SDK

在你自己的 Go 模块目录中执行：

```sh
go get github.com/cloud-idaas/idaas-go-core-sdk
```

将示例加入该模块后，先运行 `go mod tidy` 补齐导入包的依赖与校验项，再编译或运行。
生产环境应固定已发布版本。Beta API 变更见[迁移说明](docs/core-parity-migration.md)。

## 快速开始

1. 创建 `config.json`。以下值为占位示例，实例端点和应用 ID 使用 IDaaS 实际配置，scope 使用该应用已获授权的资源权限：

```json
{
  "idaasInstanceId": "idaas_example",
  "clientId": "app_example",
  "issuer": "https://idaas.example.com/oauth2",
  "tokenEndpoint": "https://idaas.example.com/oauth2/token",
  "scope": "api.example.com|read:file",
  "authnConfiguration": {
    "identityType": "CLIENT",
    "authnMethod": "client_secret_post",
    "clientSecretEnvVarName": "IDAAS_CLIENT_SECRET"
  }
}
```

`clientSecretEnvVarName` 填写环境变量的名称；示例中的 `IDAAS_CLIENT_SECRET` 不是密钥本身。
`api.example.com|read:file` 表示请求 `api.example.com` 资源的 `read:file` 权限。

2. 通过该环境变量提供密钥；实际部署应由密钥管理系统或运行环境注入：

```sh
export IDAAS_CLIENT_SECRET='your-client-secret'
```

3. 初始化 SDK 并获取凭证：

```go
package main

import (
    "fmt"

    "github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

func main() {
    if err := factory.Init("config.json"); err != nil {
        panic("IDaaS initialization failed")
    }
    credentialProvider, err := factory.GetIDaaSCredentialProvider()
    if err != nil {
        panic("IDaaS credential provider unavailable")
    }
    credential, err := credentialProvider.GetCredential()
    if err != nil {
        panic("IDaaS credential acquisition failed")
    }
    fmt.Printf("Credential acquired; expires_in=%d seconds\n", credential.GetExpiresIn())
}
```

`credentialProvider` 是可复用的提供者，`credential` 是本次获取的凭证。
业务请求通过 `credential.GetAccessToken()` 取得令牌，按目标 API 的认证要求传递，不要打印令牌。
示例只输出 `expires_in`（凭证中保存的有效时长字段，单位为秒，不是实时倒计时）；
每次业务请求应向提供者取凭证，避免长期保存令牌字符串。
机器身份初始化会同步获取首枚有效 Token，后续由 SDK 缓存、预取和刷新；初始化失败可以重试。
初始化一次后跨请求复用提供者，程序退出或更换配置时调用 `factory.Reset()` 清理。

## 指定配置文件

配置按以下优先级加载：

1. `factory.Init(path)` 显式路径。
2. `CLOUD_IDAAS_CONFIG_PATH`。
3. `~/.cloud_idaas/client-config.json`。

从独立环境变量加载配置时，显式调用 `config.NewConfigReader().LoadFromEnv()`。
对象配置使用 `factory.InitWithConfig(cfg)`。
重复初始化为空操作；更换配置前先调用 `factory.Reset()`。

## 配置文件说明

| 字段 | 要求 |
| --- | --- |
| `idaasInstanceId`、`clientId` | 必填，实例和应用 ID |
| `issuer`、`tokenEndpoint` | 必填，实例端点，使用 HTTPS |
| `scope` | 必填。CLIENT 和 HUMAN 联邦使用空格分隔的 `audience\|permission`，各项属于同一个 audience。独立 HUMAN 使用 OAuth scope，例如 `openid offline_access`。 |
| `authnConfiguration` | 必填，`identityType` 默认为 `CLIENT` |
| `deviceAuthorizationEndpoint` | `HUMAN` 必填 |
| `openApiEndpoint` | 仅调用 EIAM OpenAPI 的插件需要 |
| `developerApiEndpoint` | 可选，Developer API 端点 |
| `httpConfiguration` | 可选，`connectTimeout`/`readTimeout` 单位为毫秒，默认 5000/10000，范围 2000–60000；缺省或零值使用默认值。代理配置见 [HTTPS 代理](#https-代理)。 |
| `failureMode` | 等待共享刷新失败时，默认 `LENIENT` 可回退仍有效的令牌，`STRICT` 返回失败。两种模式均拒绝过期令牌，并在收到明确的 HUMAN 联邦拒绝时停止交付受影响的应用或 Scope 令牌 |
| `allowInsecureEndpoint` | 默认 `false`。CLIENT 本地测试可开启以使用显式 HTTP 端点。HUMAN 要求为 `false`。 |
| `httpConfiguration.unsafeIgnoreSslCert` | 默认 `false`。CLIENT 本地测试可开启以跳过证书校验。HUMAN 要求为 `false`。 |

`issuer` 是 IDaaS 的令牌发行者地址；`tokenEndpoint` 是执行 OAuth 令牌请求的地址，应使用实例提供的实际值。
同一个 scope 可以请求多项权限，例如 `api.example.com|read:file api.example.com|write:file`；
两项的 audience 相同。`.all` 只覆盖应用已获授权的权限，不会额外授予权限。

生产环境保持两项不安全选项关闭。裸主机名会补全为 HTTPS。
认证方式、身份类型和部署环境枚举值不区分大小写。

### HTTPS 代理

默认直连。使用内置 HTTP 客户端时，可以在客户端配置文件中指定代理，也可以在启动应用前设置环境变量。SDK 在初始化时确定路由。

**通过配置文件指定代理**

将以下字段合并到现有 `client-config.json`，保留已有的身份认证、超时等配置，然后调用 `factory.Init(path)` 加载文件。

```json
{
  "httpConfiguration": {
    "useHttpsProxy": true,
    "httpsProxy": "http://proxy.example.com:3128"
  }
}
```

`useHttpsProxy: true` 时优先使用文件中的地址，即使设置了环境代理也是如此。此时地址为空会直连。Squid 等 HTTP CONNECT 代理使用 `http://` 地址；如果代理入口本身使用 TLS，则填写 `https://` 地址。两种方式访问 IDaaS 时都使用 HTTPS。

**通过环境变量指定代理**

在文件中省略上述两个字段即可使用环境代理配置。显式设置 `useHttpsProxy: false` 时强制直连。启动应用前执行：

```sh
export IDAAS_USE_HTTPS_PROXY=true
export HTTPS_PROXY="http://proxy.example.com:3128"
```

仅设置 `HTTPS_PROXY` 时默认直连。兼容旧配置：文件省略上述两个字段时，`useEnvProxy` 可覆盖环境中的启用开关。大写变量未设置时，SDK 会读取对应的小写变量并记录告警。普通 HTTP 请求和实例元数据请求始终直连；内置客户端忽略 `HTTP_PROXY` 和 `NO_PROXY`。

**在 Go 代码中指定代理**

如果应用已经构造了 `cfg`（`*config.IDaaSClientConfig`），可将代理单独传入工厂：

```go
enabled := true
address := "http://proxy.example.com:3128"
err := factory.InitWithConfigAndProxy(cfg, &config.ProxyConfiguration{
    UseHttpsProxy: &enabled,
    HttpsProxy:    &address,
})
if err != nil {
    return err
}
```

在 Go 代码中显式传入 `UseHttpsProxy: &enabled` 且 `enabled` 为 `false` 时强制直连。手动读文件时，使用 `config.NewConfigReader().LoadFromFileWithProxy(path)` 同时取得客户端配置和代理，再传给 `factory.InitWithConfigAndProxy`。独立换证客户端使用 `factory.NewTokenExchangeProviderWithProxy`。

### authnMethod 字段值和 authnConfiguration 字段对应关系

下列字段均位于 `authnConfiguration`。

| `authnMethod` | 必填字段／凭据来源 |
| --- | --- |
| `client_secret_basic` / `client_secret_post` / `client_secret_jwt` | `clientSecretEnvVarName`；分别使用 HTTP Basic、表单密钥或 HS256 断言 |
| `private_key_jwt` | `privateKeyEnvVarName`；RSA PEM 私钥，RS256 |
| `pca` | `privateKeyEnvVarName`、`applicationFederatedCredentialName`、`clientX509Certificate`、`x509CertChains`；叶子证书和 1–5 张中间 CA 证书；支持 RSA、P-256/P-384/P-521 |
| `pkcs7` | `applicationFederatedCredentialName`，以及 `clientDeployEnvironment=ALIBABA_CLOUD_ECS` 或 `AWS_EC2`；使用实例身份 |
| `oidc` | `applicationFederatedCredentialName`、`clientDeployEnvironment`；支持 `KUBERNETES`、`COMPUTER`、`AZURE_VM`、`GOOGLE_VM` |
| `plugin` | `pluginName`，必须与已注册插件的 `GetName()` 一致 |

PEM 是带有 `BEGIN ...`／`END ...` 标记的文本编码。私钥环境变量支持 PEM 原文或私钥文件路径。
PCA 的叶子证书是代表应用的证书；中间 CA 证书用于把它连接到 IDaaS 已信任的根 CA，不能用根证书替代叶子证书。
Kubernetes OIDC 默认读取挂载的 ServiceAccount Token，也可显式配置文件来源。
CLIENT 在 `COMPUTER` 上使用默认 OIDC 文件源时，须设置 `oidcTokenFilePath` 或 `oidcTokenFilePathEnvVarName`。可通过 `WithOidcTokenProvider` 注入自定义来源。
HUMAN 在 `COMPUTER` 上的 OIDC 配置见[人员联邦指南](docs/human-federation.md)。
云环境配置及自定义凭据源见[配置与迁移说明](docs/core-parity-migration.md)。

### 人类 Device Code 登录配置示例

保留公共顶层字段并增加 `deviceAuthorizationEndpoint`，将 `authnConfiguration` 替换为：

```json
{
  "identityType": "HUMAN",
  "humanAuthenticateClientId": "iap_developer"
}
```

Device Code 用于当前程序不直接接收浏览器登录回调的场景：程序取得验证 URI 和短期用户码，
用户在浏览器输入用户码并授权，SDK 轮询授权结果。`humanAuthenticateClientId` 指向用于人类登录的客户端；
示例值 `iap_developer` 需要替换或确认与实际配置一致。

省略 `authnMethod`。首次获取凭据时，SDK 会在需要授权的情况下启动设备登录。
默认提示在交互式 stdout 显示验证 URI 和用户码。
stdout 重定向后如需设备授权，请在初始化前设置 `factory.GetInstance().WithUserCodeHandler(...)`。
从旧的未绑定 HUMAN 磁盘缓存升级时，需要重新授权一次。

### 人员联邦本地调试

配置 `HUMAN + OIDC + COMPUTER`，通过设备授权获取人员会话，再以 OIDC 断言换取目标应用凭据。人员客户端与目标应用的 clientId、scope 分开配置；会话缓存按实例和端点隔离。参见[配置、缓存迁移和启动步骤](docs/human-federation.md)。

### 插件配置示例

初始化前安装并注册插件。官方阿里云插件通过匿名导入注册：

```go
import _ "github.com/cloud-idaas/idaas-go-core-alibabacloud-authentication-plugin"
```

设置 `authnMethod=PLUGIN`、`pluginName=alibabacloudPluginCredentialProvider`。
该插件还需要顶层 `openApiEndpoint`，并通过自身凭据链获取阿里云凭证。
通用插件不要求 OpenAPI 端点。插件版本须与 Core 返回值契约匹配，见[插件迁移](docs/core-parity-migration.md#compatibility)。

配套插件的默认传输复用、自定义 Core／插件客户端及资源归属，见[插件 HTTP 传输](docs/core-parity-migration.md#plugin-http-transport)。

## 令牌交换

令牌交换以已有令牌换取另一枚令牌；是否允许交换及最终权限由服务端策略决定。
初始化工厂后，在程序中导入 `fmt`、`os` 和 `github.com/cloud-idaas/idaas-go-core-sdk/provider`，
通过运行环境设置 `IDAAS_SUBJECT_TOKEN`，再调用：

```go
tokenExchangeProvider, err := factory.GetIDaaSTokenExchangeCredentialProvider()
if err != nil {
    panic("IDaaS exchange provider unavailable")
}
subjectToken := os.Getenv("IDAAS_SUBJECT_TOKEN")
if subjectToken == "" {
    panic("IDAAS_SUBJECT_TOKEN is required")
}
exchangedCredential, err := tokenExchangeProvider.ExchangeToken(provider.TokenExchangeRequest{
    SubjectToken: subjectToken,
})
if err != nil {
    panic("IDaaS token exchange failed")
}
fmt.Printf("Exchange succeeded; expires_in=%d seconds\n", exchangedCredential.GetExpiresIn())
```

`subjectToken` 是待交换的原始令牌，`tokenExchangeProvider` 负责执行交换，
`exchangedCredential` 是交换后的凭证，可通过 `exchangedCredential.GetAccessToken()` 供目标 API 使用。
委托场景中的 actor 是代表 subject 执行操作的另一身份，用 `ActorToken` 及其类型声明。

`SubjectToken` 必填。可选字段为 `SubjectTokenType`、`ActorToken`、`ActorTokenType`、
`RequestedTokenType`、`Scope`、`Audience`、`Authentication`、`AdditionalForm`。
subject 类型默认为 Access Token；scope 缺省时使用提供者的默认值。

不需要机器身份预热时，使用 `factory.NewTokenExchangeProvider(cfg, client)` 创建独立交换提供者，
结束后调用 `Close()`。委托交换须显式指定 actor 类型，见[认证与交换说明](docs/core-parity-migration.md#authentication-and-exchange)。

## 故障排查（错误码参考）

| 错误码／现象 | 检查项 |
| --- | --- |
| `*NotFound`、`LoadConfigFileFailed` | 必填配置、文件路径和凭据环境变量 |
| `InvalidScope`、`MultipleAudienceNotSupported` | scope 格式及单 audience 约束 |
| `UnsupportedAuthenticationMethod` / `UnsupportedClientDeployEnvironment` | 上表支持的认证方式和部署环境 |
| `DnsLookupFailed`、`ConnectTimeOut`、`ReadTimeOut`、`ConnectionRefused`、`ConnectError`、`ProxyError`、`ProxyConnectError`、`InvalidProxyConfiguration` | DNS、路由、代理配置或 CONNECT 协商、端点和超时配置 |
| `TlsHandshakeFailed` | CA 链、主机名和系统时钟 |
| `invalid_client_credential` / OAuth 拒绝 | 应用认证方式、凭据和联邦信任配置 |
| `InvalidExpiresIn`、`InvalidExpiresAt`、`InvalidTokenType` | 令牌响应字段 |
| `ClientRequestCanceled` | 调用方取消或超时，可用 `errors.Is` 区分 |
| `CachedRefreshInBackoff` | 上次刷新失败及重试退避窗口 |

### 升级至 `v0.1.3-beta.0`

保留标准库 `errors`，同时导入 `coreerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"`。
`coreerrors.Classify(err)` 可沿错误链读取 `Kind`、`StatusCode`、`ErrorCode`、`RequestId`、`IsThrottling` 和 `IsRetryable`。
只判断限流或可重试性时可用 `coreerrors.IsThrottling(err)` 或 `coreerrors.IsRetryable(err)`。

- 请更新依赖 `OAuth2Error` 等兜底字符串的告警。SDK 按 `error`、`error_code`、`Code`、`code` 的顺序读取错误码，保留符合格式限制的标识符。请求 ID 优先取自响应体，再查 `X-IDaaS-Request-Id` 等响应头，非 JSON 响应也能提取。
- 继续用 `errors.As` 匹配协议错误。OAuth 4xx 有错误码时返回 `*coreerrors.OAuth2Error`，其他 4xx 可能返回 `*coreerrors.HttpError`，5xx 返回 `*coreerrors.ServerError`。POP 返回 HTTP 200、`code=401` 且缺少预期业务载荷时，按 401 认证失败处理。
- 按分类决定是否重试。HTTP 400 `Throttling.Api` 和 403 `primary_instance_in_transition` 可重试，HTTP 500 `UnauthorizedOperation` 属于授权拒绝。HTTP 429 优先于拒绝码判为限流。

#### 启动和刷新

非默认 Scope 首次获取凭据失败且带有有效的 `Retry-After` 时，工厂会为该 Scope 保留原截止时间。期限内再次请求会在本地快速失败，等待时间不会延长，其他 Scope 不受影响。

Akless STS 请求遇到限流且符合短重试条件时，SDK 在带抖动的退避时间、Token 剩余冷却时间和服务端要求的等待时间中取最大值。剩余预算不足时，SDK 返回失败，不会提前重试。

当错误字段为对象等不支持的类型时，SDK 继续检查下一个字段。例如，`error` 为对象时仍可识别 `Code: Throttling`。

OAuth 表单请求遇到自定义 HTTP 传输错误时，SDK 返回脱敏摘要。请用 `errors.Is` 或 `errors.As` 判断原因，避免直接比较错误对象或匹配错误文本。原始错误可能包含凭据，请勿记录。

CLIENT 和联邦 HUMAN 在 `factory.Init` 预热默认 Scope 时最多尝试 4 次，请为启动探针预留时间。仅限流或瞬态失败触发重试。Equal Jitter 本地等待依次为 250–500、500–1000、1000–2000 毫秒。有效 `Retry-After` 可延长单次等待至 5 秒，超过 5 秒则停止重试。每次重试前记录脱敏警告。最终失败时工厂回到未初始化状态，向调用方返回错误。自定义 HTTP 客户端请关闭额外自动重试。

- 并发调用共享刷新。单个调用方等待超时不取消共享刷新。从未成功缓存时，整轮失败后只要没有有效服务端限制，下一次调用即可重试。
- 普通续期失败保留有效令牌，本轮不等待重试。到期更早的新令牌不能覆盖仍有效的旧令牌。进入 `stale` 之前，两种模式在预取失败后均可返回有效值。进入 `stale` 后，刷新失败或仍在冷却时仅 `LENIENT` 可回退有效值。需要立即获知失败时将 `failureMode` 设为 `STRICT`。
- 刷新成功但新凭据到期更早时，两种模式均继续交付仍有效且获准的原凭据。连续出现时，下次刷新间隔依次为 1、2、4、8、10 秒，叠加 0–20% 正抖动，调用方无需睡眠。首次进入 `stale` 可越过预取间隔一次。写入新凭据、硬过期或真实失败后重新计数，失败冷却与服务端限制独立生效。
- 续期或抢救失败后，本地冷却基准依次为 1、2、4、8、10 秒，叠加 0–20% 正抖动。限流或 HTTP 503/429 携带的有效 `Retry-After` 独立保留，最长 60 秒。两种限制均结束后才能发请求。
- 首次读到 `ExpiresAt` 已到时，只重置本地冷却和失败计数。服务端允许后立即合并发起一轮抢救刷新，失败后从 1 秒基准重新冷却，重复读取不能绕过。成功写入后清除两种限制。例如，收到不含 `Retry-After` 的 HTTP 503 后，相隔 100 毫秒再调用，冷启动可重新请求，抢救失败则仍在冷却。`WithClock` 控制凭据期限，冷却使用单调时钟。可用 `errors.Is` 匹配 `cache.ErrRefreshInBackoff`，读取脱敏的冷却诊断。

HUMAN 联邦认证遇到超时、限流或主备切换时保留人员会话和目标应用的有效令牌。单独的 401/403 不足以证明撤权。明确拒绝某应用或 Scope 时，即使在 `LENIENT` 下也停止交付对应旧令牌，其他授权仍可用。人员 Refresh Token 明确失效后，先尝试恢复同一次登录已轮换的凭据，无法恢复才要求重新认证。过期或明确失效的令牌均不可交付。

本轮回调错误保留原有身份，后续冷却诊断使用独立的脱敏快照。原始响应、完整描述、解包后的原因、令牌 getter 和 JSON 序列化结果可能含凭据，不要记录到日志。
详见[错误诊断说明](docs/core-parity-migration.md#error-diagnostics)。

## 文档导航

- [配置与迁移](docs/core-parity-migration.md)：刷新策略、扩展、超时及 User-Agent。
- [运行样例](samples/README.md)：4 个可执行程序。
- [集成测试](integration/README.md)：环境准备和场景索引。
- [贡献指南](CONTRIBUTING.md) · [发布流程](RELEASE.md) · [安全策略](SECURITY.md)。

## 支持与反馈

普通问题通过 [GitHub Issues](https://github.com/cloud-idaas/idaas-go-core-sdk/issues) 反馈；
安全漏洞请通过 [GitHub Security Advisories](https://github.com/cloud-idaas/idaas-go-core-sdk/security/advisories/new) 私密报告。

## 许可证

[Apache License 2.0](LICENSE)。

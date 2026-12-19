# Configuration and migration

This guide describes the current Core source checkout, including the changes listed under
[Unreleased](../CHANGELOG.md#unreleased). It is not a reference for an older published tag;
use the documentation from that tag when integrating a published version. Basic configuration
and authentication fields are in the [README](../README.md#configuration-file-description).

## Terms used in this guide

| Term | Meaning |
| --- | --- |
| Provider / snapshot | A provider manages credential acquisition and reuse; a snapshot is an independent result returned to one caller |
| TTL / absolute expiry | TTL is a lifetime in seconds, such as `expires_in`; absolute expiry is a fixed point in time, such as Unix-seconds `expires_at`. Copying a result does not start a new lifetime |
| Prefetch / shared refresh | Prefetch refreshes before the current token expires. Shared refresh lets concurrent callers reuse one acquisition instead of sending duplicate requests |
| Backoff / degradation | Backoff delays retries after failure. Degradation here means delivering a still-valid cached token after a refresh failure or shared-wait timeout |
| Caller context / provider lifecycle | Caller context limits one request's wait. The provider lifecycle controls shared work until reset or closure |
| Plugin / Adapter | A credential plugin supplies authentication results. A generic cache Adapter wraps a value source; its policies are not necessarily the Core token-cache policies |

## Compatibility

Plugin methods now return `(*credential.IDaaSTokenResponse, error)` rather than
`(credential.IDaaSCredential, error)`. Update every implemented plugin method and use a matching plugin release.

| Plugin method | Selection order |
| --- | --- |
| `PluginCredentialProviderWithConfig` | First; receives an independent configuration snapshot |
| `PluginCredentialProviderWithContext` | Second; supports cancellation |
| `GetIDaaSCredential` | Fallback |

All return the concrete response pointer. Return an embedded response explicitly when wrapping it.
Generic credential/provider interfaces still support custom implementations.
Use keyed struct literals for types with added fields.

Legacy plugin calls may outlive caller cancellation. A new initialization waits for such calls
before publishing another identity; `LegacyPluginCallInProgress` means retry after the call exits.
See [CHANGELOG](../CHANGELOG.md#breaking-changes) for the earlier Beta API migrations.

### Plugin HTTP transport

Configuration-aware plugins can borrow a factory-owned HTTP client through
`factory.GetInstance().GetPluginHTTPClient(ctx)` in `GetIDaaSCredentialWithConfig`.
The matching Alibaba Cloud authentication plugin uses this binding unless its own
`WithHTTPClient` override is set. Other plugins must explicitly adopt the binding.

| Configuration | EIAM transport used by the matching Alibaba Cloud plugin |
| --- | --- |
| Default Core HTTP client | Borrows the same built-in client from initialization warmup through subsequent refreshes; its proxy route is fixed at initialization |
| Core `WithHttpClient(custom)` | Borrows a separate built-in client, configured from Core's `HttpConfiguration` and the custom client's `ResolvedProxyConfig()` snapshot. If no snapshot is available, this client connects directly and ignores environment proxy settings |
| Plugin `WithHTTPClient(custom)` | Uses the plugin's explicitly injected client instead of the borrowed client; the caller controls its routing, timeouts and lifecycle |

Injecting a custom Core client does not transfer its custom CA settings, hooks or other transport
behavior to the separate plugin client. If EIAM requests need those behaviors, inject an appropriate
client into the plugin and replace its registry entry before initializing Core. PAM business requests
use their own client; configure that transport separately when the routes must match.

The borrowed client must not be modified, closed or retained beyond the invocation. Derived contexts
preserve the binding; a context without a binding returns `(nil, nil)`. A non-nil error means transport
preparation failed and must be handled. The factory releases its owned idle connections on failed
initialization or `Reset`; caller-injected clients remain caller-owned. Stop using old providers before
resetting and acquire new providers after reinitialization.

## Initialization and scope

- File and object configuration share enum normalization and validation. The factory uses a copy.
- `scope` is required. CLIENT and federated HUMAN use space-separated `audience|permission` items for one audience.
  Equivalent sets share a provider and cache. Different sets and `.all` remain separate.
  Standalone HUMAN accepts OAuth scopes such as `openid offline_access`.
- CLIENT and federated HUMAN fetch the default application token synchronously during initialization.
  First acquisition for a new scope also fetches synchronously. Concurrent callers share the fetch. Only default-scope warmup retries throttling and transient failures up to three times.
- Standalone HUMAN starts device authorization on credential acquisition when needed. Federated HUMAN can
  prompt during initialization. Both modes bind the human session cache to the instance, human client, token
  endpoint, device authorization endpoint and requested human scope. Legacy unbound caches require fresh authorization.

Explicit `config.NewConfigReader().LoadFromEnv()` uses these variables:

| Variables | Configuration |
| --- | --- |
| `CLOUD_IDAAS_CLIENT_ID`, `CLOUD_IDAAS_INSTANCE_ID` | Application and instance |
| `CLOUD_IDAAS_ISSUER_ENDPOINT`, `CLOUD_IDAAS_TOKEN_ENDPOINT` | Endpoints |
| `CLOUD_IDAAS_SCOPE`, `CLOUD_IDAAS_AUTHN_METHOD` | Default scope and CLIENT authentication method |
| `CLOUD_IDAAS_CLIENT_SECRET` / `CLOUD_IDAAS_PRIVATE_KEY` | Material for secret / RSA private-key authentication |

Federation, PCA and plugin configuration should use a file or configuration object.
`CLOUD_IDAAS_HUMAN_CREDENTIAL_CACHE_PATH` overrides the HUMAN cache file; use a private location per identity/scope.

## Token results and refresh

- HTTP and plugin results require a nonblank Access Token, positive integral `int64` `expires_in`,
  and case-insensitive Bearer `token_type`. Exchange responses also require `issued_token_type`.
- Optional `ExpiresAt *int64` is a Unix timestamp. Nil means absent; zero, negative, expired or JSON-null values are invalid.
- The deadline is the earlier of request/invocation start plus TTL and explicit expiry, rounded down
  to seconds. Processing time consumes lifetime; normalization and copying never extend it.
- Each acquisition returns a response snapshot. ID Token, Refresh Token, returned scope and issued type remain available.
- Core caches prefetch, share refresh work and reject expired tokens at delivery. In the shared-refresh
  waiting phase, `LENIENT` may fall back to a still-valid token after failure. `STRICT` returns the failure.
  During prefetch, both policies may continue delivering valid tokens after a transient failure.
  Explicit HUMAN revocation blocks delivery for the affected application or scope under either policy, including during prefetch.
- A failed cold acquisition has no local cooldown. Renewal and post-expiry failures use 1, 2, 4, 8, then 10 seconds plus 0–20% jitter.
  At hard expiry, reset the pre-expiry local delay once. A server delay on throttling or HTTP 503/429 survives expiry for its remaining duration (capped at 60 seconds).
  A failed rescue starts a fresh cooldown at a 1-second base. See the [upgrade guide](../README.md#startup-and-refresh).

Legacy policy aliases:

| Setting | Core token policy |
| --- | --- |
| `FAIL_FAST` / `FAIL_CLOSED` / `staleValueBehavior=BLOCK` | `STRICT` |
| `FAIL_OPEN` / `staleValueBehavior=ALLOW` or `REFRESH` | `LENIENT` |

Unknown or conflicting explicit settings are rejected. Configure the Akless STS refresh policy separately on the adapter.

## Authentication and exchange

`PRIVATE_KEY_JWT` accepts RSA/RS256. PCA supports RSA/RS256 and P-256/P-384/P-521 with ES256/ES384/ES512;
the leaf certificate and 1–5 intermediate certificates must match the configured trust.

AWS EC2 uses IMDSv2 `/latest/dynamic/instance-identity/rsa2048`.
Configure the matching regional [RSA-2048 trust certificate](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/regions-certs.html)
before upgrading a DSA-only trust source. There is no SHA1/DSA fallback.

Before initialization, inject custom sources through `WithOidcTokenProvider` or
`WithPkcs7AttestedDocumentProvider`. An injected source replaces default environment/file selection,
still requires the federation name, and must support concurrent scopes and its context deadline.
`WithCredentialSourceTimeout` sets its budget.

Exchange requests preserve explicit subject/actor types, scope, audience, authentication and extension values.
Absent values receive defaults; `AdditionalForm` cannot replace protocol/authentication fields.
Each exchange sends a new request.

| Request field | Purpose |
| --- | --- |
| `SubjectToken`, `SubjectTokenType` | The existing token being exchanged and its protocol type; the type defaults to Access Token |
| `ActorToken`, `ActorTokenType` | An optional identity acting on behalf of the subject; provide its type when declaring delegation |
| `RequestedTokenType` | The protocol type requested for the result |
| `Scope`, `Audience` | Requested permissions and target resource; absent scope uses the provider default and the server decides the final grant |
| `Authentication` | Request-level client authentication; distinct from the subject and actor tokens |
| `AdditionalForm` | Additional form fields for server extensions; not a way to override reserved fields |

For EIAM AGI delegation, set both `ActorToken` and `ActorTokenType: constants.TokenTypeAGIActorToken`.
An AGI actor token identifies the acting agent; it does not replace the subject token or client authentication.
Use the DeveloperAPI OAuth token endpoint; OpenAPI/BizAPI entry points reject actor tokens.
For nested delegation, use the preceding Access Token as the next subject and provide the next actor.
The backend validates authorization and constructs the `act` claim chain, which records the actors in delegated operations.

`factory.NewTokenExchangeProvider(cfg, client)` creates an independent
`provider.ManagedTokenExchangeProvider` without singleton initialization or machine-token warmup:

- With request-level `Authentication`, only `TokenEndpoint` and applicable HTTP configuration are needed.
- A nil client creates an owned HTTP client; injected clients remain caller-owned.
- `Close()` is idempotent and cancels in-flight exchanges.
- Low-level exchange uses `TokenExchangeWithParametersWithContext` and `oauth2.TokenExchangeParameters`.

Core returns `*credential.IDaaSTokenResponse` through the `IDaaSCredential` interface.
In the README examples, `credentialProvider` is the reusable machine provider, `credential` is its result,
`subjectToken` is the exchange input, and `exchangedCredential` is the exchange result.
`GetExpiresIn()` returns the stored `expires_in` field in seconds, not a live countdown;
obtain a fresh snapshot from the provider for each request rather than using that number as a new lifetime.

## Error diagnostics

OAuth form requests now use a sanitized summary for custom HTTP transport failures. Replace direct error comparisons and message matching with `errors.Is` or `errors.As`. The original cause may contain credentials. Do not log it.

Use typed errors, `ErrorCode()`, HTTP status, RequestId and `errors.Is`/`errors.As` for classification.
Use `Classify(err)` from `github.com/cloud-idaas/idaas-go-core-sdk/errors` for retry decisions.
Automatic SDK summaries retain bounded service codes, including previously unknown identifiers, and omit upstream bodies, descriptions and panic payloads.
Treat upstream fields as untrusted; log only allowlisted codes, numeric status and application-approved trace metadata.

`ErrorMessage()`, `FullDescription()`, `RawBody`, unwrapped causes and extension errors are explicit diagnostics
and may contain credentials. Do not log them. `RedactDescription` is best effort, not a general safety guarantee.
Token getters and JSON serialization expose credentials for protocol use; ordinary token formatting is redacted.

`HasCode` and `RequestIdOf` ignore typed-nil errors. `AsIDaaSError` follows standard `errors.As` semantics;
a matched value can itself be typed nil.

## Listener and cancellation lifecycle

Caller context cancels that caller's wait, not shared cache refreshes.
Shared work uses the provider lifecycle and refresh budget; factory `Reset` cancels that lifecycle.
Standalone exchange also honors caller context.

Listeners run asynchronously and receive only events queued after registration.
`Reset` clears registrations and queued old events; an already admitted callback may finish.
Register again after reinitialization.

Core `OnDegradationEntered` fires when a caller actually receives a still-valid fallback after refresh
failure or shared-wait timeout. Background failure alone does not enter degradation.
A successful refresh exits an entered state. Generic Adapter events retain their existing semantics.

## Timeouts

`connectTimeout` and `readTimeout` are milliseconds: default 5000/10000, range 2000–60000.
Let `H = connectTimeout + 2 × readTimeout`: connection, request write, then response read.
An earlier applicable context deadline wins.

| Authentication source | Refresh budget |
| --- | --- |
| Direct credential / file | `H + 1s` |
| ECS / AWS PKCS7 | `3H + 1s` |
| GCP / Azure OIDC | `2H + 1s` |
| Custom source | `S + H + 1s`; default `S=H` |
| Plugin | `S + 1s`; default `S=3H` |

`WithCredentialSourceTimeout` accepts 2 seconds to 15 minutes.
`metricsEnabled` and `logLevel` remain inactive in Beta; inject a logger to control its level.

## User-Agent

Core sends `idaas-go-core-sdk/<version> Go/<go-version> OS(<goos>; <goarch>)`.
Installed modules use build metadata; unstamped source/local replacements use `unknown`.
When migrating from `cloud-idaas-go-sdk`, update User-Agent analytics and log filters.

Optional `HttpConfiguration` fields:

| Field | Behavior |
| --- | --- |
| `userAgent` | Full header replacement (1–512 printable ASCII bytes); invalid values log a warning and fall back to default |
| `userAgentHostnameEnabled` | Default true; false omits hostname and its lookup |
| `userAgentHostname` | Host alias; otherwise local `os.Hostname` |
| `userAgentApplicationName` / `userAgentApplicationVersion` | Application labels |
| `userAgentDeploymentEnvironment` | Deployment label |

Labels are sanitized to `[A-Za-z0-9._+-]` (at most 128 characters per field) within a 512-byte budget for the complete header.
An explicit valid request User-Agent overrides the generated value; invalid headers log a warning and fall back to the generated default.

Dependent SDKs use `http.BuildUserAgentWithModule(httpConfig, modulePath, stampedVersion)` to place
their own `<repository>/<version>` ahead of Core. Go akless adapters inherit Core metadata through their factories;
`WithUserAgentConfiguration` configures it for advanced constructors.
The authentication plugin sends `<plugin>/<version> <core>/<version> Go/<go-version> OS(<goos>; <goarch>)` without the upstream AlibabaCloud prefix and ignores `ALIBABA_CLOUD_USER_AGENT`.

## 从 Go v0.1.1-beta.0 升级到当前源码

- OAuth 表单请求遇到自定义 HTTP 传输错误时，SDK 返回脱敏摘要。请用 `errors.Is` 或 `errors.As` 判断原因，避免直接比较错误对象或匹配错误文本。原始错误可能包含凭据，请勿记录。

以下说明以 `v0.1.1-beta.0` 为升级源版本，目标为本文所述的当前源码；未发布变更见 [Unreleased](../CHANGELOG.md#unreleased)。

- `config.HttpConfiguration` 保留原有八个字段及其顺序，既有位置字面量可继续编译。程序化设置代理时将独立的 `config.ProxyConfiguration` 传给 `factory.InitWithConfigAndProxy`。
- 通用缓存的 `Get` 和 `GetWithContext` 在过期回退时返回原哨兵，直接比较指针仍有效。需要诊断链的调用方可使用 `GetWithContextAndCause`，通过 `errors.Is` 匹配哨兵和刷新原因。
- 依赖旧通用连接错误码进行重试或告警的调用方，需要覆盖 `ConnectionRefused`、`ConnectError`、`ProxyError` 和 `ProxyConnectError`。带错误返回值的默认客户端构造器会对非法代理配置返回 `InvalidProxyConfiguration`。
- JSON 中显式设置 `useHttpsProxy: false` 或 Go 中显式设置 `UseHttpsProxy` 为 false 时强制直连。需要使用环境代理时，请省略文件中的 `useHttpsProxy` 和 `httpsProxy`。启用文件代理时应同时填写 URL；保留空 URL 会直连。
- 自定义 Core HTTP 客户端决定 Core 请求的实际路由，但插件借用的是另一客户端，只继承公开的代理快照；没有快照时插件直连。需要自定义证书或其他传输行为时，须在插件中显式注入客户端，详见[插件 HTTP 传输](#plugin-http-transport)。PAM 请求的传输需独立配置。便捷工厂继承 Core 超时，PAM 默认校验证书，跳过校验须在适配器中显式启用。

## Release boundary

Publish Core first, then matching plugins and downstream SDKs.
Resolve dependencies and checksums from the published module and run `go mod verify` with `GOWORK=off`
before downstream release. See [release instructions](../RELEASE.md).

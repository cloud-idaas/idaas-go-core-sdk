# Configuration and migration

This guide describes Core `v0.1.0-beta.2`. Basic configuration and authentication fields are in the [README](../README.md#configuration-file-description).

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
See [CHANGELOG](../CHANGELOG.md#breaking-changes) for earlier unreleased API migrations.

## Initialization and scope

- File and object configuration share enum normalization and validation. The factory uses a copy.
- `scope` is required. CLIENT and federated HUMAN use space-separated `audience|permission` items for one audience.
  Equivalent sets share a provider and cache. Different sets and `.all` remain separate.
  Standalone HUMAN accepts OAuth scopes such as `openid offline_access`.
- CLIENT and federated HUMAN fetch the default application token synchronously during initialization.
  First acquisition for a new scope also fetches synchronously. Concurrent callers share the fetch, and failures remain retryable.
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
  A definitive HUMAN federation refusal discards the cached application token for the affected scope in both policies, including during prefetch.

Legacy policy aliases:

| Setting | Core token policy |
| --- | --- |
| `FAIL_FAST` / `FAIL_CLOSED` / `staleValueBehavior=BLOCK` | `STRICT` |
| `FAIL_OPEN` / `staleValueBehavior=ALLOW` or `REFRESH` | `LENIENT` |

Unknown or conflicting explicit settings are rejected. Generic Adapter cache semantics are unchanged.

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

Use typed errors, `ErrorCode()`, HTTP status, RequestId and `errors.Is`/`errors.As` for classification.
Automatic SDK error summaries omit upstream bodies, descriptions, unknown response codes and panic payloads.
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

Core sends `idaas-go-core-sdk/<version>` with Go runtime, OS and architecture.
Installed modules use build metadata; unstamped source/local replacements use `0.0.0-dev`.
When migrating from `cloud-idaas-go-sdk`, update User-Agent analytics and log filters.

Optional `HttpConfiguration` fields:

| Field | Behavior |
| --- | --- |
| `userAgentHostnameEnabled` | Default true; false omits hostname and its lookup |
| `userAgentHostname` | Host alias; otherwise local `os.Hostname` |
| `userAgentApplicationName` / `userAgentApplicationVersion` | Application labels |
| `userAgentDeploymentEnvironment` | Deployment label |

Metadata must be printable ASCII, at most 256 bytes per field and 2048 bytes for the complete header.
An explicit request User-Agent overrides the generated value.

Dependent SDKs use `http.BuildUserAgentWithModule(httpConfig, modulePath, stampedVersion)` to append
their own repository/version. Go akless adapters inherit Core metadata through their factories;
`WithUserAgentConfiguration` configures it for advanced constructors.
The official plugin preserves its upstream SDK User-Agent and `ALIBABA_CLOUD_USER_AGENT` while adding Core/plugin metadata.

## Release boundary

Publish Core first, then matching plugins and downstream SDKs.
Resolve dependencies and checksums from the published module and run `go mod verify` with `GOWORK=off`
before downstream release. See [release instructions](../RELEASE.md).

### Go v0.1.1-beta.0 调用方迁移

- `config.HttpConfiguration` 保留原有八个字段及其顺序，既有位置字面量可继续编译。程序化设置代理时将独立的 `config.ProxyConfiguration` 传给 `factory.InitWithConfigAndProxy`。
- 通用缓存的 `Get` 和 `GetWithContext` 在过期回退时返回原哨兵，直接比较指针仍有效。需要诊断链的调用方可使用 `GetWithContextAndCause`，通过 `errors.Is` 匹配哨兵和刷新原因。
- 依赖旧通用连接错误码进行重试或告警的调用方，需要覆盖 `ConnectionRefused`、`ConnectError`、`ProxyError` 和 `ProxyConnectError`。带错误返回值的默认客户端构造器会对非法代理配置返回 `InvalidProxyConfiguration`。
- JSON 中显式设置 `useHttpsProxy:false` 会回退到环境开关，即使同时指定了 `useEnvProxy:false`。要求程序化直连时，请显式设置 `UseHttpsProxy` 为 false。启用文件代理时应同时填写 URL；保留空 URL 会直连。启用自定义 HTTP 客户端时，其自身决定实际路由；需要 Token 与 PAM 请求遵循相同策略的调用方应为两端配置对应的传输。便捷工厂继承 Core 超时，PAM 默认校验证书，跳过校验须在适配器中显式启用。

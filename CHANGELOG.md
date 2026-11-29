# Changelog

## [Unreleased]

Target: **v0.1.0-beta.2**. See [configuration and migration](docs/core-parity-migration.md).

### Added

- Standalone token-exchange providers with `Close()`, request-level authentication, audience and extension fields.
- Custom OIDC/PKCS7 sources, configurable source timeouts and configuration-aware plugins.
- `ExpiresAt` and `IssuedTokenType` token fields; independent response snapshots.
- STRICT/LENIENT token policies, lifecycle listeners and scope-isolated caches.
- Configurable hostname/application User-Agent metadata and dependent-module composition.
- Context-aware HTTP/source calls and trace propagation.
- Open-source CI, release validation, runnable samples and integration tests.

### Changed

- Machine initialization and first acquisition for a new scope synchronously fetch a valid token.
  Failures are retryable; equivalent scopes share one acquisition.
- Token validation requires a nonblank Access Token, positive integral TTL and Bearer type.
  Explicit expiry must be valid and future; exchange also requires issued type.
- Core token caches use conservative deadlines, shared refresh and failure backoff.
  Expired credentials are never delivered.
- AWS EC2 uses IMDSv2 RSA-2048 signatures. Update DSA-only trust sources to regional RSA-2048 certificates.
- PRIVATE_KEY_JWT accepts RSA only; PCA also supports P-256/P-384/P-521.
- Core User-Agent and log prefix use `idaas-go-core-sdk`. Plugin requests retain the upstream SDK's User-Agent.
- HUMAN disk caches bind identity, endpoint and requested scope; legacy unbound caches require fresh authorization.

### Fixed

- Preserve hard expiry through caching, plugin normalization and response copying.
- Honor caller wait cancellation without interrupting shared refresh; isolate initialization, scope acquisition and Reset generations.
- Keep credential material and panic payloads out of automatic diagnostics; ECS test scripts persist only status and timing.
- Reject cross-origin redirects and redirect userinfo; retain typed transport error causes.
- Apply independent connection/write/read budgets and complete authentication budgets.
- Reap browser opener processes; keep device-code presentation in the host callback.
- Align file/object configuration normalization, defaulting and enum handling.

### Breaking Changes

Beta consumers must review these changes before upgrading:

| Area | Migration |
| --- | --- |
| Plugin methods | Return `*credential.IDaaSTokenResponse` from ordinary, context and configuration-snapshot methods; rebuild against matching Core |
| Optional expiry | `ExpiresAt` is `*int64`; use nil for absent, not zero |
| Default scope | Supply explicit `audience\|permission` scope |
| Struct literals | Use keyed literals for types with added fields |
| Module path | Replace `github.com/aliyun/idaas-go-core-sdk` with `github.com/cloud-idaas/idaas-go-core-sdk` |
| Implementation package | `implementation` moved under `internal`; use public factory/provider APIs |
| `NewRefreshResult` | Returns `(RefreshResult[T], error)` |
| `RefreshResult.Error` | Removed; return errors separately |
| `NewCachedResultSupplier` | Remove the old third `prefetchThreshold` argument |
| `ExchangeToken` | Pass `provider.TokenExchangeRequest` |
| HTTP configuration | Timeouts are milliseconds; use `unsafeIgnoreSslCert`. Legacy `unsafeIgnoreSSLCert` still decodes with a warning |
| Authentication enums | Use `TokenAuthnMethodPca`; `TokenAuthnMethodPCA` remains a deprecated alias. Correct `AWS_ESK` to `AWS_EKS`; this environment remains unsupported |
| Error handling | Cancellation, body-read and refresh failures have more specific classifications; use typed codes and `errors.Is`/`errors.As` |

`Initialize` normalizes an internal configuration copy; read effective values through `GetConfig()`.
HUMAN requires `deviceAuthorizationEndpoint` and defaults `humanAuthenticateClientId` to `iap_developer`.
COMPUTER OIDC requires a file source.

Removed unused exported constants: `GrantTypeAuthorizationCode`, `JVMConfigPathKey`, `ParamRedirectURI`,
`ParamState`, `ParamCode`, `ParamResource`, `ParamAudience`, `ContentTypeRaw`.
Removed unused error codes: `HumanAuthenticateClientIdNotFound`, `HumanAuthenticateScopeNotFound`,
`DeveloperApiEndpointNotFound`, `NotSupportedWebKey`, `IdTokenNotFound`, `RefreshTokenNotFound`,
`InvalidRequest`, `UnsupportedOpenApiType`.

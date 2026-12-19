# IDaaS Go Core SDK

[![Go Version](https://img.shields.io/badge/go-1.18%2B-blue)](https://go.dev/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)

Go SDK for IDaaS machine authentication, Device Code login and RFC 8693 token exchange.
It supports Client Secret, private keys, Private CA, OIDC, PKCS7 and credential plugins.

[简体中文](README_zh.md)

## Core concepts

| Term | Meaning |
| --- | --- |
| Machine identity (M2M) / `CLIENT` | An application or workload authenticates as itself without user interaction; a client secret or cloud instance identity proves that identity |
| Human identity / `HUMAN` | A user authorizes access in a browser; this SDK uses the Device Code flow |
| Credential provider / credential | A provider obtains, caches and refreshes credentials; each acquisition returns a credential containing tokens and lifetime information |
| Access Token / Refresh Token | An Access Token authorizes protected API calls; a Refresh Token obtains new tokens from the authorization service. It is not sent to business APIs and is not issued by every flow |
| scope, audience, permission | Scope is the requested authorization range; audience identifies the target API/resource and permission identifies an operation on it. See the format below |
| Federated credential | An external-identity trust rule registered for an IDaaS application; `applicationFederatedCredentialName` refers to its name, not token or key material |
| OIDC | OpenID Connect; this method authenticates to IDaaS with an identity token issued by an external identity source |
| PKCS7 / PCA | PKCS7 authentication uses a signed cloud instance identity document; PCA (Private CA) uses a certificate issued by a private CA and its matching private key |

## Requirements

Go 1.18 or later. The standard samples and optional slog adapter require Go 1.21. The human federation example requires Go 1.25.

## Install Go SDK

Run this command from your application's Go module:

```sh
go get github.com/cloud-idaas/idaas-go-core-sdk
```

After adding the example to that module, run `go mod tidy` to resolve the imported packages and their checksums before building or running it.
Pin a published version in production. For Beta API changes, see the [migration guide](docs/core-parity-migration.md).

## Quickstart

1. Save `config.json`. These are placeholders: use the actual IDaaS instance endpoints, application ID and resource permissions granted to that application:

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

`clientSecretEnvVarName` is an environment variable name; `IDAAS_CLIENT_SECRET` is not the secret itself.
`api.example.com|read:file` requests the `read:file` permission on resource `api.example.com`.

2. Provide the secret through that variable; deployments should inject it through secret management or the runtime environment:

```sh
export IDAAS_CLIENT_SECRET='your-client-secret'
```

3. Initialize the SDK and obtain credentials:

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

`credentialProvider` is the reusable provider; `credential` is the result of this acquisition.
Use `credential.GetAccessToken()` as required by the target API; do not print the token.
The example prints only `expires_in` (the stored lifetime field in seconds, not a live countdown).
Obtain credentials from the provider for each business request rather than retaining a token string indefinitely.
Machine initialization fetches the first valid token synchronously. The SDK then caches,
prefetches and refreshes it. Failed initialization can be retried.
Initialize once and reuse the provider across requests; call `factory.Reset()` when shutting down or replacing configuration.

## Specify Configuration File

Configuration is loaded in this order:

1. Explicit path passed to `factory.Init(path)`.
2. `CLOUD_IDAAS_CONFIG_PATH`.
3. `~/.cloud_idaas/client-config.json`.

To load individual environment fields, explicitly call `config.NewConfigReader().LoadFromEnv()`.
For programmatic configuration, use `factory.InitWithConfig(cfg)`.
Repeated initialization is a no-op; call `factory.Reset()` before changing configuration.

## Configuration File Description

| Field | Requirement |
| --- | --- |
| `idaasInstanceId`, `clientId` | Required instance and application IDs |
| `issuer`, `tokenEndpoint` | Required instance endpoints; use HTTPS |
| `scope` | Required. CLIENT and federated HUMAN use space-separated `audience\|permission` items for one audience. Standalone HUMAN uses OAuth scopes such as `openid offline_access`. |
| `authnConfiguration` | Required; `identityType` defaults to `CLIENT` |
| `deviceAuthorizationEndpoint` | Required for `HUMAN` |
| `openApiEndpoint` | Required only by plugins that call EIAM OpenAPI |
| `developerApiEndpoint` | Optional Developer API endpoint |
| `httpConfiguration` | Optional; `connectTimeout`/`readTimeout` are milliseconds, default 5000/10000, allowed range 2000–60000; absent or zero uses the default. See [HTTPS proxy](#https-proxy) for proxy setup. |
| `failureMode` | In the shared-refresh waiting phase, default `LENIENT` may return a still-valid fallback. `STRICT` reports failure. Both modes reject expired tokens and block tokens for a definitively denied HUMAN application or scope |
| `allowInsecureEndpoint` | Defaults to `false`. CLIENT can enable explicit HTTP for local testing. HUMAN requires `false`. |
| `httpConfiguration.unsafeIgnoreSslCert` | Defaults to `false`. CLIENT can disable certificate verification for local testing. HUMAN requires `false`. |

`issuer` identifies the IDaaS token issuer; `tokenEndpoint` handles OAuth token requests. Use the actual values provided by your instance.
A scope can request multiple permissions, for example `api.example.com|read:file api.example.com|write:file`,
with the same audience in both items. `.all` covers only permissions already granted to the application.

Keep both insecure options disabled in production. Bare endpoint hostnames are completed with HTTPS.
Authentication, identity and deployment enum values are case-insensitive.

### HTTPS proxy

The built-in HTTP client connects directly by default. Configure a proxy in the client configuration file or set environment variables before starting the application. The SDK selects the route at initialization.

**Set a proxy in the configuration file**

Merge these fields into the existing `httpConfiguration` in `client-config.json`, keeping your authentication and timeout settings. Load the file with `factory.Init(path)`.

```json
{
  "httpConfiguration": {
    "useHttpsProxy": true,
    "httpsProxy": "http://proxy.example.com:3128"
  }
}
```

With `useHttpsProxy: true`, the file address takes precedence over the environment. An empty address selects a direct connection. Use an `http://` address for an HTTP CONNECT proxy such as Squid, or `https://` if the proxy endpoint itself uses TLS. In both cases the request to IDaaS uses HTTPS.

**Set a proxy through the environment**

Omit both proxy fields from the file to use environment proxy settings. An explicit `useHttpsProxy: false` selects a direct connection. Set these variables before starting the application:

```sh
export IDAAS_USE_HTTPS_PROXY=true
export HTTPS_PROXY="http://proxy.example.com:3128"
```

Setting only `HTTPS_PROXY` leaves the default route direct. For older configurations that omit both file proxy fields, `useEnvProxy` can override the environment switch. When an uppercase variable is unset, the SDK checks its lowercase equivalent and logs a warning. HTTP destinations and instance metadata always use direct connections. The built-in client ignores `HTTP_PROXY` and `NO_PROXY`.

**Set a proxy in Go**

If the application already builds its own `cfg` of type `*config.IDaaSClientConfig`, pass the proxy settings separately:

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

Passing `UseHttpsProxy: &enabled` with `enabled` set to `false` in Go explicitly selects a direct connection. To read the file yourself, call `config.NewConfigReader().LoadFromFileWithProxy(path)` and pass both returned configurations to `factory.InitWithConfigAndProxy`. For a standalone token exchange client, use `factory.NewTokenExchangeProviderWithProxy`.

### authnMethod Values and authnConfiguration Field Mapping

The fields below belong to `authnConfiguration`.

| `authnMethod` | Required fields / source |
| --- | --- |
| `client_secret_basic` / `client_secret_post` / `client_secret_jwt` | `clientSecretEnvVarName`; HTTP Basic, form secret, or HS256 assertion |
| `private_key_jwt` | `privateKeyEnvVarName`; RSA PEM key, RS256 |
| `pca` | `privateKeyEnvVarName`, `applicationFederatedCredentialName`, `clientX509Certificate` and `x509CertChains`; leaf PEM plus 1–5 intermediate certificates; RSA or P-256/P-384/P-521 |
| `pkcs7` | `applicationFederatedCredentialName` and `clientDeployEnvironment=ALIBABA_CLOUD_ECS` or `AWS_EC2`; instance identity |
| `oidc` | `applicationFederatedCredentialName` and `clientDeployEnvironment`: `KUBERNETES`, `COMPUTER`, `AZURE_VM` or `GOOGLE_VM` |
| `plugin` | `pluginName` matching a registered plugin's `GetName()` |

PEM is a text encoding with `BEGIN ...` / `END ...` markers. Private-key environment variables accept PEM text or a key-file path.
For PCA, the leaf certificate represents the application; intermediate CA certificates connect it to the root CA trusted by IDaaS. A root certificate cannot replace the leaf certificate.
Kubernetes OIDC uses the mounted ServiceAccount token unless an explicit file source is configured.
For CLIENT OIDC on `COMPUTER`, set `oidcTokenFilePath` or `oidcTokenFilePathEnvVarName` when using the default file source. Supply a custom source with `WithOidcTokenProvider`.
For HUMAN OIDC on `COMPUTER`, see the [human federation guide](docs/human-federation.md).
For cloud setup and source injection, see the [configuration and migration guide](docs/core-parity-migration.md).

### Human Device Code Login Configuration Example

Use the common top-level fields plus `deviceAuthorizationEndpoint`, and replace
`authnConfiguration` with:

```json
{
  "identityType": "HUMAN",
  "humanAuthenticateClientId": "iap_developer"
}
```

Device Code is useful when the program does not directly receive a browser login callback: it obtains
a verification URI and short-lived user code, the user enters the code and authorizes in a browser,
and the SDK polls for the result. `humanAuthenticateClientId` identifies the human-login client;
replace or confirm `iap_developer` against your actual configuration.

Omit `authnMethod`. The first credential request starts device authorization if needed.
The default prompt displays the verification URI and user code on interactive stdout.
To authorize with redirected stdout, configure `factory.GetInstance().WithUserCodeHandler(...)` before initialization.
Upgrading from an unbound HUMAN disk cache requires one fresh authorization.

### Human federation for local development

Use `HUMAN + OIDC + COMPUTER` for device authorization followed by target application authentication. Keep the human client and scope separate from the target application. See [configuration, cache migration and setup](docs/human-federation.md).

### Plugin Configuration Example

Install and register the plugin before initialization; for the official Alibaba Cloud plugin:

```go
import _ "github.com/cloud-idaas/idaas-go-core-alibabacloud-authentication-plugin"
```

Set `authnMethod=PLUGIN` and `pluginName=alibabacloudPluginCredentialProvider`.
That plugin also needs the top-level `openApiEndpoint` and uses its credential chain.
Generic plugins need no OpenAPI endpoint. Match the plugin release to the Core return contract;
see [plugin migration](docs/core-parity-migration.md#compatibility).

For the matching plugin's default transport reuse, custom Core/plugin clients and ownership,
see [plugin HTTP transport](docs/core-parity-migration.md#plugin-http-transport).

## Token Exchange

Token exchange obtains a new token using an existing one; server policy determines whether exchange is allowed and which permissions result.
With the factory initialized, import `fmt`, `os` and `github.com/cloud-idaas/idaas-go-core-sdk/provider`,
provide `IDAAS_SUBJECT_TOKEN` through the runtime environment, and call:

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

`subjectToken` is the original token, `tokenExchangeProvider` performs the exchange, and
`exchangedCredential` is the result. Use `exchangedCredential.GetAccessToken()` for the target API.
In delegation, an actor is another identity acting on behalf of the subject; declare it with `ActorToken` and its type.

`SubjectToken` is required. Optional fields are `SubjectTokenType`, `ActorToken`,
`ActorTokenType`, `RequestedTokenType`, `Scope`, `Audience`, `Authentication` and `AdditionalForm`.
The default subject type is Access Token; absent scope uses the provider default.

Use `factory.NewTokenExchangeProvider(cfg, client)` for independent exchange without
machine-token initialization, and call `Close()` when finished.
Delegation requires an explicit actor type; see [authentication and exchange](docs/core-parity-migration.md#authentication-and-exchange).

## Troubleshooting (Error Code Reference)

| Code / symptom | Check |
| --- | --- |
| `*NotFound`, `LoadConfigFileFailed` | Required configuration, file path and credential environment variables |
| `InvalidScope`, `MultipleAudienceNotSupported` | Scope format and single audience |
| `UnsupportedAuthenticationMethod` / `UnsupportedClientDeployEnvironment` | Supported method and environment in the table above |
| `DnsLookupFailed`, `ConnectTimeOut`, `ReadTimeOut`, `ConnectionRefused`, `ConnectError`, `ProxyError`, `ProxyConnectError`, `InvalidProxyConfiguration` | DNS, routing, proxy configuration/CONNECT negotiation, endpoint and configured timeouts |
| `TlsHandshakeFailed` | CA chain, hostname and clock |
| `invalid_client_credential` / OAuth rejection | Application authentication method, credential and federation trust |
| `InvalidExpiresIn`, `InvalidExpiresAt`, `InvalidTokenType` | Token response fields |
| `ClientRequestCanceled` | Caller cancellation/deadline; inspect with `errors.Is` |
| `CachedRefreshInBackoff` | Previous refresh failure and retry backoff |

### Upgrading to `v0.1.3-beta.0`

Import `coreerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"` alongside the standard `errors` package.
Use `coreerrors.Classify(err)` to inspect `Kind`, `StatusCode`, `ErrorCode`, `RequestId`, `IsThrottling` and `IsRetryable` through wrappers.
For a single check, use `coreerrors.IsThrottling(err)` or `coreerrors.IsRetryable(err)`.

- Update alerts that match fallback strings such as `OAuth2Error`. The SDK preserves bounded codes from `error`, `error_code`, `Code` or `code`, in that order. Valid request IDs come from the body first, then headers including `X-IDaaS-Request-Id`. Even a non-JSON response can carry a request ID.
- Keep using `errors.As` for the protocol error. OAuth 4xx responses with a code yield `*coreerrors.OAuth2Error`, other 4xx responses can yield `*coreerrors.HttpError`, and 5xx responses yield `*coreerrors.ServerError`. A POP HTTP 200 with `code=401` and no expected payload is a 401 authentication failure.
- Use the classification to decide whether to retry. HTTP 400 `Throttling.Api` and 403 `primary_instance_in_transition` are retryable. HTTP 500 `UnauthorizedOperation` is an authorization denial. HTTP 429 takes precedence over denial codes.

#### Startup and refresh

If the first request for a non-default scope fails with a valid `Retry-After`, the factory remembers the original deadline for that scope. Repeating the request before the deadline fails locally without extending the wait. Other scopes remain available.

When a throttled Akless STS request qualifies for a short retry, the SDK waits for the longest of the jittered backoff, the remaining token cooldown and the server delay. If that wait exceeds the available budget, the SDK returns the failure without sending an early retry.

When an error field contains an object or another unsupported type, the SDK checks the next field. For example, it can still recognize `Code: Throttling` when `error` is an object.

OAuth form requests now use a sanitized summary for custom HTTP transport failures. Replace direct error comparisons and message matching with `errors.Is` or `errors.As`. The original cause may contain credentials. Do not log it.

Allow time for up to four default-scope attempts during `factory.Init` warmup for CLIENT and federated HUMAN. Only throttling and transient failures qualify for retry. Local waits are 250–500, 500–1000 and 1000–2000 ms (Equal Jitter). A valid `Retry-After` can extend a wait to 5 s. Longer delays stop retries. Each retry logs a sanitized warning. Failure leaves the factory uninitialized and returns an error to the caller. Keep automatic retries off in custom HTTP clients.

- Concurrent calls share a refresh. One caller timing out does not cancel it. After a failed first acquisition, another call can try immediately unless a server delay applies.
- An ordinary renewal failure ends the round immediately and preserves the valid token. A shorter-lived replacement cannot displace it. Before `stale`, both modes may serve it. From `stale` until expiry, only `LENIENT` may fall back on failure or during cooldown. Set `failureMode` to `STRICT` to receive the error instead.
- If a valid response expires earlier than the cached credential, both modes keep serving the eligible original. Consecutive such successes postpone the next attempt by 1, 2, 4, 8, then 10 s plus 0–20% jitter without blocking callers. Entering `stale` can bypass the prefetch interval once. A new credential, hard expiry or a failure ends this sequence. Failure cooldown and server delays apply independently.
- After renewal or rescue failure, local cooldown uses 1, 2, 4, 8, then 10 s plus 0–20% jitter. A valid `Retry-After` on throttling or HTTP 503/429 sets a separate delay of up to 60 s. No request starts until both delays end.
- At `ExpiresAt`, the first read resets only the local delay and failure count. Once the server permits, one caller starts a rescue refresh. Failure restarts cooldown at a 1 s base. Further reads respect it. Success resets both delays. For example, 100 ms after an HTTP 503 without `Retry-After`, a cold caller can try again, while a failed rescue still blocks requests. `WithClock` controls credential deadlines while cooldown uses a monotonic clock. Match `cache.ErrRefreshInBackoff` with `errors.Is` for sanitized cooldown diagnostics.

For HUMAN federation, a timeout, throttling or failover preserves both the login and valid target tokens. A 401/403 alone does not prove revocation. Explicit denial blocks old tokens for the affected application or scope even in `LENIENT`. Other grants remain usable. If a rejected Refresh Token cannot be recovered from the same login after rotation, that login requires reauthentication. Expired or revoked tokens are never returned.

Callback errors retain their original identity for the current refresh. Later cooldown diagnostics use detached, sanitized snapshots.
Keep raw bodies, descriptions, unwrapped causes, token values and serialized credentials out of logs.
See [error diagnostics](docs/core-parity-migration.md#error-diagnostics).

## Documentation

- [Configuration and migration](docs/core-parity-migration.md): refresh policies, extensions, timeouts and User-Agent.
- [Samples](samples/README.md): four runnable programs.
- [Integration tests](integration/README.md): setup and scenario reference.
- [Contributing](CONTRIBUTING.md) · [Releases](RELEASE.md) · [Security policy](SECURITY.md).

## Support and Feedback

Use [GitHub Issues](https://github.com/cloud-idaas/idaas-go-core-sdk/issues) for bugs and feature requests.
Report vulnerabilities privately through [GitHub Security Advisories](https://github.com/cloud-idaas/idaas-go-core-sdk/security/advisories/new).

## License

[Apache License 2.0](LICENSE).

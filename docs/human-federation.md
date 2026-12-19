# Human federation for local development

Select `HUMAN` + `OIDC` + `COMPUTER`. `humanAuthenticateClientId` identifies the public device-authorization client (omitted: `iap_developer`; explicit blank is invalid). The SDK requests `openid offline_access` for that human session. Top-level `clientId` and `scope`, together with `authnConfiguration.applicationFederatedCredentialName`, identify the target application, its granted PAM permissions and its federation rule. The human Access Token becomes the OIDC `client_assertion` for `client_credentials`; these two scopes and clients must remain separate.

Configure HTTPS token, device and Developer API endpoints. HUMAN initialization rejects explicit HTTP endpoints and enabled `allowInsecureEndpoint` or `httpConfiguration.unsafeIgnoreSslCert`. Use an authorization server shared by the human login client and target application. The target application's federation rule must trust the human login and restrict the allowed users.

Factory initialization fetches the first application token and can prompt for authorization. Open the verification page in your browser. The SDK prefers `verification_uri_complete` when present. Device authorization ends at device code expiration or 180 seconds after the initial request, whichever comes first. Polling defaults to five seconds and adds five seconds on `slow_down`. The OAuth error code `authorization_pending` keeps polling active. A plain-text HTTP 400 containing `pending` ends polling.

The SDK retains the existing Refresh Token when the server omits a replacement. If the `refresh_token` grant fails with a definitive `invalid_grant`, the SDK checks for a rotated credential from the same login. If recovery fails and the login is invalid, the SDK stops delivering all credentials tied to that login and requires fresh device authorization.

The private cache is bound to the instance, human client, token endpoint, device authorization endpoint and requested human scope. The SDK can migrate an existing private cache with matching metadata. Legacy unbound caches require fresh authorization. On macOS and Linux, disk persistence requires a directory and regular file restricted to the current user, typically 0700 and 0600. Use `CLOUD_IDAAS_HUMAN_CREDENTIAL_CACHE_PATH` for a private location outside the repository. With unsafe or unsupported storage, the SDK keeps the session in memory. Use a separate cache per SDK and user.

Keep tokens, assertions, STS credentials and third-party response bodies out of logs. The default prompt uses interactive stdout. To authorize with redirected stdout, set `factory.GetInstance().WithUserCodeHandler(...)` before initialization. A login that needs authorization and has no prompt handler returns `DeviceAuthorizationInteractionRequired`. GUI callbacks should schedule display on their UI thread and return promptly. The device deadline also bounds the SDK's wait for the callback.

If your application already supplies the human OIDC assertion, set `WithOidcTokenProvider` before initializing the factory. The factory uses that source for the application exchange without starting a device login.

The historical `id-token-bearer` assertion type still carries the human Access Token. A failed target exchange, HTTP 401/403 or `AUTH_DENIED` alone does not invalidate a login. Explicit denial for an application blocks its old tokens. Revocation of one scope blocks only that scope for that application. Other grants and the login remain available without a new device prompt.

Throttling, timeouts and failover preserve both layers of valid credentials. Both policies can serve valid tokens after a failed prefetch. From `stale` onward only `LENIENT` can fall back on failure or during cooldown. Neither mode returns expired or revoked tokens. See [refresh timing](../README.md#startup-and-refresh).

## Setup

The example module requires Go 1.25 or later and uses the current Core checkout and a versioned Alibaba Cloud Akless adapter.

Copy [the configuration example](../examples/human-federation/human-federation.example.json) outside the repository and replace the placeholder instance, clients, endpoints, federation name and scope with the values granted by your administrator. Set `CLOUD_IDAAS_CONFIG_PATH` to that external file.

Set `ALIBABA_CLOUD_ROLE_ARN` to the permitted role and `ALIBABA_CLOUD_STS_ENDPOINT` to your regional STS hostname (without a scheme). Run [the example](../examples/human-federation/main.go):

```sh
cd examples/human-federation
go run .
```

The example uses one STS credential snapshot for `GetCallerIdentity` and checks the resulting assumed-role ARN against the configured role. The final status message omits credentials. For repeated cloud calls, use the Akless adapter's dynamic credential interface.

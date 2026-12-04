# Security Policy

## Reporting a vulnerability

Report privately through [GitHub Security Advisories](https://github.com/cloud-idaas/idaas-go-core-sdk/security/advisories/new).
Do not open a public issue.

Include the affected release or `http.GetSdkVersion()`, impact, reproduction steps and suggested remediation.
Use synthetic data; never send real client secrets, private keys or tokens.

We acknowledge reports within **48 hours**, provide triage updates and coordinate disclosure.
A CVE and patched release are normally published once a fix is widely available.

## Scope and supported versions

The `v0.x` Beta line receives security fixes. Pin release tags and upgrade deliberately;
there is no LTS line yet.

This policy covers the main SDK and `samples`. The unpublished, copy-in
[slog adapter](logger/adapters/slog/README.md) is outside this policy.
Report IDaaS service or other Alibaba Cloud product vulnerabilities through the
[Alibaba Cloud security channel](https://www.alibabacloud.com/trust-center).

## Integration requirements

- Keep HTTPS and certificate verification enabled in production.
- The default HTTP client rejects cross-origin redirects and URL userinfo; at most four same-origin redirects are followed.
- Device-flow structured logs omit verification URIs and user codes. The default prompt displays them on
  interactive stdout. With redirected stdout, configure a user-code handler before initialization to support
  device authorization. The user opens the verification page in a browser.
- HUMAN cache files use private directories. Protect credential files and avoid shared cache paths.
- `OpenBrowser` accepts only HTTP and HTTPS URLs.
- Raw error diagnostics, unwrapped causes, token getters and JSON serialization may expose credentials.
  Handle them under the application's logging policy; see [error diagnostics](docs/core-parity-migration.md#error-diagnostics).

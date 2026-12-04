# Contributing

## Toolchains

| Task | Version |
| --- | --- |
| Development, race tests and release artifacts | Go 1.27.4 |
| SDK compatibility | Go 1.18 |
| Standard samples / slog adapter minimum | Go 1.21 |
| Human federation example minimum | Go 1.25 |
| Lint | Go 1.22.x and golangci-lint v1.62.0 |
| Source vulnerability analysis | Go 1.26.11 and govulncheck v1.10.0 |

[CI](.github/workflows/ci.yml) defines the current tool versions and coverage threshold.

## Local checks

```sh
git clone https://github.com/cloud-idaas/idaas-go-core-sdk.git
cd idaas-go-core-sdk
go build ./...
go vet ./...
go test -race ./...
go run ./scripts/sdk-check comments
bash scripts/test-integration-output.sh
(cd samples && go build ./...)
(cd examples/human-federation && go build ./...)
(cd logger/adapters/slog && go test ./...)
```

Run `golangci-lint run` with Go 1.22.x. Format Go changes with `gofmt`.
Real-service tests require separate setup; see [integration tests](integration/README.md).

## Vulnerability checks

Scan the SDK and example modules, then scan an artifact built with the release toolchain:

```sh
GOTOOLCHAIN=go1.26.11 go install golang.org/x/vuln/cmd/govulncheck@v1.10.0
GOTOOLCHAIN=go1.26.11 govulncheck ./...
GOTOOLCHAIN=go1.26.11 govulncheck -C samples ./...
GOTOOLCHAIN=go1.26.11 govulncheck -C examples/human-federation ./...
GOTOOLCHAIN=go1.27.4 go install golang.org/x/vuln/cmd/govulncheck@v1.10.0
mkdir -p build
GOTOOLCHAIN=go1.27.4 go build -C samples -o ../build/vuln-obtain-token ./obtain-token
govulncheck -mode=binary build/vuln-obtain-token
```

## Pull requests

1. Branch from `main` and describe the problem, behavior change and compatibility impact.
2. Add focused tests for changed behavior, including failure paths and concurrency where relevant.
3. Run the checks above. Use mocks for ordinary tests; keep credentials and local configuration outside Git.
4. Use a descriptive commit message and reference public issues when applicable.

Review covers correctness, credential protection, cancellation/concurrency, error handling and API compatibility.
Contributions are licensed under [Apache 2.0](LICENSE).

Report vulnerabilities privately through [GitHub Security Advisories](https://github.com/cloud-idaas/idaas-go-core-sdk/security/advisories/new).
Maintainers publish versions using [RELEASE.md](RELEASE.md).

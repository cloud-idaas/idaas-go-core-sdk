# Release procedure

## Prepare

- Select a version and reviewed commit from the **public repository's `main`**.
  Keep private history and local configuration out of the public checkout.
- Update READMEs, [migration notes](docs/core-parity-migration.md) and CHANGELOG;
  review licenses and secret-scan results.
- Pass [CI](.github/workflows/ci.yml) and [contributor checks](CONTRIBUTING.md),
  including SDK, samples and release binaries. Run applicable real-service acceptance separately.

## Publish

In the reviewed public checkout, replace both placeholders:

```sh
version='<release-version>'
revision='<reviewed-public-commit-sha>'
(
  set -e
  git fetch origin main --tags
  if ! git merge-base --is-ancestor "$revision" origin/main; then
    printf '%s\n' 'The release revision must belong to public main.' >&2
    exit 1
  fi
  git tag -a "$version" "$revision" -m "$version"
  git -c push.followTags=false push https://github.com/cloud-idaas/idaas-go-core-sdk.git "refs/tags/$version:refs/tags/$version"
)
```

Do not replace existing tags. The [release workflow](.github/workflows/release.yml)
validates the tagged source and creates a GitHub Release with version-stamped examples.
Confirm all jobs, prerelease status and attachments; a tag alone is not release success.

## Verify the published module

Use a fresh consumer/cache with no workspace or local replacement:

```sh
(
  set -e
  consumer_dir=$(mktemp -d)
  cd "$consumer_dir"
  export GOWORK=off GOMODCACHE="$consumer_dir/modcache"
  export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
  export GOPRIVATE= GONOPROXY= GONOSUMDB=
  go mod init example.com/core-release-check
  go get "github.com/cloud-idaas/idaas-go-core-sdk@$version"
  printf 'package main\nimport _ "github.com/cloud-idaas/idaas-go-core-sdk/factory"\nfunc main() {}\n' > main.go
  go mod tidy
  go mod verify
  go build ./...
  go list -m github.com/cloud-idaas/idaas-go-core-sdk
)
```

Confirm the selected version and absence of `replace`. This verifies download and compilation,
not live authentication. Publish matching plugins/downstream SDKs only after the required Core
version is publicly downloadable, checksums are resolved from it and independent checks pass.

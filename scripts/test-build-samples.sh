#!/usr/bin/env bash
# Exercise sample discovery, build arguments and output ownership in a fixture.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FIXTURE="$(mktemp -d)"
trap 'rm -rf "${FIXTURE}"' EXIT
mkdir -p "${FIXTURE}/repo/scripts" "${FIXTURE}/bin" "${FIXTURE}/output dir/notes"
cp "${SCRIPT_DIR}/build-samples.sh" "${FIXTURE}/repo/scripts/"
for sample in obtain-token device-code refresh-token token-exchange; do
    mkdir -p "${FIXTURE}/repo/samples/${sample}"
    printf 'package main\nfunc main() {}\n' > "${FIXTURE}/repo/samples/${sample}/main.go"
done
printf 'module example.test/samples\n' > "${FIXTURE}/repo/samples/go.mod"
cat > "${FIXTURE}/bin/go" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
[[ -f go.mod && "$PWD" == "${FIXTURE_REPO}/samples" ]] || exit 2
[[ "${FAIL_BUILD:-0}" != 1 ]] || exit 1
output=""
while [[ "$#" -gt 0 ]]; do
    if [[ "$1" == -o ]]; then output="$2"; shift; fi
    shift
done
[[ -n "$output" ]] || exit 2
printf '%s/%s\n' "$GOOS" "$GOARCH" > "$output"
MOCK
chmod +x "${FIXTURE}/bin/go"
export PATH="${FIXTURE}/bin:${PATH}"
export FIXTURE_REPO="${FIXTURE}/repo"
BUILD="${FIXTURE_REPO}/scripts/build-samples.sh"
OUTPUT="${FIXTURE}/output dir"
printf 'keep\n' > "${OUTPUT}/unrelated.txt"
printf 'keep\n' > "${OUTPUT}/notes/keep.txt"

assert_preserved() {
    [[ "$(cat "${OUTPUT}/unrelated.txt")" == keep ]]
    [[ "$(cat "${OUTPUT}/notes/keep.txt")" == keep ]]
}
expect_failure() {
    if bash "$BUILD" "$@" > "${FIXTURE}/failure.log" 2>&1; then
        printf 'Expected failure: %s\n' "$*" >&2
        exit 1
    fi
    assert_preserved
}

listing="$(bash "$BUILD" -l)"
for sample in obtain-token device-code refresh-token token-exchange; do
    printf '%s\n' "$listing" | grep -Fxq "$sample"
done
bash "$BUILD" -h > /dev/null
bash "$BUILD" -s obtain_token_sample -p linux/amd64,windows/amd64 -o "$OUTPUT"
[[ "$(cat "${OUTPUT}/obtain-token-linux-amd64")" == linux/amd64 ]]
[[ "$(cat "${OUTPUT}/obtain-token-windows-amd64.exe")" == windows/amd64 ]]
assert_preserved
bash "$BUILD" -p linux/amd64 -o "$OUTPUT"
for sample in obtain-token device-code refresh-token token-exchange; do
    [[ -f "${OUTPUT}/${sample}-linux-amd64" ]]
done
assert_preserved
FAIL_BUILD=1 expect_failure -s obtain-token -p linux/amd64 -o "$OUTPUT"
[[ "$(cat "${OUTPUT}/obtain-token-linux-amd64")" == linux/amd64 ]]
for platform in invalid ../amd64 linux/../amd64 linux/amd64, linux/amd64,,windows/amd64; do
    expect_failure -p "$platform" -o "${FIXTURE}/must-not-create"
    [[ ! -e "${FIXTURE}/must-not-create" ]]
done
expect_failure -s nonexistent -o "$OUTPUT"
expect_failure -s token -o "$OUTPUT"
expect_failure -z
expect_failure -o
expect_failure -o ""
expect_failure unexpected
mv "${FIXTURE_REPO}/samples" "${FIXTURE_REPO}/saved-samples"
mkdir "${FIXTURE_REPO}/samples"
expect_failure -o "$OUTPUT"
printf 'Sample build script checks passed.\n'

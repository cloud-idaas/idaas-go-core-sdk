#!/usr/bin/env bash
# Verify that the integration runner never copies test diagnostics to its output.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
FIXTURE="$(mktemp -d)"
trap 'rm -rf "${FIXTURE}"' EXIT
mkdir -p "${FIXTURE}/repo/scripts" "${FIXTURE}/bin" "${FIXTURE}/logs"
cp "${SCRIPT_DIR}/run-integration-on-ecs.sh" "${FIXTURE}/repo/scripts/"
cd "${REPO_ROOT}"
go build -o "${FIXTURE}/sdk-check" ./scripts/sdk-check
export SDK_CHECK_BINARY="${FIXTURE}/sdk-check"
export REAL_TEE="$(command -v tee)"
cat > "${FIXTURE}/bin/go" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
    version) echo 'go version synthetic' ;;
    run)
        [[ "$2" == ./scripts/sdk-check && "$3" == test-summary ]]
        exec "$SDK_CHECK_BINARY" test-summary
        ;;
    test)
        if [[ "${@: -1}" == ./scripts/sdk-check ]]; then
            [[ "$MODE" != build-fail ]] || exit 2
            exit 0
        fi
        json=false
        for arg in "$@"; do [[ "$arg" != -json ]] || json=true; done
        diagnostic='client_secret=short17 opaque_with-separators eyJhbGciOiJSUzI1NiJ9.payload.signature'
        if [[ "$json" != true ]]; then
            printf '%s\n--- PASS: TestSafe (0.01s)\nok\n' "$diagnostic"
            exit 0
        fi
        if [[ "$MODE" == malformed || "$MODE" == tool-fail ]]; then
            printf '%s\n' "$diagnostic" >&2
            [[ "$MODE" != tool-fail ]] || exit 7
        fi
        if [[ "$MODE" == download ]]; then
            printf 'go: downloading %s\n' "$diagnostic" >&2
        fi
        printf '{"Action":"output","Output":"%s\\n--- PASS: TestForged"}\n' "$diagnostic"
        if [[ "$MODE" == mixed ]]; then
            printf '%s\n' '{"Action":"skip","Test":"TestParent/missing"}' '{"Action":"pass","Test":"TestParent"}'
        fi
        if [[ "$MODE" != empty ]]; then
            result=pass
            [[ "$MODE" != skip ]] || result=skip
            [[ "$MODE" != fail ]] || result=fail
            printf '{"Action":"%s","Test":"TestSafe","Elapsed":0.01}\n' "$result"
        fi
        printf '%s\n' '{"Action":"pass","Package":"example.com/fixture"}'
        [[ "$MODE" != fail ]] || exit 7
        ;;
    *) exit 2 ;;
esac
MOCK
chmod +x "${FIXTURE}/bin/go"
cat > "${FIXTURE}/bin/tee" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$MODE" == write-fail ]]; then
    cat > /dev/null
    exit 9
fi
exec "$REAL_TEE" "$@"
MOCK
chmod +x "${FIXTURE}/bin/tee"
export PATH="${FIXTURE}/bin:${PATH}"
export TMPDIR="${FIXTURE}/logs"
export IDAAS_CLIENT_SECRET=synthetic

for mode in pass fail skip mixed download malformed empty tool-fail write-fail build-fail; do
    export MODE="$mode"
    mkdir "${FIXTURE}/logs/${mode}"
    export TMPDIR="${FIXTURE}/logs/${mode}"
    set +e
    bash "${FIXTURE}/repo/scripts/run-integration-on-ecs.sh" -m client_secret_post > "${FIXTURE}/${mode}.log" 2>&1
    rc=$?
    set -e
    expected=0
    case "$mode" in
        fail|malformed|empty|tool-fail|write-fail) expected=1 ;;
        build-fail) expected=2 ;;
    esac
    [[ "$rc" == "$expected" ]] || { echo "Unexpected status for ${mode}: ${rc}" >&2; exit 1; }
    shopt -s nullglob
    logs=("${TMPDIR}"/idaas-integration-*)
    if [[ "$mode" == build-fail ]]; then
        [[ "${#logs[@]}" == 0 ]]
        continue
    fi
    [[ "${#logs[@]}" == 1 ]]
    for output in "${FIXTURE}/${mode}.log" "${logs[0]}"; do
        if grep -Eq 'short17|opaque_with-separators|eyJhbGci|TestForged' "$output"; then
            echo "Raw diagnostic reached ${mode} output" >&2
            exit 1
        fi
    done
    case "$mode" in
        pass) grep -q '全部通过（PASS 1，SKIP 0）' "${FIXTURE}/${mode}.log" ;;
        skip) grep -q '没有用例真正执行' "${FIXTURE}/${mode}.log" ;;
        mixed) grep -q '全部通过（PASS 1，SKIP 1）' "${FIXTURE}/${mode}.log" ;;
    esac
done
echo 'Integration output checks passed.'

#!/usr/bin/env bash
# Build the standalone programs in the samples module.
#
# Usage:
#   ./scripts/build-samples.sh
#   ./scripts/build-samples.sh -s obtain-token -p linux/amd64
#   ./scripts/build-samples.sh -p linux/amd64,darwin/arm64 -o /tmp/out
#   ./scripts/build-samples.sh -l
#
# Outputs: <sample>-<goos>-<goarch>[.exe]. Other output directory files are kept.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SAMPLES_DIR="${REPO_ROOT}/samples"
OUTPUT_DIR="${REPO_ROOT}/build"
PLATFORMS="linux/amd64,linux/arm64"
SAMPLE_FILTER=""
LIST_ONLY=false

usage() {
    sed -n '2,10p' "$0" | sed 's/^# *//'
}
fail() { printf '%s\n' "$*" >&2; exit 1; }

while getopts ":s:p:o:lh" opt; do
    case "${opt}" in
        s) SAMPLE_FILTER="${OPTARG}" ;;
        p) PLATFORMS="${OPTARG}" ;;
        o) OUTPUT_DIR="${OPTARG}" ;;
        l) LIST_ONLY=true ;;
        h) usage; exit 0 ;;
        \?) fail "Unknown option: -${OPTARG}" ;;
        :) fail "Option -${OPTARG} requires a value" ;;
    esac
done
shift "$((OPTIND - 1))"
[[ "$#" -eq 0 ]] || fail "Unexpected positional arguments"
[[ -d "${SAMPLES_DIR}" ]] || fail "Samples directory not found"

list_samples() {
    local main
    for main in "${SAMPLES_DIR}"/*/main.go; do
        [[ -f "${main}" ]] || continue
        basename "$(dirname "${main}")"
    done
}

if [[ "${LIST_ONLY}" == true ]]; then
    list_samples
    exit 0
fi

TARGET_SAMPLES=()
# Accept the original underscore names as aliases for the current packages.
SAMPLE_FILTER="${SAMPLE_FILTER%_sample}"
SAMPLE_FILTER="${SAMPLE_FILTER//_/-}"
while IFS= read -r sample; do
    if [[ -z "${SAMPLE_FILTER}" || "${sample}" == *"${SAMPLE_FILTER}"* ]]; then
        TARGET_SAMPLES+=("${sample}")
    fi
done < <(list_samples)
[[ "${#TARGET_SAMPLES[@]}" -gt 0 ]] || fail "No matching sample programs"
if [[ -n "${SAMPLE_FILTER}" && "${#TARGET_SAMPLES[@]}" -ne 1 ]]; then
    fail "Sample name is ambiguous; use -l to list programs"
fi
[[ -n "${PLATFORMS}" && "${PLATFORMS}" != ,* && "${PLATFORMS}" != *, && "${PLATFORMS}" != *,,* ]] || fail "Invalid platform list"
IFS=',' read -r -a PLATFORM_LIST <<< "${PLATFORMS}"
for platform in "${PLATFORM_LIST[@]}"; do
    [[ "${platform}" =~ ^[a-z0-9]+/[a-z0-9]+$ ]] || fail "Invalid platform: ${platform}"
done
[[ -n "${OUTPUT_DIR}" ]] || fail "Output directory must not be empty"
command -v go >/dev/null 2>&1 || fail "Go is required"
mkdir -p "${OUTPUT_DIR}"
OUTPUT_DIR="$(cd "${OUTPUT_DIR}" && pwd -P)"

SUCCESS_COUNT=0
FAIL_COUNT=0
for sample in "${TARGET_SAMPLES[@]}"; do
    for platform in "${PLATFORM_LIST[@]}"; do
        goos="${platform%/*}"
        goarch="${platform#*/}"
        ext=""
        [[ "${goos}" != windows ]] || ext=".exe"
        out="${OUTPUT_DIR}/${sample}-${goos}-${goarch}${ext}"
        printf 'Building %s for %s\n' "${sample}" "${platform}"
        if (cd "${SAMPLES_DIR}" && CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" \
            go build -trimpath -ldflags "-s -w" -o "${out}" "./${sample}"); then
            SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
            printf 'Built %s\n' "${out}"
        else
            FAIL_COUNT=$((FAIL_COUNT + 1))
        fi
    done
done
printf 'Build results: %s succeeded, %s failed\n' "${SUCCESS_COUNT}" "${FAIL_COUNT}"
[[ "${FAIL_COUNT}" -eq 0 ]]

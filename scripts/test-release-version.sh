#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

assert_accept() {
  actual=$(sh "$script_dir/release-version.sh" "$1")
  expected=$(printf 'version=%s\nprerelease=%s\n' "$1" "$2")
  if [ "$actual" != "$expected" ]; then
    printf 'unexpected release metadata for %s\n' "$1" >&2
    exit 1
  fi
}

assert_reject() {
  if actual=$(sh "$script_dir/release-version.sh" "$@" 2>/dev/null); then
    printf 'expected release tag rejection: %s\n' "$*" >&2
    exit 1
  fi
  if [ -n "$actual" ]; then
    echo 'rejected release tag emitted metadata' >&2
    exit 1
  fi
}

assert_accept v0.1.0 false
assert_accept v1.2.3 false
assert_accept v0.1.0-beta.2 true
assert_accept v1.2.3-rc.0 true
assert_accept v1.2.3-alpha-01 true

# Go module versions must not carry arbitrary SemVer build metadata.
assert_reject v0.1.0-beta.2+build
assert_reject v1.2.3+incompatible
assert_reject v1.2.3+dirty
assert_reject v2.0.0
assert_reject 1.2.3
assert_reject v01.2.3
assert_reject v1.02.3
assert_reject v1.2.03
assert_reject v1.2.3-01
assert_reject v1.2.3-rc.01
assert_reject v1.2.3-
assert_reject 'v1.2.3;echo unsafe'
assert_reject 'v1.2.3
version=other'
assert_reject
assert_reject v1.2.3 v1.2.4

echo 'release version checks passed'

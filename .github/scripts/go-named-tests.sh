#!/usr/bin/env bash
# Runs named Go tests of one package and fails if any of them did not run and pass.
# `go test -run` exits 0 when its pattern matches nothing, so a renamed or deleted test
# would otherwise leave a green job that checks nothing.
#
# Usage (from backend/): ../.github/scripts/go-named-tests.sh <package> <TestName>...
set -euo pipefail

pkg="$1"
shift
pattern="^($(IFS='|'; echo "$*"))\$"
out="$(mktemp)"
trap 'rm -f "$out"' EXIT

go test -count=1 -v -run "$pattern" "$pkg" | tee "$out"

missing=0
for name in "$@"; do
  if ! grep -q -- "^--- PASS: $name " "$out"; then
    echo "::error::$name did not run and pass in $pkg"
    missing=1
  fi
done
exit "$missing"

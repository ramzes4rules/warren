#!/usr/bin/env bash
# xssh-vulncheck.sh — looks up the upstream version of the fork in the Go
# vulnerability database.
#
# govulncheck cannot see that internal/xssh is golang.org/x/crypto/ssh (the
# code lives under our module path), so a plain `govulncheck ./...` misses
# x/crypto CVEs in the fork. This script scans a throwaway module that
# requires golang.org/x/crypto at the version in internal/xssh/UPSTREAM.
# Any finding in x/crypto means: run scripts/xssh-sync.sh <fixed version>.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
version="$(sed -n 's/^version: //p' "$ROOT/internal/xssh/UPSTREAM")"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cat > "$work/go.mod" <<MOD
module xsshvulncheck

go 1.27

require golang.org/x/crypto $version
MOD
cat > "$work/main.go" <<'SRC'
package main

import (
	_ "golang.org/x/crypto/ssh"
	_ "golang.org/x/crypto/ssh/agent"
	_ "golang.org/x/crypto/ssh/knownhosts"
)

func main() {}
SRC
(cd "$work" && GOFLAGS=-mod=mod go mod tidy >/dev/null 2>&1)

echo "checking golang.org/x/crypto@$version (upstream of internal/xssh)"
# -scan module: every known vulnerability of the module version, whether or not
# our code reaches it today. -format openvex is not needed: text is enough.
out="$(cd "$work" && go tool -modfile="$ROOT/tools/go.mod" govulncheck -scan module 2>&1)" || true
# Only x/crypto findings matter here; stdlib and other modules are covered
# by the regular `make vuln`.
if grep -q "Module: golang.org/x/crypto" <<<"$out"; then
  echo "$out" | sed -n '/Vulnerability #/,/^$/p' | grep -B1 -A4 "golang.org/x/crypto"
  echo "x/crypto@$version has known vulnerabilities: update the fork" >&2
  exit 1
fi
echo "no known vulnerabilities in golang.org/x/crypto@$version"

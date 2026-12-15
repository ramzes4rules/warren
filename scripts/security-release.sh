#!/usr/bin/env bash
# security-release.sh — the technical part of a security release for a fixed
# golang.org/x/crypto (SECURITY.md: a release within 72 hours of the
# advisory). Brings the fork and every module to VERSION and runs the checks
# a release needs, timing each step. Then: a security/ branch, review and
# green CI, a patch tag (release.yml drafts the signed release), a GitHub
# Security Advisory.
#
#   scripts/security-release.sh v0.62.0
#
# With the version already in use it is the SLA drill: every step runs and
# nothing changes. The interop step needs make interop-up.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

version="${1:?usage: $0 x/crypto-version}"
log=()
step() {
  local name="$1"; shift
  local t0=$SECONDS
  echo "== $name"
  "$@"
  log+=("$(printf '%-28s %4ds' "$name" $((SECONDS - t0)))")
}

fork() {
  scripts/xssh-sync.sh "$version"
  scripts/xssh-sync.sh --verify
}
modules() {
  go get "golang.org/x/crypto@$version" && go mod tidy
  for m in otel tuitest tools; do
    (cd "$m" && go get "golang.org/x/crypto@$version" && go mod tidy)
  done
}
interop() {
  if ! (cd testenv && ${ENGINE:-podman} compose -f compose.yaml ps -q 2>/dev/null | grep -q .); then
    echo "interop servers are not running: make interop-up" >&2
    return 1
  fi
  make interop interop-fips
}

start=$SECONDS
step "fork: x/crypto $version" fork
step "modules: go get, tidy" modules
step "vulnerabilities" make vuln
step "check (build, lint, tests)" make check
step "race" make race
step "fips" make fips
step "interop + interop-fips" interop
echo
printf '%s\n' "${log[@]}"
printf '%-28s %4ds\n' "total" $((SECONDS - start))

last="$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null || echo v0.0.0)"
IFS=. read -r maj min pat <<<"${last#v}"
cat <<NEXT

Next:
  git switch -c security/x-crypto-$version
  git commit -am "security: golang.org/x/crypto $version"
  # after review and green CI on the branch, merge, then:
  git tag -s v$maj.$min.$((pat + 1)) -m "security: golang.org/x/crypto $version" && git push origin v$maj.$min.$((pat + 1))
NEXT
if [[ -n "$(git status --porcelain -- go.mod go.sum internal/xssh)" ]]; then
  echo; echo "Changed files:"; git status --short -- go.mod go.sum '*/go.mod' '*/go.sum' internal/xssh | head -20
fi

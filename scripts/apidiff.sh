#!/usr/bin/env bash
# apidiff.sh — reports public API changes against the previous release tag.
# Before v1.0 the report is informational. From v1.0 (the previous tag is
# v1 or later) incompatible changes fail: the API is frozen within a major
# version. APIDIFF_STRICT=0/1 overrides.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# On a tagged commit (the release workflow) compare with the tag before.
rev=HEAD
if git describe --exact-match --tags --match 'v*' HEAD >/dev/null 2>&1; then
  rev=HEAD^
fi
base="$(git describe --tags --abbrev=0 --match 'v[0-9]*' "$rev" 2>/dev/null || true)"
if [[ -z "$base" ]]; then
  echo "apidiff: no release tag yet, nothing to compare"
  exit 0
fi
if [[ -z "${APIDIFF_STRICT:-}" ]]; then
  major="${base#v}"; major="${major%%.*}"
  APIDIFF_STRICT=$(( major >= 1 ? 1 : 0 ))
fi
echo "apidiff: against $base (strict: $APIDIFF_STRICT)"

work="$(mktemp -d)"
trap 'git worktree remove --force "$work/base" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
git worktree add --quiet --detach "$work/base" "$base"

mod="$(go list -m)"
incompatible=0
for pkg in $(go list ./ssh/...); do
  rel="${pkg#"$mod"}"
  if [[ ! -d "$work/base/${rel#/}" ]]; then
    echo "== $pkg: new package"
    continue
  fi
  (cd "$work/base" && go tool -modfile="$ROOT/tools/go.mod" apidiff -w "$work/old.export" "$pkg")
  go tool -modfile=tools/go.mod apidiff -w "$work/new.export" "$pkg"
  report="$(go tool -modfile=tools/go.mod apidiff "$work/old.export" "$work/new.export")"
  if [[ -n "$report" ]]; then
    echo "== $pkg"
    echo "$report"
    if go tool -modfile=tools/go.mod apidiff -incompatible "$work/old.export" "$work/new.export" | grep -q .; then
      incompatible=1
    fi
  fi
done

if (( incompatible )) && [[ "$APIDIFF_STRICT" == 1 ]]; then
  echo "apidiff: incompatible API changes since $base" >&2
  exit 1
fi

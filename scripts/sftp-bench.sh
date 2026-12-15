#!/usr/bin/env bash
# sftp-bench.sh — SFTP throughput of warren against OpenSSH's sftp client,
# on a shaped link to one interop server (internal/interop/bench_test.go).
#
# Usage (servers up: make interop-up):
#   scripts/sftp-bench.sh                     1 Gbit/s, 10 ms RTT, openssh10
#   RATE=1gbit DELAY=25ms scripts/sftp-bench.sh
#   RATE= DELAY= scripts/sftp-bench.sh        no shaping
#
# DEV is where the traffic enters the container: "lo" with rootless podman
# (pasta delivers forwarded ports through the container's loopback; both
# directions cross lo, so RTT is twice DELAY), "eth0" with docker (only
# replies leave through eth0: RTT is DELAY).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

engine="${ENGINE:-}"
if [[ -z "$engine" ]]; then
  if command -v podman >/dev/null 2>&1; then engine=podman; else engine=docker; fi
fi
target="${WARREN_BENCH_TARGET:-openssh10}"
rate="${RATE-1gbit}"
delay="${DELAY-5ms}"
dev="${DEV:-lo}"

id=$($engine ps -q --filter label=com.docker.compose.project=warren-interop \
                  --filter "label=com.docker.compose.service=$target" | head -1)
[[ -n "$id" ]] || { echo "$target is not running: make interop-up" >&2; exit 1; }

if [[ -n "$rate$delay" ]]; then
  netem="netem limit 100000"
  [[ -n "$delay" ]] && netem+=" delay $delay"
  [[ -n "$rate" ]] && netem+=" rate $rate"
  $engine exec --privileged "$id" tc qdisc replace dev "$dev" root $netem
  trap '$engine exec --privileged "$id" tc qdisc del dev "$dev" root 2>/dev/null || true' EXIT
  echo "shaping $target/$dev: $netem"
fi

WARREN_INTEROP=1 WARREN_BENCH=1 WARREN_BENCH_TARGET="$target" \
  go test -count=1 -v -run InteropSFTPBench ./internal/interop | grep -E 'bench_test|^(---|ok|FAIL)'

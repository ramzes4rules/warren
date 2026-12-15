#!/usr/bin/env bash
# up.sh — builds and starts the interop servers and waits until all are healthy.
# Works with podman (podman compose) and docker (docker compose).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

# ENGINE=docker|podman overrides auto-detection (GitHub runners have both).
engine="${ENGINE:-}"
if [[ -z "$engine" ]]; then
  if command -v podman >/dev/null 2>&1; then engine=podman; else engine=docker; fi
fi
# --force-recreate: podman-compose keeps old containers after an image rebuild.
$engine compose -f compose.yaml up -d --build --force-recreate

services=$($engine compose -f compose.yaml config --services)
deadline=$((SECONDS + 120))
for s in $services; do
  # compose labels are set by both docker compose and podman-compose.
  id=$($engine ps -aq --filter label=com.docker.compose.project=warren-interop \
                     --filter "label=com.docker.compose.service=$s" | head -1)
  [[ -n "$id" ]] || { echo "$s: no container" >&2; exit 1; }
  until [[ "$($engine inspect -f '{{.State.Health.Status}}' "$id")" == healthy ]]; do
    if (( SECONDS > deadline )); then
      echo "$s is not healthy after 120s:" >&2
      $engine logs --tail 30 "$id" >&2
      exit 1
    fi
    sleep 1
  done
  echo "$s: healthy"
done

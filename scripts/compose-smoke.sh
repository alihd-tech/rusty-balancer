#!/usr/bin/env bash
# Exercise the shipped image and Compose topology without touching existing projects.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export RUSTY_BALANCER_HOST_PORT=0
project="rusty-smoke-$$-$RANDOM"
service=rusty-balancer
compose=(docker compose --project-name "$project" --file "$root/deploy/compose.yaml")

cleanup() {
  local status=$?
  trap - EXIT
  if (( status != 0 )); then
    "${compose[@]}" ps --all || true
    "${compose[@]}" logs --no-color || true
  fi
  local cleanup_status=0
  "${compose[@]}" down --volumes --rmi local || cleanup_status=$?
  if (( status == 0 )); then status=$cleanup_status; fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_for_http() {
  local endpoint attempt
  for ((attempt=0; attempt<45; attempt++)); do
    if endpoint="$("${compose[@]}" port "$service" 8080 2>/dev/null)" &&
       [[ "$endpoint" =~ ^127\.0\.0\.1:[1-9][0-9]*$ ]] &&
       curl --fail --silent --max-time 2 --noproxy '*' "http://$endpoint/" |
         cmp -s - "$root/examples/public/index.html"; then
      return 0
    fi
    sleep 1
  done
  echo "Shipped Compose service did not serve its static fixture." >&2
  return 1
}

"${compose[@]}" config --quiet
"${compose[@]}" up --detach --build
wait_for_http

first="$("${compose[@]}" ps --quiet "$service")"
[[ -n "$first" ]]
[[ "$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$first")" == true ]]
"${compose[@]}" exec -T "$service" sh -ec '
  test "$(id -u)" -eq 10001
  test -f /app/state/runtime.json.lock
  printf "state survives recreation\n" > /app/state/compose-smoke
'

"${compose[@]}" up --detach --no-build --force-recreate
wait_for_http
second="$("${compose[@]}" ps --quiet "$service")"
[[ -n "$second" && "$first" != "$second" ]]
"${compose[@]}" exec -T "$service" sh -ec '
  test -f /app/state/runtime.json.lock
  test "$(cat /app/state/compose-smoke)" = "state survives recreation"
'
echo "Shipped Compose boot, HTTP fixture, and state-volume recreation passed."

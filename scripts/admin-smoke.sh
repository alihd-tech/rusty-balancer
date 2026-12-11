#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
pid=''
cleanup() {
  if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
umask 077
openssl rand -hex 32 > "$tmp/token"
token="$(cat "$tmp/token")"
cat > "$tmp/config.toml" <<EOF
listen = "127.0.0.1:18081"
[admin]
listen = "127.0.0.1:19090"
token_file = "$tmp/token"
[[routes]]
static_dir = "examples/public"
EOF
cargo build -p rusty-balancer
target/debug/rusty-balancer --config "$tmp/config.toml" validate
target/debug/rusty-balancer --config "$tmp/config.toml" serve >"$tmp/log" 2>&1 &
pid=$!
admin() { curl --noproxy '*' --max-time 5 -sS -H "Authorization: Bearer $token" "$@"; }
base=http://127.0.0.1:19090
for _ in $(seq 1 50); do
  if admin -f "$base/health/live" >"$tmp/live" 2>/dev/null; then break; fi
  kill -0 "$pid" || { cat "$tmp/log"; exit 1; }
  sleep 0.1
done
grep -q '"live":true' "$tmp/live"
[[ "$(curl --noproxy '*' --max-time 5 -s -o /dev/null -w '%{http_code}' "$base/metrics")" == 401 ]]
echo "checking management status contract"
admin -f "$base/v1/status" | grep -q '"revision":1'
admin -f "$base/v1/status" | grep -q '"host_runtime":'
echo "checking /v1/host-runtime"
admin -f "$base/v1/host-runtime" >"$tmp/host-runtime"
grep -q '"phase":"ready"' "$tmp/host-runtime"
echo "checking /health/host-runtime"
host_health_code="$(curl --noproxy '*' --max-time 5 -sS -o "$tmp/host-health" -w '%{http_code}' -H "Authorization: Bearer $token" "$base/health/host-runtime")"
echo "host-runtime health HTTP status: $host_health_code"
[[ "$host_health_code" == 200 ]]
grep -q '"phase":"ready"' "$tmp/host-health"
echo "host-runtime readiness check passed"
# Exercise the native operator CLI against the same authenticated loopback API.
echo "checking native operator status"
status_output="$(target/debug/rusty-balancer --config "$tmp/config.toml" status)"
printf '%s\n' "$status_output"
grep -q 'Configuration revision: 1' <<<"$status_output"
echo "checking native operator JSON status"
json_status="$(target/debug/rusty-balancer --config "$tmp/config.toml" --json status)"
printf '%s\n' "$json_status"
grep -q '"revision": 1' <<<"$json_status"
echo "checking native operator doctor"
doctor_output="$(target/debug/rusty-balancer --config "$tmp/config.toml" doctor)"
printf '%s\n' "$doctor_output"
grep -q 'Data-plane readiness: ready' <<<"$doctor_output"
grep -q 'Host-runtime readiness: ready' <<<"$doctor_output"
target/debug/rusty-balancer --config "$tmp/config.toml" routes list | grep -q 'destination=static'
target/debug/rusty-balancer --config "$tmp/config.toml" upstreams health | grep -q 'Upstream health'
target/debug/rusty-balancer --config "$tmp/config.toml" certificates list | grep -q 'TLS: disabled'
target/debug/rusty-balancer --config "$tmp/config.toml" metrics | grep -q 'rusty_balancer_requests_total'
target/debug/rusty-balancer --config "$tmp/config.toml" config validate | grep -q 'configuration is valid'
curl --noproxy '*' --max-time 5 -fsS http://127.0.0.1:18081/ | grep -q 'Rusty Balancer'
# The public listener must not expose the admin endpoint.
[[ "$(curl --noproxy '*' --max-time 5 -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18081/v1/status)" == 404 ]]
admin -f "$base/metrics" | grep -q 'rusty_balancer_requests_total'
if target/debug/rusty-balancer --config "$tmp/config.toml" --endpoint http://192.0.2.10:19090 status >"$tmp/rejected-endpoint" 2>&1; then
  echo 'operator CLI accepted a non-loopback management endpoint' >&2
  exit 1
fi
grep -q 'loopback-only' "$tmp/rejected-endpoint"
target/debug/rusty-balancer --config "$tmp/config.toml" config apply "$tmp/config.toml" | grep -q 'Configuration revision: 2'
if target/debug/rusty-balancer --config "$tmp/config.toml" config reload --expected-revision 1 >"$tmp/stale-revision" 2>&1; then
  echo 'operator CLI accepted a stale configuration revision' >&2
  exit 1
fi
target/debug/rusty-balancer --config "$tmp/config.toml" config reload | grep -q 'Configuration revision: 3'
[[ "$(admin -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{"expected_revision":2}' "$base/v1/config/reload")" == 409 ]]
target/debug/rusty-balancer --config "$tmp/config.toml" config rollback --expected-revision 3 | grep -q 'Configuration revision: 4'
target/debug/rusty-balancer --config "$tmp/config.toml" cache purge --expected-revision 4 | grep -q 'Entries removed: 0'
kill -TERM "$pid"
timeout 40s bash -c 'while ! grep -q "host runtime shutdown completed" "$1"; do sleep 0.1; done' _ "$tmp/log"
wait "$pid"
pid=''
grep -q 'host runtime entering graceful shutdown' "$tmp/log"
echo 'Management, operator CLI, and graceful shutdown smoke checks passed'

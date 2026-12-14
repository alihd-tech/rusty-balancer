#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if ! curl -V | grep -q HTTP3 && ! python3 -c 'import aioquic' >/dev/null 2>&1; then
  echo 'HTTP/3 smoke requires curl HTTP3 or the aioquic Python package' >&2
  exit 1
fi
tmp="$(mktemp -d)"
pid=''
backend_pid=''
cleanup() {
  if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  if [[ -n "$backend_pid" ]]; then kill "$backend_pid" 2>/dev/null || true; wait "$backend_pid" 2>/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout "$tmp/key.pem" -out "$tmp/cert.pem" >/dev/null 2>&1

# A deliberately slow upstream keeps one HTTP/3 request permit occupied while
# the client submits a second request on the same QUIC connection.
cat >"$tmp/backend.py" <<'PY'
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys
import time

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        time.sleep(0.2)
        body = b"slow upstream"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass

server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(sys.argv[1], "w", encoding="ascii") as port_file:
    port_file.write(str(server.server_port))
server.serve_forever()
PY
python3 "$tmp/backend.py" "$tmp/backend.port" >"$tmp/backend.log" 2>&1 &
backend_pid=$!
for _ in $(seq 1 50); do
  [[ -s "$tmp/backend.port" ]] && break
  kill -0 "$backend_pid" || { cat "$tmp/backend.log" >&2; exit 1; }
  sleep 0.1
done
[[ -s "$tmp/backend.port" ]] || { echo 'slow HTTP/3 test backend did not start' >&2; exit 1; }
backend_port="$(cat "$tmp/backend.port")"

cat >"$tmp/config.toml" <<EOF
listen = "127.0.0.1:18082"
[tls]
listen = "127.0.0.1:18444"
redirect_http = true
[[tls.certificates]]
domains = ["localhost"]
cert = "$tmp/cert.pem"
key = "$tmp/key.pem"
[http3]
listen = "127.0.0.1:18444"
max_connections = 16
max_requests = 1
max_body_bytes = 1048576
request_timeout_ms = 3000
[pools.slow]
[[pools.slow.endpoints]]
url = "http://127.0.0.1:$backend_port"
[[routes]]
host = "localhost"
path_prefix = "/slow"
pool = "slow"
[[routes]]
host = "localhost"
static_dir = "examples/public"
EOF
cargo build -p rusty-balancer
target/debug/rusty-balancer --config "$tmp/config.toml" serve >"$tmp/log" 2>&1 &
pid=$!
for _ in $(seq 1 12); do
  if python3 -c 'import aioquic' >/dev/null 2>&1; then
    if python3 scripts/http3-client-smoke.py --host localhost --port 18444 --ca-certs "$tmp/cert.pem" --overload >"$tmp/body" 2>"$tmp/client.err"; then break; fi
  elif curl -V | grep -q HTTP3; then
    if curl --noproxy '*' --http3-only --connect-timeout 1 --max-time 2 -fsS --cacert "$tmp/cert.pem" --resolve localhost:18444:127.0.0.1 -w '\n%{http_version}\n' https://localhost:18444/ >"$tmp/body"; then break; fi
  fi
  kill -0 "$pid" || { cat "$tmp/log" >&2; exit 1; }
  sleep 0.1
done
if ! grep -q 'Rusty Balancer' "$tmp/body" || [[ "$(tail -1 "$tmp/body")" != 3 ]]; then
  echo 'HTTP/3 smoke failed: captured client and server diagnostics:' >&2
  [[ ! -f "$tmp/client.err" ]] || cat "$tmp/client.err" >&2
  cat "$tmp/log" >&2
  exit 1
fi
if python3 -c 'import aioquic' >/dev/null 2>&1; then
  echo 'HTTP/3 smoke and persistent-connection overload recovery checks passed'
else
  echo 'HTTP/3 basic smoke passed; aioquic unavailable, overload recovery was not exercised'
fi

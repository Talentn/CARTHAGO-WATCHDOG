#!/usr/bin/env bash
# Load test of the gateway on this machine: builds the gateway and carthago-load, starts a
# gateway on a fresh PostgreSQL schema, signs in simulated clients over the real protocol,
# holds them, and prints what was measured. With --restart the gateway is stopped with
# SIGTERM under that load and started again, and every client signs in a second time.
#
# The clients and the gateway share this machine's CPUs, so the gateway gets less of the
# machine than it would get alone; the report names the machine. Every simulated client
# comes from 127.0.0.1, so the per-address handshake limit, which exists to stop one
# address from opening thousands of sessions, is raised for the run. docs/load-testing.md
# says how to read the numbers.
#
# Usage: tools/carthago-load.sh [--sessions N] [--ramp PER_SECOND] [--hold DURATION]
#                               [--hb-interval D] [--hb-timeout D] [--restart] [--json FILE]
#                               [--max-lost FRACTION] [--skip-build]
# Defaults: 2000 sessions, 200 sign-ins per second, held for 60s, heartbeats every 15s (the
# gateway's default). Uses ports 18760 (gateway) and 18762 (operations listener).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
sessions=2000 ramp=200 hold=60s hb_interval=15s hb_timeout=45s restart=0 json="" max_lost=0 build=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --sessions) sessions="$2"; shift 2 ;;
    --ramp) ramp="$2"; shift 2 ;;
    --hold) hold="$2"; shift 2 ;;
    --hb-interval) hb_interval="$2"; shift 2 ;;
    --hb-timeout) hb_timeout="$2"; shift 2 ;;
    --restart) restart=1; shift ;;
    --json) json="$2"; shift 2 ;;
    --max-lost) max_lost="$2"; shift 2 ;;
    --skip-build) build=0; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

run="$(mktemp -d -t carthago-load.XXXXXX)"
bin="${CARTHAGO_LOAD_BIN:-$run/bin}"
mkdir -p "$bin"
gw_port=18760
ops_port=18762
base_dsn="${CARTHAGO_DATABASE_URL:-postgres://carthago:carthago@127.0.0.1:5432/carthago?sslmode=disable}"
pg_schema="carthago_load_$$_$(date +%s)"
gw_pid=""
cleanup() {
  [[ -n "$gw_pid" ]] && kill "$gw_pid" 2>/dev/null || true
  if command -v psql >/dev/null; then
    psql "$base_dsn" -q -c "DROP SCHEMA IF EXISTS $pg_schema CASCADE" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
fail() { printf 'FAIL: %s\n' "$*"; echo "logs in $run"; exit 1; }

if command -v psql >/dev/null; then
  psql "$base_dsn" -q -v ON_ERROR_STOP=1 -c "CREATE SCHEMA $pg_schema" || fail "cannot create PostgreSQL schema $pg_schema (is PostgreSQL running?)"
  sep='?'; [[ "$base_dsn" == *\?* ]] && sep='&'
  export CARTHAGO_DATABASE_URL="${base_dsn}${sep}search_path=${pg_schema}"
else
  export CARTHAGO_DATABASE_URL="$base_dsn"
fi

if [[ $build == 1 || ! -x "$bin/carthago-gateway" || ! -x "$bin/carthago-load" ]]; then
  (cd "$root/backend" && go build -o "$bin/carthago-gateway" ./cmd/carthago-gateway && go build -o "$bin/carthago-load" ./cmd/carthago-load)
fi

# Each session is one socket on either side.
want_files=$((sessions * 2 + 1024))
if [[ "$(ulimit -n)" -lt "$want_files" ]]; then
  ulimit -n "$want_files" 2>/dev/null || fail "this shell allows $(ulimit -n) open files; $sessions sessions need about $want_files (raise ulimit -n)"
fi

start_gateway() {
  "$bin/carthago-gateway" -data "$run/data" -listen "127.0.0.1:$gw_port" -dashboard-listen "" -ops-listen "127.0.0.1:$ops_port" \
    -hb-interval "$hb_interval" -hb-timeout "$hb_timeout" -max-handshakes "$((sessions + 1024))" -max-handshakes-per-ip "$((sessions + 1024))" \
    >>"$run/gateway.log" 2>&1 &
  gw_pid=$!
  for _ in $(seq 200); do curl -sf "http://127.0.0.1:$ops_port/readyz" >/dev/null && return 0; sleep 0.05; done
  fail "the gateway did not become ready"
}

echo "machine: $(nproc) CPUs, $(awk '/MemTotal/ {printf "%.1f GiB", $2/1024/1024}' /proc/meminfo 2>/dev/null || echo '? GiB') memory, $(uname -sr), $(cd "$root/backend" && go version | awk '{print $3}')"
echo "gateway: PostgreSQL (schema $pg_schema), keys in $run/data, heartbeats every $hb_interval, deadline $hb_timeout"
start_gateway

args=(-gateway "ws://127.0.0.1:$gw_port" -keys "$run/data/public-keys.json" -sessions "$sessions" -ramp "$ramp" -hold "$hold"
  -ops "http://127.0.0.1:$ops_port" -gateway-pid "$gw_pid" -max-lost "$max_lost")
[[ -n "$json" ]] && args+=(-json "$json")
status=0
if [[ $restart == 1 ]]; then
  # carthago-load stops the gateway; this script is what starts the next process, as a
  # service manager would.
  "$bin/carthago-load" "${args[@]}" -restart &
  load_pid=$!
  first=$gw_pid
  while kill -0 "$first" 2>/dev/null && kill -0 "$load_pid" 2>/dev/null; do sleep 0.02; done
  if kill -0 "$load_pid" 2>/dev/null; then
    wait "$first" 2>/dev/null && echo "gateway: the first process exited cleanly" || fail "the first gateway process exited with an error"
    start_gateway
  fi
  wait "$load_pid" || status=$?
else
  "$bin/carthago-load" "${args[@]}" || status=$?
fi

if command -v psql >/dev/null; then
  pg_sz="$(psql "$CARTHAGO_DATABASE_URL" -Atc "SELECT pg_size_pretty(COALESCE(SUM(pg_total_relation_size(c.oid)),0)) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='$pg_schema'" 2>/dev/null || true)"
  [[ -n "$pg_sz" ]] && echo "database after the run: $pg_sz (PostgreSQL schema $pg_schema)"
fi
warns="$(grep -c 'level=WARN' "$run/gateway.log" || true)"
errors="$(grep -c 'level=ERROR' "$run/gateway.log" || true)"
echo "gateway log: $warns warnings, $errors errors ($run/gateway.log)"
if [[ "$warns" != 0 || "$errors" != 0 ]]; then
  grep -E 'level=(WARN|ERROR)' "$run/gateway.log" | sed -E 's/^time=[^ ]+ //; s/(session|remote|player|device)=[^ ]+//g' | sort | uniq -c | sort -rn | head -8
fi
kill "$gw_pid" 2>/dev/null && wait "$gw_pid" 2>/dev/null || true
gw_pid=""
exit "$status"

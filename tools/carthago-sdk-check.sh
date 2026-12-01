#!/usr/bin/env bash
# The native SDK check on Linux: the two release libraries as a studio gets them, the C and
# C++ examples built against them, and the examples run against a gateway on this machine.
#
#   1. builds carthago_sentinel and carthago_gameserver in release, without features, and
#      checks what they export: every function their headers declare, and no test-only
#      carthago_dev_* function (also in the Windows DLL when the x86_64-pc-windows-gnu
#      target and MinGW are installed);
#   2. compiles sdk/native/examples/client.c as C99 and gameserver.cpp as C++11 with
#      -Wall -Wextra -Werror -pedantic;
#   3. runs both against the gateway: the player is admitted on the client's token and the
#      match's telemetry is acknowledged;
#      and, when Mono is installed, the C# bindings of the Unity package do the same
#      (a session, an admission, a match) in one process;
#   4. stops the gateway: the client starts reconnecting, the server reports the channel
#      down and, past its grace period, refuses a new player as gateway_unreachable;
#   5. starts the gateway again: the client's session is restored with a new token, the
#      server admits the new session, and admission is open again;
#   6. freezes the client past the heartbeat timeout: the gateway ends the session, the
#      server is told to kick the player, and the client, told the same, does not reconnect.
#
# Linux has no scan jobs and no TPM, so this checks the SDK's session, reconnect and
# game-server paths at trust level 0. Scans and attestation need Windows.
#
# Needs: cargo, go, a C and a C++ compiler; mcs and mono for the C# step. Uses port 18770.
# Takes about 40 seconds.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
run="$(mktemp -d -t carthago-sdk.XXXXXX)"
port=18770
base_dsn="${CARTHAGO_DATABASE_URL:-postgres://carthago:carthago@127.0.0.1:5432/carthago?sslmode=disable}"
pg_schema="carthago_sdk_$$_$(date +%s)"
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill -CONT "$p" 2>/dev/null || true; kill "$p" 2>/dev/null || true; done
  if command -v psql >/dev/null; then
    psql "$base_dsn" -q -c "DROP SCHEMA IF EXISTS $pg_schema CASCADE" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
step() { printf '\n=== %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*"; echo "logs in $run"; exit 1; }

if command -v psql >/dev/null; then
  psql "$base_dsn" -q -v ON_ERROR_STOP=1 -c "CREATE SCHEMA $pg_schema" || fail "cannot create PostgreSQL schema $pg_schema (is PostgreSQL running?)"
  sep='?'; [[ "$base_dsn" == *\?* ]] && sep='&'
  export CARTHAGO_DATABASE_URL="${base_dsn}${sep}search_path=${pg_schema}"
else
  export CARTHAGO_DATABASE_URL="$base_dsn"
fi
# wait_for FILE PATTERN SECONDS [COUNT]: until FILE has COUNT lines matching PATTERN.
wait_for() {
  local n="${4:-1}"
  for _ in $(seq $(( $3 * 10 ))); do
    [[ -f "$1" ]] && (( $(grep -cE -- "$2" "$1" || true) >= n )) && return 0
    sleep 0.1
  done
  return 1
}

step "build the release libraries, the examples and the gateway"
(cd "$root/client" && cargo build -q --release -p carthago-sentinel -p carthago-gameserver)
lib="${CARGO_TARGET_DIR:-$root/client/target}/release"
inc="$root/sdk/native/include"
(cd "$root/backend" && go build -o "$run/carthago-gateway" ./cmd/carthago-gateway)
"${CC:-$(command -v gcc || command -v cc)}" -std=c99 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -pedantic -I"$inc" \
  "$root/sdk/native/examples/client.c" -L"$lib" -lcarthago_sentinel -o "$run/client"
"${CXX:-$(command -v g++ || command -v c++)}" -std=c++11 -Wall -Wextra -Werror -pedantic -I"$inc" \
  "$root/sdk/native/examples/gameserver.cpp" -L"$lib" -lcarthago_gameserver -pthread -o "$run/gameserver"
export LD_LIBRARY_PATH="$lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
echo "ok   built"

step "what the release libraries export"
declared() { # the functions a header declares outside its test-only block
  sed '/^#ifdef CARTHAGO_DEV_HOOKS/,/^#endif/d' "$1" | grep -oE '\bcarthago_[a-z_]+\(' | tr -d '(' | sort -u
}
check_exports() { # NAME HEADER, exported names on stdin
  local exported; exported="$(sort -u)"
  if grep -q '^carthago_dev_' <<<"$exported"; then fail "$1 exports a test-only function: $(grep '^carthago_dev_' <<<"$exported" | paste -sd' ')"; fi
  local missing; missing="$(comm -23 <(declared "$2") <(echo "$exported") | paste -sd' ')"
  [[ -z "$missing" ]] || fail "$1 does not export: $missing"
  local extra; extra="$(comm -13 <(declared "$2") <(grep '^carthago_' <<<"$exported") | paste -sd' ')"
  [[ -z "$extra" ]] || fail "$1 exports functions its header does not declare: $extra"
  echo "ok   $1: $(grep -c '^carthago_' <<<"$exported") functions, as declared, none test-only"
}
nm -D --defined-only "$lib/libcarthago_sentinel.so" | awk '$2=="T"{print $3}' | check_exports libcarthago_sentinel.so "$inc/carthago_sentinel.h"
nm -D --defined-only "$lib/libcarthago_gameserver.so" | awk '$2=="T"{print $3}' | check_exports libcarthago_gameserver.so "$inc/carthago_gameserver.h"
if rustup target list --installed 2>/dev/null | grep -q x86_64-pc-windows-gnu && command -v x86_64-w64-mingw32-objdump >/dev/null; then
  (cd "$root/client" && cargo build -q --release -p carthago-sentinel -p carthago-gameserver --target x86_64-pc-windows-gnu)
  win="${CARGO_TARGET_DIR:-$root/client/target}/x86_64-pc-windows-gnu/release"
  dll_exports() { x86_64-w64-mingw32-objdump -p "$1" | sed -n '/^\[Ordinal\/Name Pointer\] Table/,/^$/p' | awk '/\[ *[0-9]+\]/{print $NF}'; }
  dll_exports "$win/carthago_sentinel.dll" | check_exports carthago_sentinel.dll "$inc/carthago_sentinel.h"
  dll_exports "$win/carthago_gameserver.dll" | check_exports carthago_gameserver.dll "$inc/carthago_gameserver.h"
else
  echo "skip the Windows DLLs: no x86_64-pc-windows-gnu target or no MinGW objdump"
fi

start_gateway() {
  "$run/carthago-gateway" -data "$run/data" -listen "127.0.0.1:$port" -hb-interval 1s -hb-timeout 4s >>"$run/gateway.log" 2>&1 &
  gateway=$!
  pids+=("$gateway")
  for _ in $(seq 100); do curl -sf "http://127.0.0.1:$port/healthz" >/dev/null && return 0; sleep 0.1; done
  fail "the gateway did not start"
}

step "a session, an admission and a match"
start_gateway
key="$(sed -n '/server_identity/,/}/s/.*"public_key": "\(.*\)".*/\1/p' "$run/data/public-keys.json")"
[[ -n "$key" ]] || fail "no identity key in public-keys.json"
"$run/gameserver" --keys "$run/data/public-keys.json" --token-file "$run/token" --ticket-out "$run/ticket" --player sdk-check-player \
  --gateway "ws://127.0.0.1:$port/v1/gs" --ingest "ws://127.0.0.1:$port/v1/ingest" --secs 60 >"$run/server.log" 2>&1 &
server=$!; pids+=("$server")
"$run/client" --key "$key" --token-out "$run/token" --ticket-file "$run/ticket" --player sdk-check-player \
  --gateway "ws://127.0.0.1:$port/v1/client" --secs 60 >"$run/client.log" 2>&1 &
client=$!; pids+=("$client")
wait_for "$run/client.log" '^SESSION 1 trust=0' 20 || fail "the client got no session (client.log)"
wait_for "$run/server.log" '^ADMIT session=[0-9a-f]{32} trust=0' 10 || fail "the server did not admit the player (server.log)"
first="$(sed -n 's/^ADMIT session=\([0-9a-f]*\).*/\1/p' "$run/server.log" | head -1)"
echo "ok   session $first admitted on the client's token"

step "the C# bindings of the Unity package, under Mono"
if command -v mcs >/dev/null && command -v mono >/dev/null; then
  unity="$root/sdk/unity/com.carthago.watchdog/Runtime"
  mcs -langversion:7 -warnaserror -out:"$run/BindingsTest.exe" "$unity/CarthagoNative.cs" "$unity/CarthagoClient.cs" \
    "$unity/CarthagoGameServer.cs" "$root/sdk/unity/tests/BindingsTest.cs"
  # The component itself needs UnityEngine: it is only type-checked, against stubs.
  mcs -langversion:7 -warnaserror -target:library -d:UNITY_5_3_OR_NEWER -out:"$run/unity-typecheck.dll" "$unity"/*.cs "$root/sdk/unity/tests/UnityStubs.cs"
  mono "$run/BindingsTest.exe" "$key" "$run/data/public-keys.json" "127.0.0.1:$port" | tee "$run/bindings.log"
  grep -q '^BINDINGS PASS' "$run/bindings.log" || fail "the C# bindings test did not pass"
else
  echo "skip: mcs or mono is not installed"
fi

step "the gateway goes away"
kill "$gateway"; wait "$gateway" 2>/dev/null || true
wait_for "$run/client.log" '^RECONNECTING attempt=1' 15 || fail "the client did not start reconnecting"
wait_for "$run/server.log" '^LINK DOWN' 15 || fail "the server did not report the channel down"
echo "ok   the client is reconnecting and the server reports the channel down"
# A second server that refuses new players once the gateway has been away for 500 ms. Its
# player arrives 2 s after it started without ever reaching the gateway.
"$run/gameserver" --keys "$run/data/public-keys.json" --token-file "$run/token2" --player sdk-check-player \
  --gateway "ws://127.0.0.1:$port/v1/gs" --ingest "ws://127.0.0.1:$port/v1/ingest" --fail-closed-after-ms 500 --secs 40 >"$run/server2.log" 2>&1 &
pids+=($!)
sleep 2
cp "$run/token" "$run/token2"
wait_for "$run/server2.log" '^REJECT gateway_unreachable' 10 || fail "a fail-closed server admitted a player while the gateway was unreachable (server2.log)"
grep -q '^ADMIT' "$run/server2.log" && fail "a fail-closed server admitted a player while the gateway was unreachable"
echo "ok   a fail-closed server refuses a new player: gateway_unreachable"

step "the gateway comes back"
start_gateway
wait_for "$run/client.log" '^SESSION 2 trust=0' 40 || fail "the client's session was not restored (client.log)"
wait_for "$run/client.log" '^RESTORED' 5 || fail "no RESTORED event"
wait_for "$run/server.log" '^ADMIT session=' 15 2 || fail "the server did not admit the restored session (server.log)"
second="$(sed -n 's/^ADMIT session=\([0-9a-f]*\).*/\1/p' "$run/server.log" | sed -n 2p)"
[[ -n "$second" && "$second" != "$first" ]] || fail "the restored session is not a new one"
wait_for "$run/server.log" '^LINK UP' 15 2 || fail "the server's channel did not come back"
wait_for "$run/server2.log" '^ADMIT session=' 15 || fail "the fail-closed server did not admit once the gateway was back (server2.log)"
echo "ok   session $second replaced it; admission is open again"

step "the gateway ends the session"
kill -STOP "$client"
wait_for "$run/server.log" "^KICK session=$second player=sdk-check-player reason=" 20 || fail "the server was not told to kick (server.log)"
grep "^KICK session=$second" "$run/server.log" | head -1
kill -CONT "$client"
code=0; wait "$client" || code=$?
grep -q '^KICKED heartbeat_timeout' "$run/client.log" || fail "the client was not told it was kicked (client.log)"
[[ $code == 10 ]] || fail "the kicked client exited $code, not 10"
(( $(grep -c '^SESSION ' "$run/client.log") == 2 )) || fail "the kicked client opened another session"
echo "ok   the server was told to kick; the client was told too and did not reconnect"

step "the match's telemetry"
kill "$server" 2>/dev/null || true
if grep -q '^BATCH ' "$run/server.log"; then fail "a telemetry batch was refused: $(grep '^BATCH ' "$run/server.log" | head -1)"; fi
echo "ok   no batch was refused"
echo
echo "RESULT: PASS"

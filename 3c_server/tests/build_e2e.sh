#!/usr/bin/env bash
# build_e2e.sh — 在 Linux 上验证「一键构建」全链路（服务端 → gcc → ELF 产物）
# 用法: bash tests/build_e2e.sh
set -euo pipefail
cd "$(dirname "$0")/.."

PORT=18111
TOKEN="${TOKEN:-e2e-token-16}"
SALT="${SALT:-e2e-salt-16}"
CFG="$(mktemp)"
LOG="$(mktemp)"

cleanup() {
  [ -n "${pid:-}" ] && kill "$pid" 2>/dev/null || true
  rm -f "$CFG" "$LOG" /tmp/e2e_beacon
}
trap cleanup EXIT

python3 3c_server.py --host 127.0.0.1 --port "$PORT" \
  --token "$TOKEN" --sni 127.0.0.1 --salt "$SALT" \
  --no-web --config "$CFG" >"$LOG" 2>&1 &
pid=$!

for _ in $(seq 1 50); do
  curl -sf "http://127.0.0.1:$PORT/api/status" >/dev/null 2>&1 && break
  sleep 0.2
done
curl -sf "http://127.0.0.1:$PORT/api/status" >/dev/null || { echo "server failed"; cat "$LOG"; exit 1; }

BODY='{"params":{"front_host":"127.0.0.1","sni_host":"127.0.0.1","c2_port":'"$PORT"',"tls":false}}'
ID=$(curl -sf -X POST -H 'Content-Type: application/json' -d "$BODY" \
  "http://127.0.0.1:$PORT/api/build" | python3 -c 'import sys,json;print(json.load(sys.stdin)["job"]["id"])')
echo "job=$ID"

ST=""
for _ in $(seq 1 120); do
  ST=$(curl -sf "http://127.0.0.1:$PORT/api/build/$ID" | python3 -c 'import sys,json;print(json.load(sys.stdin)["job"]["status"])')
  case "$ST" in
    ok) break ;;
    failed|timeout|canceled) curl -s "http://127.0.0.1:$PORT/api/build/$ID"; echo; exit 1 ;;
  esac
  sleep 0.5
done

curl -sf -o /tmp/e2e_beacon "http://127.0.0.1:$PORT/api/build/$ID/artifact"
echo "status=$ST"
file /tmp/e2e_beacon
ls -l /tmp/e2e_beacon
echo -n "salt embedded: "; strings /tmp/e2e_beacon | grep -c "$SALT" || true
echo "BUILD E2E OK"

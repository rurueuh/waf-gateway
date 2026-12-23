#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

BACKEND_ADDR="${BACKEND_ADDR:-127.0.0.1:9000}"
WAF_ADDR="${WAF_ADDR:-127.0.0.1:8080}"

echo "building release binaries..."
cargo build --release -p waf-gateway -p waf-gateway-testbed

TARGET_DIR="${CARGO_TARGET_DIR:-target}"
WAF_BIN="$TARGET_DIR/release/waf-gateway"
TB_BIN="$TARGET_DIR/release/waf-gateway-testbed"

cleanup() {
    [ -n "${BACKEND_PID:-}" ] && kill "$BACKEND_PID" 2>/dev/null || true
    [ -n "${PROXY_PID:-}" ] && kill "$PROXY_PID" 2>/dev/null || true
}
trap cleanup EXIT

echo "starting vulnerable backend on $BACKEND_ADDR"
"$TB_BIN" backend --listen "$BACKEND_ADDR" >/tmp/waf-gateway-testbed.log 2>&1 &
BACKEND_PID=$!

echo "starting WAF proxy on $WAF_ADDR -> http://$BACKEND_ADDR"
RUST_LOG=info "$WAF_BIN" serve --listen "$WAF_ADDR" --upstream "http://$BACKEND_ADDR" \
    >/tmp/waf-gateway.log 2>&1 &
PROXY_PID=$!

for _ in $(seq 1 50); do
    if curl -s -o /dev/null "http://$WAF_ADDR/" 2>/dev/null; then break; fi
    sleep 0.1
done

echo "=== RED TEAM: attacks (direct vs WAF) ==="
"$TB_BIN" attack --direct "http://$BACKEND_ADDR" --waf "http://$WAF_ADDR" --verbose

echo "=== RED TEAM: SQLi volume suite (~1000 payloads, direct vs WAF) ==="
"$TB_BIN" sqli --direct "http://$BACKEND_ADDR" --waf "http://$WAF_ADDR"

echo "=== WHITE TEAM: benign traffic, false-positive check ==="
"$TB_BIN" client --waf "http://$WAF_ADDR"

echo "=== WHITE TEAM: benign volume suite (~1000 requests, false-positive check) ==="
"$TB_BIN" benign --waf "http://$WAF_ADDR"

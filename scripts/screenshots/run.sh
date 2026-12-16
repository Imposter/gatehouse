#!/usr/bin/env bash
# Renders docs/screenshot-*.png from a throwaway Gatehouse with the demo config, in light and
# dark. Needs Go, Node 22+ and Google Chrome (set CHROME to use another Chromium).
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'kill "${pid:-}" 2>/dev/null || true; rm -rf "$tmp"' EXIT
go build -o "$tmp/gatehouse" ./cmd/gatehouse
GATEHOUSE_DEMO_DATA="$tmp/data" "$tmp/gatehouse" serve --config scripts/screenshots/demo.yaml >"$tmp/server.log" 2>&1 &
pid=$!
for _ in $(seq 50); do curl -sf http://localhost:8099/healthz >/dev/null && break; sleep 0.2; done
mkdir -p "$tmp/out"
node scripts/screenshots/shoot.mjs http://localhost:8099 "$tmp/out"
cp "$tmp"/out/screenshot-login-*.png "$tmp"/out/screenshot-consent-*.png docs/
echo "wrote docs/screenshot-{login,consent}-{light,dark}.png"

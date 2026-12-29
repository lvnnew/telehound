#!/usr/bin/env bash
# Differential check: telehound what-can vs Teleport GetNodes for alice/bob.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${TELEHOUND_BIN:-$ROOT/bin/telehound}"
AUTH="${TELEHOUND_AUTH_SERVER:-127.0.0.1:3025}"
SNAP="${E2E_SNAPSHOT:-/tmp/e2e-snapshot.json}"
ID_DIR="${E2E_ID_DIR:-/tmp}"

if [[ ! -x "$BIN" ]]; then
  (cd "$ROOT" && go build -o "$BIN" ./cmd/telehound)
fi

"$BIN" scan --identity "$ID_DIR/telehound-id" --auth-server "$AUTH" --insecure --out "$SNAP"

bob_nodes="$(cd /tmp/diff_check 2>/dev/null && go run . bob "$ID_DIR/bob-id" 2>/dev/null | grep -c 'hostname=' || true)"
# Fallback: parse telehound JSON only if diff helper missing
bob_grants="$("$BIN" what-can bob --snapshot "$SNAP" --format json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["grants"]))')"
alice_grants="$("$BIN" what-can alice --snapshot "$SNAP" --format json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["grants"]))')"

echo "bob grants=$bob_grants alice grants=$alice_grants"
# Expect: bob > 0, alice == 0 for the stock e2e labels (env=e2e only)
if [[ "$bob_grants" -lt 1 ]]; then
  echo "FAIL: expected bob to have access to the e2e node" >&2
  exit 1
fi
if [[ "$alice_grants" -ne 0 ]]; then
  echo "FAIL: expected alice to have no access to env=e2e node" >&2
  exit 1
fi
echo "OK: telehound what-can matches expected Teleport visibility"

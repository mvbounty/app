#!/usr/bin/env bash
# Refresh the curated banks into ./data (gitignored).
#   - Bug Bank        : veriforgeai/veriforge (public) services/platform-go/bugbank/seed
#   - Security Bank   : veriforgeai/sec-bank (private) data/patterns.jsonl + stats
#   - Security index  : /root/sec-bank/data/index.json on the Siera Labs VPS (optional)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA="$ROOT/data"
TOKEN="${GITHUB_TOKEN:-}"
if [ -z "$TOKEN" ] && [ -f "$ROOT/../Github" ]; then
  TOKEN="$(tr -d '\n\r ' < "$ROOT/../Github")"
fi

mkdir -p "$DATA"

echo "==> Security Bank (veriforgeai/sec-bank, private)"
if [ -d "$DATA/sec-bank/.git" ]; then
  if [ -n "$TOKEN" ]; then
    git -C "$DATA/sec-bank" -c http.extraHeader="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$TOKEN" | base64 -w0)" \
      pull --ff-only --depth 1 >/dev/null 2>&1 || echo "    (skipped pull; local copy kept)"
  else
    git -C "$DATA/sec-bank" pull --ff-only --depth 1 >/dev/null 2>&1 || echo "    (skipped pull; no token)"
  fi
else
  if [ -n "$TOKEN" ]; then
    git clone --depth 1 "https://x-access-token:$TOKEN@github.com/veriforgeai/sec-bank.git" "$DATA/sec-bank" >/dev/null
    git -C "$DATA/sec-bank" remote set-url origin https://github.com/veriforgeai/sec-bank.git
  else
    git clone --depth 1 https://github.com/veriforgeai/sec-bank.git "$DATA/sec-bank" >/dev/null
  fi
fi

# data/index.json is gitignored upstream; pull it from the VPS when missing.
if [ ! -s "$DATA/sec-bank/data/index.json" ] && [ -f "$ROOT/../login-vps.sh" ]; then
  echo "==> security index (from VPS /root/sec-bank/data/index.json)"
  ( cd "$ROOT/.." && timeout 120 bash ./login-vps.sh 'cat /root/sec-bank/data/index.json' ) \
    > "$DATA/sec-bank/data/index.json" 2>/dev/null || {
      rm -f "$DATA/sec-bank/data/index.json"
      echo "    (could not pull index; search will embed on the fly)"
    }
fi

echo "==> Bug Bank (veriforgeai/veriforge, public sparse checkout)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
GIT_TERMINAL_PROMPT=0 git clone --depth 1 --filter=blob:none --sparse \
  https://github.com/veriforgeai/veriforge.git "$TMP/vf" >/dev/null 2>&1
git -C "$TMP/vf" sparse-checkout set services/platform-go/bugbank/seed contracts >/dev/null 2>&1
rm -rf "$DATA/bug-bank"
mkdir -p "$DATA/bug-bank"
cp "$TMP/vf/services/platform-go/bugbank/seed/"*.json "$DATA/bug-bank/"
cp "$TMP/vf/contracts/bug-bank-entry.schema.json" "$DATA/"

BUG_COUNT="$(ls "$DATA/bug-bank" | wc -l | tr -d ' ')"
SEC_COUNT="$(wc -l < "$DATA/sec-bank/data/patterns.jsonl" | tr -d ' ')"
echo "done: bug-bank=$BUG_COUNT files, sec-bank=$SEC_COUNT patterns"
rm -f "$DATA/.cache/bug-bank-vectors.json"

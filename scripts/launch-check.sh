#!/usr/bin/env bash
# Launches the built app briefly to make sure it starts without crashing, and takes a
# screenshot of its window (saved to build/screenshot.png) when the session allows it.
#
# Usage: scripts/launch-check.sh build/LocalEncrypt.app
set -euo pipefail
APP="${1:?usage: launch-check.sh path/to/LocalEncrypt.app}"
BIN="$APP/Contents/MacOS/LocalEncrypt"

export LOCALENCRYPT_CONFIG_DIR="$(mktemp -d)"
"$BIN" &
PID=$!
sleep 8
if ! kill -0 "$PID" 2>/dev/null; then
  wait "$PID" || true
  echo "✖ The app exited during startup." >&2
  exit 1
fi
screencapture -x "$(dirname "$APP")/screenshot.png" 2>/dev/null || true
kill "$PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || true
echo "✔ The app launched and kept running."

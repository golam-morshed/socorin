#!/usr/bin/env bash
# One command: build Socorin Dev, install it with a stable signature, reset the
# stale macOS permission entries (first run only), and launch it.
set -euo pipefail
cd "$(dirname "$0")/.."
npx tauri build -c src-tauri/tauri.dev.conf.json
./scripts/install-dev-app.sh
echo "Done. If Socorin Dev asks, grant Screen Recording + Microphone (needed once), then relaunch."

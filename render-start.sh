#!/usr/bin/env bash
# Starts the compiled server (see render-build.sh). The platform supplies
# PORT and the public HTTPS address; the server id is fixed so the app keeps
# recognising the server after the host restarts it with an empty disk.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
export QR_SERVER_ID="${QR_SERVER_ID:-qZ06lcmd1dZj}"
export QR_TUNNEL=off
export QR_DISCOVERY_PORT="${QR_DISCOVERY_PORT:-0}"
cd "$ROOT/backend_service"
exec "$ROOT/out/bundle/bin/server"

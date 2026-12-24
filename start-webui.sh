#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

HOST="${DARKMOON_WEB_HOST:-127.0.0.1}"
PORT="${DARKMOON_WEB_PORT:-8080}"

echo "=========================================="
echo "  DarkMoon Community Web Console"
echo "  URL: http://${HOST}:${PORT}"
echo "=========================================="

exec python3 -m uvicorn webui.app:app --host "$HOST" --port "$PORT"

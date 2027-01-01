#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

HOST="${DARKMOON_WEB_HOST:-127.0.0.1}"
PORT="${DARKMOON_WEB_PORT:-8080}"
AUTO_STOP_DOCKER="${DARKMOON_AUTO_STOP_DOCKER:-0}"

cleanup() {
  if [[ "$AUTO_STOP_DOCKER" == "1" ]]; then
    echo ""
    echo "Stopping DarkMoon Docker containers (keeping Docker daemon & data safe)..."
    docker compose down || true
  fi
}
trap cleanup EXIT INT TERM

echo "=========================================="
echo "  DarkMoon Community Web Console"
echo "  URL: http://${HOST}:${PORT}"
if [[ "$AUTO_STOP_DOCKER" == "1" ]]; then
  echo "  Auto-stop DarkMoon containers on exit: ON"
fi
echo "=========================================="

python3 -m uvicorn webui.app:app --host "$HOST" --port "$PORT"

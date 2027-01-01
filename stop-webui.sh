#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "Stopping DarkMoon Docker containers (opencode & darkmoon)..."
docker compose down
echo "Done. All mounted data (darkmoon-settings, reports, sessions) is preserved."
echo "Docker daemon remains free for your other applications."

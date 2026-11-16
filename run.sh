#!/bin/sh
# MCPShield local deploy, based on Doorkeeper by juan. Python stdlib only.
# Usage: ./run.sh [port]
#   PORT=9000 ./run.sh
# Admin UI: http://127.0.0.1:$PORT/admin
set -e
cd "$(dirname "$0")"
PORT="${PORT:-${1:-8080}}"
echo "Starting MCPShield on http://127.0.0.1:$PORT"
echo "Try: curl http://127.0.0.1:$PORT/health"
PORT="$PORT" python3 -m doorkeeper.server

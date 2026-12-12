#!/usr/bin/env bash
# Run inside WSL. Starts a throw-away local MongoDB for the demo.
# Server-side JavaScript is disabled so that no $where ever executes.
set -euo pipefail
MONGOD="${MONGOD:-$HOME/.bd44/mongodb/bin/mongod}"
DBPATH="${DBPATH:-$HOME/.bd44/db}"
PORT="${PORT:-27117}"
mkdir -p "$DBPATH"
exec "$MONGOD" --dbpath "$DBPATH" --bind_ip 127.0.0.1 --port "$PORT" --noscripting --quiet

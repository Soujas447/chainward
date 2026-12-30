#!/usr/bin/env bash
# Run both processes and stop the container if either one exits, so the host can restart it.
set -m
CHAINWARD_HOST=127.0.0.1 CHAINWARD_PORT=8000 python -m chainward &
HOSTNAME=0.0.0.0 CHAINWARD_API_URL=http://127.0.0.1:8000 node web/server.js &
trap 'kill $(jobs -p) 2>/dev/null' TERM INT
wait -n
code=$?
kill $(jobs -p) 2>/dev/null
exit "$code"

#!/bin/sh
# Start Patch Watch on a host.
# - Copies the sample businesses onto the persistent disk the first time.
# - Seeds the database from the bundled snapshot if it is empty, so the app
#   has data before the first live run.
# - Starts the web server (one worker, so the in-app schedule runs once).
set -e

VAR_DIR="${PW_VAR_DIR:-/app/var}"
mkdir -p "$VAR_DIR/profiles"

if [ -z "$(ls -A "$VAR_DIR/profiles" 2>/dev/null)" ]; then
  cp "${PW_DATA_DIR:-/app/data}"/profiles/*.json "$VAR_DIR/profiles/" 2>/dev/null || true
fi

if [ ! -s "${PW_DB_PATH:-$VAR_DIR/threats.db}" ]; then
  echo "Seeding the database from the demo snapshot..."
  python3 main.py --demo --no-ai > /dev/null || echo "Seeding failed; the app will start empty."
fi

exec gunicorn --bind "0.0.0.0:${PORT:-5001}" --workers 1 --threads 4 --timeout 120 api:app

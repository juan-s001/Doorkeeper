#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

if [ -n "${DOORKEEPER_REPO:-}" ] && [ -f "$DOORKEEPER_REPO/doorkeeper/guard.py" ]; then
  export PYTHONPATH="$DOORKEEPER_REPO${PYTHONPATH:+:$PYTHONPATH}"
elif [ -f "$SCRIPT_DIR/../../doorkeeper/guard.py" ]; then
  export PYTHONPATH="$SCRIPT_DIR/../..${PYTHONPATH:+:$PYTHONPATH}"
fi

exec python3 -m doorkeeper.integrations.antigravity

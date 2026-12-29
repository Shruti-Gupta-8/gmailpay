#!/usr/bin/env bash
# Send from the demo wallet:  ./scripts/send.sh friend@gmail.com 25   |   ./scripts/send.sh --csv payouts.csv
set -euo pipefail
cd "$(dirname "$0")/../relayer"
[ -d .venv ] || { python3 -m venv .venv && .venv/bin/pip install -q -r requirements.txt; }
set -a; source .env; set +a
exec .venv/bin/python send.py "$@"

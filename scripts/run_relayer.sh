#!/usr/bin/env bash
# Starts the relayer + web app on http://localhost:3000 (must match the Google OAuth origin).
set -euo pipefail
cd "$(dirname "$0")/../relayer"
[ -f .env ] || { echo "relayer/.env missing: run ./scripts/deploy_testnet.sh <GOOGLE_CLIENT_ID> first"; exit 1; }
if [ ! -d .venv ]; then
  python3 -m venv .venv
  .venv/bin/pip install -q -r requirements.txt
fi
set -a; source .env; set +a
exec .venv/bin/uvicorn app:app --port 3000

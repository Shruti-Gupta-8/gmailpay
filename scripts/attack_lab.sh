#!/usr/bin/env bash
# Attack Lab v2: deploys a separate copy of the contract that trusts a TEST signing key (first run only),
# also registered as a "Microsoft" key, with Circle's real CCTP forwarder, then runs 32 attacks
# against it on testnet and writes attack-lab/RESULTS.md.
# Usage: ./scripts/attack_lab.sh
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE="${BUILDER_IMAGE:-sourceseal-builder}"
NET=testnet
LAB_CLIENT_ID="attack-lab.apps.googleusercontent.com"
LAB_KID="attack-lab-test-key"
LAB_MS_KID="attack-lab-ms-key"
LAB_MS_CLIENT="attack-lab-ms-client"
MS_ISSUER="https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"
CCTP_FORWARDER=CA66Q2WFBND6V4UEB7RD4SAXSVIWMD6RA4X3U32ELVFGXV5PJK4T4VSZ
LAB_FILE=deployments/attack-lab-v2.txt
LAB_MAX_GIFT=100000000     # 10 XLM per gift
LAB_DAILY_LIMIT=20000000   # 2 XLM per day, small on purpose so the limit is easy to test

st() { docker run --rm -v "$PWD":/work -w /work -v stellar-config:/root/.config/stellar --entrypoint stellar "$IMAGE" "$@" 2>/dev/null; }
st_loud() { docker run --rm -v "$PWD":/work -w /work -v stellar-config:/root/.config/stellar --entrypoint stellar "$IMAGE" "$@"; }

[ -f relayer/.env ] || { echo "relayer/.env missing: run ./scripts/deploy_testnet.sh first"; exit 1; }
set -a; source relayer/.env; set +a

echo "==> Python packages"
[ -d relayer/.venv ] || python3 -m venv relayer/.venv
relayer/.venv/bin/pip install -q -r relayer/requirements.txt

mkdir -p deployments
if [ ! -s "$LAB_FILE" ]; then
  echo "==> Deploying the Attack Lab contract (test key, testnet only)"
  WASM=target/wasm32v1-none/release/gmailpay.wasm
  [ -f "$WASM" ] || docker run --rm -v "$PWD":/src -w /src/contracts/gmailpay "$IMAGE" >/dev/null 2>&1
  TOKEN=$(st contract id asset --asset native --network "$NET")
  ADMIN=$(st keys address gp-admin)
  LAB=$(st_loud contract deploy --wasm "$WASM" --source gp-admin --network "$NET" -- \
    --admin "$ADMIN" --client_id "$LAB_CLIENT_ID" --token "$TOKEN" --max_gift "$LAB_MAX_GIFT" --daily_limit "$LAB_DAILY_LIMIT" | tail -1)
  MOD=$(cd relayer && .venv/bin/python attack_lab.py --modulus)
  lab() { st_loud contract invoke --id "$LAB" --source gp-admin --network "$NET" -- "$@" >/dev/null; }
  lab set_key --kid "$LAB_KID" --modulus "$MOD"
  lab set_provider --id 1 --provider "{\"name\":\"microsoft\",\"issuer\":\"$MS_ISSUER\",\"client_id\":\"$LAB_MS_CLIENT\",\"require_verified\":false}"
  lab set_provider_key --kid "$LAB_MS_KID" --modulus "$MOD" --provider 1
  lab set_cctp --forwarder "$CCTP_FORWARDER"
  echo "$LAB" > "$LAB_FILE"
  echo "    attack lab contract: $LAB"
fi

export GMAILPAY_ATTACK_CONTRACT_ID="$(cat "$LAB_FILE")"
export GMAILPAY_ADMIN_ADDRESS="$(st keys address gp-admin)"
echo "==> Running attacks against $GMAILPAY_ATTACK_CONTRACT_ID"
cd relayer && exec .venv/bin/python attack_lab.py

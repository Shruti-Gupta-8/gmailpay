#!/usr/bin/env bash
# Deploys Gmail Pay to Stellar testnet and writes relayer/.env.
# Usage: ./scripts/deploy_testnet.sh <GOOGLE_CLIENT_ID>
set -euo pipefail
cd "$(dirname "$0")/.."
CLIENT_ID="${1:?usage: ./scripts/deploy_testnet.sh <GOOGLE_CLIENT_ID>}"
IMAGE="${BUILDER_IMAGE:-sourceseal-builder}"
NET=testnet
MAX_GIFT=1000000000      # 100 XLM per gift (beta cap)
DAILY_LIMIT=2000000000   # 200 XLM per day for Google-only spending

st() { docker run --rm -v "$PWD":/work -w /work -v stellar-config:/root/.config/stellar --entrypoint stellar "$IMAGE" "$@" 2>/dev/null; }
st_loud() { docker run --rm -v "$PWD":/work -w /work -v stellar-config:/root/.config/stellar --entrypoint stellar "$IMAGE" "$@"; }

echo "==> 1/5 Testnet accounts (admin, relayer, demo sender), funded by Friendbot"
for k in gp-admin gp-relayer gp-sender; do
  st keys address "$k" >/dev/null || st_loud keys generate "$k" --network "$NET" --fund >/dev/null
  echo "    $k: $(st keys address "$k")"
done

echo "==> 2/5 Building the contract"
docker run --rm -v "$PWD":/src -w /src/contracts/gmailpay "$IMAGE" >/dev/null 2>&1
WASM=target/wasm32v1-none/release/gmailpay.wasm
ls -lh "$WASM" | awk '{print "    " $5 " " $9}'

echo "==> 3/5 Token: native XLM on testnet"
TOKEN=$(st contract id asset --asset native --network "$NET")
echo "    $TOKEN"

echo "==> 4/5 Deploying"
ADMIN=$(st keys address gp-admin)
if [ -n "${CONTRACT:-}" ]; then
  echo "    reusing existing contract (CONTRACT is set)"
else
  CONTRACT=$(st_loud contract deploy --wasm "$WASM" --source gp-admin --network "$NET" -- \
    --admin "$ADMIN" --client_id "$CLIENT_ID" --token "$TOKEN" --max_gift "$MAX_GIFT" --daily_limit "$DAILY_LIMIT" | tail -1)
fi
echo "    contract: $CONTRACT"

echo "==> 5/5 Registering Google's current signing keys (checked on-chain from now on)"
KEYS=$(python3 scripts/google_keys.py)
[ -n "$KEYS" ] || { echo "Could not fetch Google keys"; exit 1; }
echo "$KEYS" | while read -r KID MOD; do
  st_loud contract invoke --id "$CONTRACT" --source gp-admin --network "$NET" -- set_key --kid "$KID" --modulus "$MOD" >/dev/null
  echo "    key $KID registered"
done

secret() { st keys secret "$1" || st keys show "$1"; }
cat > relayer/.env <<EOF
GMAILPAY_CONTRACT_ID=$CONTRACT
GOOGLE_CLIENT_ID="$CLIENT_ID"
GMAILPAY_RELAYER_SECRET=$(secret gp-relayer)
GMAILPAY_SENDER_SECRET=$(secret gp-sender)
STELLAR_RPC_URL=https://soroban-testnet.stellar.org
STELLAR_NETWORK_PASSPHRASE="Test SDF Network ; September 2015"
EXPLORER_URL=https://stellar.expert/explorer/testnet
EOF
echo "$CONTRACT" > deployments/testnet.txt 2>/dev/null || { mkdir -p deployments && echo "$CONTRACT" > deployments/testnet.txt; }

echo
echo "Done. Contract: https://stellar.expert/explorer/testnet/contract/$CONTRACT"
echo "Next: ./scripts/run_relayer.sh  then open http://localhost:3000"

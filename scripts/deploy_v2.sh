#!/usr/bin/env bash
# Gmail Pay v2 on testnet, paying in USDC: passkeys, bulk payouts, Microsoft sign-in, CCTP, SEP-24,
# plus the Google Signer verifier for OpenZeppelin smart accounts.
# Usage: ./scripts/deploy_v2.sh <GOOGLE_CLIENT_ID> [MICROSOFT_CLIENT_ID]
set -euo pipefail
cd "$(dirname "$0")/.."
CLIENT_ID="${1:?usage: ./scripts/deploy_v2.sh <GOOGLE_CLIENT_ID> [MICROSOFT_CLIENT_ID]}"
MS_CLIENT_ID="${2:-}"
IMAGE="${BUILDER_IMAGE:-sourceseal-builder}"
NET=testnet
USDC_ISSUER=GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5
CCTP_FORWARDER=CA66Q2WFBND6V4UEB7RD4SAXSVIWMD6RA4X3U32ELVFGXV5PJK4T4VSZ
MS_ISSUER="https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"
MAX_GIFT=200000000      # 20 USDC per gift (beta cap)
DAILY_LIMIT=50000000    # 5 USDC per day with Google alone; more needs the passkey

st() { docker run --rm -v "$PWD":/work -w /work -v stellar-config:/root/.config/stellar --entrypoint stellar "$IMAGE" "$@" 2>/dev/null; }
st_loud() { docker run --rm -v "$PWD":/work -w /work -v stellar-config:/root/.config/stellar --entrypoint stellar "$IMAGE" "$@"; }
build() { echo "    building $1"; docker run --rm -v "$PWD":/src -w "/src/contracts/$1" "$IMAGE" >/dev/null 2>&1 || { echo "build of $1 failed:"; docker run --rm -v "$PWD":/src -w "/src/contracts/$1" "$IMAGE" 2>&1 | tail -20; exit 1; }; }
invoke() { st_loud contract invoke --id "$1" --source gp-admin --network "$NET" -- "${@:2}" >/dev/null; }

echo "==> 1/7 Accounts"
for k in gp-admin gp-relayer gp-sender; do
  st keys address "$k" >/dev/null || st_loud keys generate "$k" --network "$NET" --fund >/dev/null
  echo "    $k: $(st keys address "$k")"
done
ADMIN=$(st keys address gp-admin)

echo "==> 2/7 Building contracts (gmailpay, google-signer, google-account)"
build gmailpay
build google-signer
build google-account
WASM=target/wasm32v1-none/release/gmailpay.wasm
ls -lh "$WASM" contracts/google-signer/target/wasm32v1-none/release/google_signer.wasm \
  contracts/google-account/target/wasm32v1-none/release/google_account.wasm | awk '{print "    " $5 " " $9}'

echo "==> 3/7 Token: Circle's testnet USDC"
st contract asset deploy --asset "USDC:$USDC_ISSUER" --source gp-admin --network "$NET" >/dev/null || true
TOKEN=$(st contract id asset --asset "USDC:$USDC_ISSUER" --network "$NET")
echo "    USDC contract: $TOKEN"

echo "==> 4/7 Deploying Gmail Pay v2"
if [ -n "${CONTRACT:-}" ]; then echo "    reusing $CONTRACT"; else
  CONTRACT=$(st_loud contract deploy --wasm "$WASM" --source gp-admin --network "$NET" -- \
    --admin "$ADMIN" --client_id "$CLIENT_ID" --token "$TOKEN" --max_gift "$MAX_GIFT" --daily_limit "$DAILY_LIMIT" | tail -1)
fi
echo "    contract: $CONTRACT"

echo "==> 5/7 Sign-in keys, Microsoft provider, CCTP forwarder"
python3 scripts/oidc_keys.py google | while read -r KID MOD; do invoke "$CONTRACT" set_key --kid "$KID" --modulus "$MOD"; echo "    google key $KID"; done
if [ -n "$MS_CLIENT_ID" ]; then
  invoke "$CONTRACT" set_provider --id 1 --provider "{\"name\":\"microsoft\",\"issuer\":\"$MS_ISSUER\",\"client_id\":\"$MS_CLIENT_ID\",\"require_verified\":false}"
  python3 scripts/oidc_keys.py microsoft | while read -r KID MOD; do invoke "$CONTRACT" set_provider_key --kid "$KID" --modulus "$MOD" --provider 1; echo "    microsoft key $KID"; done
fi
invoke "$CONTRACT" set_cctp --forwarder "$CCTP_FORWARDER"
echo "    CCTP forwarder set"

echo "==> 6/7 Google Signer (verifier for OpenZeppelin smart accounts)"
SIGNER=$(st_loud contract deploy --wasm contracts/google-signer/target/wasm32v1-none/release/google_signer.wasm --source gp-admin --network "$NET" -- \
  --admin "$ADMIN" --client_id "$CLIENT_ID" | tail -1)
python3 scripts/oidc_keys.py google | while read -r KID MOD; do invoke "$SIGNER" set_key --kid "$KID" --modulus "$MOD"; done
echo "    google-signer: $SIGNER"

echo "==> 7/7 relayer/.env and USDC trustline for the demo wallet"
[ -f relayer/.env ] && [ ! -f relayer/.env.v1-xlm ] && cp relayer/.env relayer/.env.v1-xlm
secret() { st keys secret "$1" || st keys show "$1"; }
cat > relayer/.env <<EOF
GMAILPAY_CONTRACT_ID=$CONTRACT
GOOGLE_CLIENT_ID="$CLIENT_ID"
MICROSOFT_CLIENT_ID="$MS_CLIENT_ID"
GMAILPAY_RELAYER_SECRET=$(secret gp-relayer)
GMAILPAY_SENDER_SECRET=$(secret gp-sender)
GMAILPAY_ASSET_CODE=USDC
GMAILPAY_ASSET_ISSUER=$USDC_ISSUER
GMAILPAY_CCTP=1
GOOGLE_SIGNER_ID=$SIGNER
STELLAR_RPC_URL=https://soroban-testnet.stellar.org
STELLAR_NETWORK_PASSPHRASE="Test SDF Network ; September 2015"
EXPLORER_URL=https://stellar.expert/explorer/testnet
EOF
mkdir -p deployments
printf "gmailpay_v2_usdc=%s\ngoogle_signer=%s\nusdc=%s\n" "$CONTRACT" "$SIGNER" "$TOKEN" > deployments/testnet-v2.txt
[ -d relayer/.venv ] || python3 -m venv relayer/.venv
relayer/.venv/bin/pip install -q -r relayer/requirements.txt
(set -a; source relayer/.env; set +a; cd relayer && .venv/bin/python usdc_setup.py)

echo
echo "Done. Gmail Pay v2: https://stellar.expert/explorer/testnet/contract/$CONTRACT"
echo "Next: get test USDC for the demo wallet $(st keys address gp-sender) at https://faucet.circle.com (Stellar testnet),"
echo "      then ./scripts/run_relayer.sh and open http://localhost:3000"

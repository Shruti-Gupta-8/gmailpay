#!/usr/bin/env bash
# Google Signer on testnet: deploys a lab verifier (test key) and an OpenZeppelin smart account it controls,
# then moves XLM out of the account with a "Google" token and tries 3 attacks. Writes attack-lab/SMART_ACCOUNT.md.
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE="${BUILDER_IMAGE:-sourceseal-builder}"
NET=testnet
st() { docker run --rm -v "$PWD":/work -w /work -v stellar-config:/root/.config/stellar --entrypoint stellar "$IMAGE" "$@" 2>/dev/null; }
st_loud() { docker run --rm -v "$PWD":/work -w /work -v stellar-config:/root/.config/stellar --entrypoint stellar "$IMAGE" "$@"; }
set -a; source relayer/.env; set +a
mkdir -p deployments
if [ ! -s deployments/smart-account-lab.txt ]; then
  for c in google-signer google-account; do
    [ -f "contracts/$c/target/wasm32v1-none/release/${c//-/_}.wasm" ] || docker run --rm -v "$PWD":/src -w "/src/contracts/$c" "$IMAGE" >/dev/null 2>&1
  done
  ADMIN=$(st keys address gp-admin)
  V=$(st_loud contract deploy --wasm contracts/google-signer/target/wasm32v1-none/release/google_signer.wasm --source gp-admin --network "$NET" -- \
    --admin "$ADMIN" --client_id attack-lab.apps.googleusercontent.com | tail -1)
  MOD=$(cd relayer && .venv/bin/python attack_lab.py --modulus)
  st_loud contract invoke --id "$V" --source gp-admin --network "$NET" -- set_key --kid attack-lab-test-key --modulus "$MOD" >/dev/null
  SUB_HEX=$(printf '100000000000000000777' | xxd -p | tr -d '\n')
  A=$(st_loud contract deploy --wasm contracts/google-account/target/wasm32v1-none/release/google_account.wasm --source gp-admin --network "$NET" -- \
    --verifier "$V" --sub "$SUB_HEX" | tail -1)
  printf "%s %s\n" "$V" "$A" > deployments/smart-account-lab.txt
fi
read -r V A < deployments/smart-account-lab.txt
export GOOGLE_SIGNER_LAB_ID="$V" GOOGLE_ACCOUNT_LAB_ID="$A" XLM_SAC_ID="$(st contract id asset --asset native --network "$NET")"
echo "verifier $V · smart account $A"
cd relayer && exec .venv/bin/python smart_account_lab.py

# AGENTS.md: how to build, test and run Gmail Pay

Live app (no setup): https://gmailpay.onrender.com · Stellar testnet contract `CCHNR5E6EMH5AQK3Q7WK73EMAUZ65U6Z2BUUUQVTCTILRIIEWIIQX2QL`

## Requirements
Docker (for `stellar contract build`, stellar-cli 30), Python 3.10+, a Google OAuth Web client ID whose authorized JavaScript origin includes `http://localhost:3000`.

## Test
```bash
./scripts/cost_check.sh                     # contract tests + wasm build + cost in Soroban's metered VM
(cd contracts/google-signer && cargo test)  # Google Signer for OpenZeppelin smart accounts
(cd contracts/google-account && cargo test)
cd relayer && python3 -m pytest -q          # relayer tests (fake network, no secrets)
ruff check relayer scripts                  # lint (settings in ruff.toml)
node web/core.test.mjs                      # browser crypto, links and the sign-in re-check
```

## Run against your own deployment
```bash
./scripts/deploy_v2.sh <GOOGLE_CLIENT_ID>   # deploys to testnet, writes relayer/.env (gitignored)
./scripts/run_relayer.sh                    # http://localhost:3000
./scripts/send.sh someone@gmail.com 2       # send a gift from the demo wallet
```

## Run against the existing testnet deployment
```bash
cp relayer/env.example relayer/.env         # then set GOOGLE_CLIENT_ID and a funded testnet GMAILPAY_RELAYER_SECRET
./scripts/run_relayer.sh
```

## Reproduce the security results
```bash
./scripts/attack_lab.sh          # 32 attacks on testnet -> attack-lab/RESULTS.md
./scripts/smart_account_lab.sh   # Google-signed OZ smart account -> attack-lab/SMART_ACCOUNT.md
```

Environment variables are listed in README.md → How to run → Environment variables. No secrets are in the repo.

## Pages
- `/` app · `/send.html` pay from a wallet, CSV or another chain · `/verify.html?tx=<hash>` re-check a sign-in in the browser · `/widget.html` Pay-by-email button docs
- Links: `/?gift=<id>` shows a gift waiting for you · `/?pay=<email>&amount=<n>&note=<text>` is a payment request

CI (`.github/workflows/ci.yml`) runs all of the checks above plus a secret scan on every push.

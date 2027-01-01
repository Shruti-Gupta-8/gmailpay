# Gmail Pay

[![CI](https://github.com/Shruti-Gupta-8/gmailpay/actions/workflows/ci.yml/badge.svg)](https://github.com/Shruti-Gupta-8/gmailpay/actions/workflows/ci.yml)

**Send USDC on Stellar to any email address. The person claims it by signing in with Google (or Microsoft). A Soroban contract checks the provider's own RSA signature, so no login server sits in the middle.**

No wallet, no seed phrase, no XLM and no trustline for the person you pay. Small payments need only the Google sign-in; big ones also need the account's passkey.

> Built for **Stellar Hacks: Full Orbit**. Testnet, unaudited beta, amounts capped. Every "on testnet" claim below links to a real transaction.

- **Live app:** {{HOSTED_URL}} · sender page: {{HOSTED_URL}}/send.html
- **Demo video (3 min):** {{VIDEO_URL}}
- **Contracts (testnet):** Gmail Pay v2 (USDC) [`{{V2}}`](https://stellar.expert/explorer/testnet/contract/{{V2}}) · Google Signer [`{{SIGNER}}`](https://stellar.expert/explorer/testnet/contract/{{SIGNER}}) · Attack Lab [`{{LAB}}`](https://stellar.expert/explorer/testnet/contract/{{LAB}})
- **Judge's tour (5 minutes, no setup):**
  1. Open the [live app](https://gmailpay.onrender.com) and sign in with Google. The on-chain log shows the contract verifying Google's signature, with the transaction.
  2. Press **Send me a free test gift**, then **Claim**. Money sent to your email is now yours, with no wallet.
  3. Pay another email or **Request money**, and share the link or QR code.
  4. Click **Re-check it in your browser** next to your sign-in: [verify.html](https://gmailpay.onrender.com/verify.html) redoes the RSA check with your browser's own crypto.
  5. See the [Attack Lab results](attack-lab/RESULTS.md) (32 of 32 refused on testnet) and the [Pay-by-email widget](https://gmailpay.onrender.com/widget.html).
- **Try it alone in 2 minutes:** open the live app, sign in with Google, press **Send me a free test gift**, then claim it, pay another email or cash it out. No second person needed.
- **For developers:** a [Pay-by-email button](https://gmailpay.onrender.com/widget.html) any site can embed with one script tag
- **Run it yourself:** [How to run](#how-to-run) · [AGENTS.md](AGENTS.md) · Security model: [SECURITY.md](SECURITY.md)

---

## The problem

Sending someone their first dollars on Stellar takes four hurdles before they receive anything: install a wallet, write down 12 secret words, get XLM for the reserve, add a USDC trustline. So "send $20 to my friend who isn't into crypto" doesn't happen, and neither do prize payouts to 100 hackathon winners by email.

"Log in with Google" bridges usually fix this with a company server that decides who owns an email. Then the money is only as safe as that server.

**Gmail Pay removes the server.** The contract checks Google's RSA signature on the sign-in token itself and refuses anything that doesn't match.

## What is new

- **RS256 verified inside Soroban.** Google and Microsoft sign ID tokens with RSA-2048. Soroban has no RSA host function, so the contract does the maths in Wasm: Montgomery multiplication on 32-bit limbs, with each key's `R² mod n` computed on-chain once when the key is registered. A full login (signature and 15 checks) costs **{{LOGIN_COST}} of one transaction's CPU budget**, measured in Soroban's metered Wasm VM. As far as we know, this is the first Soroban contract that verifies Google sign-in tokens directly; the existing Stellar zkLogin prototype relies on an off-chain attestation.
- **Google as a signer for any Stellar smart account.** The same verifier ships as a separate contract that plugs into **OpenZeppelin smart accounts** (`stellar-accounts` 0.8) as an external signer: "my Google account" can authorise a smart-account transaction. Gmail Pay is the flagship app built on it.
- **Google for small payments, passkey for big ones.** Spending with only the Google sign-in is capped per day. Above the cap, and to change the account's signers, the contract also checks a WebAuthn passkey (secp256r1, host-verified). A stolen Google login can't drain the account or swap its passkey.

## How it works

```
 sender (wallet, CSV, or USDC from another chain)     Gmail Pay contract                    recipient's browser
 ─────────────────────────────────────────────────    ──────────────────                    ───────────────────
 send / send_many / CCTP burn on Arc ───────────────▶ gift #7 locked for sha256(email)
                                                                                            1. makes a 1-hour session key
                                                                                            2. nonce = sha256(network ‖ contract ‖ session key)
                                                                                            3. Sign in with Google (nonce inside the token)
                                   relayer pays fee ─▶ login(token, signature, session key)
                                                     ✓ provider's RS256 signature (key registered on-chain)
                                                     ✓ issuer + audience for that provider, expiry, issue time
                                                     ✓ email verified, alg = RS256, key id
                                                     ✓ nonce = this session key + network + contract
                                                     ✓ token not used before
                                                     → session for identity sha256("google:" ‖ sub)
                                   relayer pays fee ─▶ claim / pay / withdraw (session signature [+ passkey])
                                                     ✓ signature over (network, contract, identity, action, seq, payload)
                                                     ✓ above the daily cap: WebAuthn passkey over the same digest
```

The browser computes every digest it signs and the nonce itself (`web/core.js`), so the relayer can pay fees but can't change any action.

### Architecture

```mermaid
flowchart LR
  subgraph Browser["Browser (no wallet needed to receive)"]
    APP["index.html<br/>claim · pay · request · bulk · withdraw · cash out"]
    SEND["send.html<br/>Freighter, CSV, CCTP from Arc"]
    VERIFY["verify.html<br/>re-check any sign-in"]
    WIDGET["widget.js<br/>Pay-by-email button for other sites"]
  end
  GOOGLE[("Google / Microsoft<br/>sign-in + public keys")]
  RELAYER["Relayer (FastAPI)<br/>pays fees only"]
  subgraph Stellar["Stellar testnet"]
    GP["Gmail Pay contract<br/>RS256 · JWT · WebAuthn · gifts · limits"]
    USDC["USDC (Circle SAC)"]
    CCTP["Circle CCTP forwarder"]
    SIGNER["Google Signer"]
    OZ["OpenZeppelin smart account"]
  end
  ANCHOR["SEP-24 anchor<br/>(bank cash-out)"]
  APP -- "ID token with nonce = H(network, contract, session key)" --> GOOGLE
  APP -- "session-key signed actions" --> RELAYER
  SEND -- "wallet-signed send" --> RELAYER
  WIDGET -- "opens prefilled" --> SEND
  RELAYER -- "submits, can't change" --> GP
  GP <--> USDC
  CCTP -- "mint_and_forward + hook" --> GP
  OZ -- "Signer::External" --> SIGNER
  VERIFY -- "reads tx + key directly" --> GP
  VERIFY -- "fetches published keys" --> GOOGLE
  APP -- "SEP-10 / SEP-24" --> ANCHOR
```

## Features

| | Feature | Where |
|---|---|---|
| ✅ | Send to any email from a Stellar wallet (Freighter), one or a CSV of up to 50 in one transaction | `send.html`, `send_many` |
| ✅ | **Bulk payouts from a Gmail Pay balance**: one signature pays up to 50 emails | app section 6, `pay_many` |
| ✅ | Sign in with **Google** or **Microsoft** (personal accounts), each verified on-chain | `login`, `set_provider` |
| ✅ | Claim, pay another email, withdraw to any Stellar address | app sections 4, 5, 7 |
| ✅ | **Passkey**: Google alone up to the daily cap; passkey for more, and for any signer change | `set_passkey`, `withdraw(…, passkey)` |
| ✅ | **USDC from another chain**: burn on Arc testnet with Circle CCTP, minted on Stellar straight into a gift | `send.html`, `receive_cctp` |
| ✅ | **Cash out to a bank** through a Stellar anchor (SEP-10 + SEP-24, Stellar's test anchor) | app section 8 |
| ✅ | **Google Signer for OpenZeppelin smart accounts** | `contracts/google-signer`, `contracts/google-account` |
| ✅ | Unclaimed gifts go back to the sender after expiry (gifts from other chains stay claimable instead) | `refund` |
| ✅ | **Claim links with QR codes**: after paying, share a link by WhatsApp, email or copy (one per person for bulk payouts, or a CSV of all links). The link names only the gift; claiming still needs a sign-in for that email | `web/share.js`, `/?gift=N` |
| ✅ | **Free test gift** so anyone (a judge, a new user) can try claiming without a second person. Testnet only, one per email per day | `/api/faucet` |
| ✅ | **Live numbers** on the home page, read from the contract: gifts sent, claimed, USDC moved, attacks refused | `/api/stats` |
| ✅ | **Request money by link**: make a "pay me 5 USDC for logo design" link and QR code. The payer opens it, signs in and presses Send, or pays from any Stellar wallet | app "Request money", `/?pay=…` |
| ✅ | **Check any sign-in yourself**: paste a login transaction and your browser reads it from the public RPC, fetches Google's published keys from Google, and redoes the RSA signature, audience, expiry, verified-email and session-binding checks with WebCrypto. Falls back to the key stored in the contract when Google has rotated it | [`verify.html`](https://gmailpay.onrender.com/verify.html) |
| ✅ | **Pay-by-email widget**: `<gmailpay-button to="…" amount="…">` for any website. The payer's own wallet signs; the site gets the gift ids and claim links back | `web/widget.js`, [`widget.html`](https://gmailpay.onrender.com/widget.html) |

## Security

### Attack Lab on testnet: {{REFUSED}} of {{ATTACKS}} attacks refused

A separate copy of the contract ([`{{LAB}}`](https://stellar.expert/explorer/testnet/contract/{{LAB}})) trusts a **test** signing key in place of Google's (and as a "Microsoft" key), so the lab can mint sign-in tokens for made-up people (`alice@example.com`) and then break them. Each attack is simulated (the refusal reason must be exactly the expected one), then sent anyway, so the failed transaction is on the ledger. Run it: `./scripts/attack_lab.sh`.

{{ATTACK_TABLE}}

### Google Signer on a real OpenZeppelin smart account

{{SMART_ACCOUNT_TABLE}}

### Tests

- **{{RUST_TESTS}} contract tests** (`cargo test`): every attack above, plus passkeys, bulk pay, Microsoft and CCTP (with a stand-in for Circle's forwarder).
- **Google Signer: 12 tests inside a real OpenZeppelin smart account** (`contracts/google-signer`), and 5 for the deployable account (`contracts/google-account`).
- The Attack Lab's own tokens and passkey approvals are checked against the contract in Rust before they go to testnet.
- RSA maths checked against Python `cryptography`; browser and relayer encoders checked byte-for-byte against values exported from the contract tests (`node web/core.test.mjs`, `pytest relayer`).
- **14 relayer tests** against a fake network: each endpoint builds exactly the contract call the contract expects, plus free test gifts and their limits, live numbers, and reading a sign-in back out of a real transaction envelope.
- **Browser checks** (`node web/core.test.mjs`): the sign-in re-check is tested with real RSA keys: a good token, six kinds of bad token, a forged signature, edited claims, and a key read from the contract.
- **CI** runs all of the above, `ruff` lint and a secret scan on every push ([workflow](.github/workflows/ci.yml)).

## Honest limits

- **Google is trusted.** Google can sign a login for any account; that's what "Sign in with Google" means. The daily cap limits what a Google-only login can move, and a passkey protects the rest.
- **Provider keys are registered by one admin during the hackathon.** Acting alone, the admin could register a fake key. Next: 2-of-3 approval with a public delay, then hand over.
- **The email appears on-chain.** The sign-in token is posted in the login transaction, so its email and account id are public. Gifts are stored as email hashes, but common emails can be guessed. Next: a zero-knowledge proof of the token instead of the token itself.
- **Microsoft personal accounts don't send `email_verified`.** Gmail Pay accepts the token's email (or `preferred_username`) only from the personal-accounts issuer, refuses organisation tenants, and refuses an explicit `email_verified: false`.
- **Passkey origin isn't pinned on-chain.** The contract checks that the passkey signed exactly this action, and the user-present flag; it doesn't check which website asked. Next: store the relying-party id hash.

- **Passkeys belong to one website.** By the WebAuthn rule, a passkey made on localhost won't work on the hosted site (and the reverse). Set a new one on each site you use.
- **CCTP front-running.** If someone submits the Circle message straight to the forwarder instead of to `receive_cctp`, the USDC lands in the contract without a gift. Funds aren't lost to anyone, but they need admin recovery.
- **Cash-out uses the session key as a temporary Stellar account** (reserves sponsored by the relayer). Closing the tab mid-cash-out leaves the funds in that account.
- **Free test gifts** come from a demo wallet, not from the contract. Their limits live in the relayer's memory and reset when it restarts, which is fine for testnet money.
- **The Pay-by-email widget** opens Gmail Pay's sender page in a pop-up, so it needs pop-ups allowed and the Freighter wallet on Testnet.
- **Testnet, unaudited, capped:** 20 USDC per gift, 5 USDC per day without the passkey.

## How to run

Needs Docker, Python 3.10+, and a Google OAuth Client ID (Web, origin `http://localhost:3000`). Microsoft is optional.

```bash
./scripts/cost_check.sh                                      # tests + build + cost in the metered VM
./scripts/deploy_v2.sh <GOOGLE_CLIENT_ID> [MICROSOFT_ID]     # deploy (USDC), keys, CCTP, Google Signer, relayer/.env
#  -> get test USDC for the printed demo wallet at faucet.circle.com (Stellar testnet)
./scripts/run_relayer.sh                                     # relayer + web app on http://localhost:3000
./scripts/send.sh you@example.com 5                          # or use send.html with Freighter
./scripts/attack_lab.sh                                      # 32 attacks on testnet -> attack-lab/RESULTS.md
./scripts/smart_account_lab.sh                               # Google Signer on an OZ smart account -> attack-lab/SMART_ACCOUNT.md
```

Hosting: `render.yaml` runs the relayer and app as one web service (secrets go in Render's dashboard).

### Environment variables

`deploy_v2.sh` writes these to `relayer/.env` for you (that file is gitignored). To run against the live testnet deployment instead, copy `relayer/env.example` to `relayer/.env` and add your own funded testnet relayer key.

| Variable | Required | What it is | Testnet value |
|---|---|---|---|
| `GMAILPAY_CONTRACT_ID` | yes | Gmail Pay contract | `CCHNR5E6EMH5AQK3Q7WK73EMAUZ65U6Z2BUUUQVTCTILRIIEWIIQX2QL` |
| `GOOGLE_CLIENT_ID` | yes | Google OAuth Web client ID (origin must be allowed) | your own client ID |
| `GMAILPAY_RELAYER_SECRET` | yes | **Secret.** Testnet key that pays fees (`S…`). Never commit it | your own Friendbot-funded key |
| `GMAILPAY_ASSET_CODE` | no | Asset the contract holds | `USDC` |
| `GMAILPAY_ASSET_ISSUER` | no | USDC issuer (Circle testnet) | `GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5` |
| `MICROSOFT_CLIENT_ID` | no | Microsoft app (personal accounts); leave empty to hide the button | empty |
| `GMAILPAY_CCTP` | no | `1` turns on the CCTP endpoints | `1` |
| `CCTP_FORWARDER` | no | Circle CCTP forwarder on Stellar testnet | `CA66Q2WFBND6V4UEB7RD4SAXSVIWMD6RA4X3U32ELVFGXV5PJK4T4VSZ` |
| `CCTP_IRIS_URL` | no | Circle attestation API | `https://iris-api-sandbox.circle.com` |
| `GMAILPAY_ANCHOR` | no | SEP-24 anchor for bank cash-out | `testanchor.stellar.org` |
| `STELLAR_RPC_URL` | no | Soroban RPC | `https://soroban-testnet.stellar.org` |
| `STELLAR_NETWORK_PASSPHRASE` | no | Network | `Test SDF Network ; September 2015` |
| `EXPLORER_URL` | no | Links in the on-chain log | `https://stellar.expert/explorer/testnet` |
| `GMAILPAY_SENDER_SECRET` | no | **Secret.** Demo wallet used by `send.sh`, and for free test gifts when set on the relayer (testnet only) | your own testnet key with test USDC |
| `GMAILPAY_FAUCET_AMOUNT` | no | Size of a free test gift | `1` |
| `GMAILPAY_FAUCET_DAILY` | no | Free test gifts allowed per day in total | `40` |

**Start the demo:** `./scripts/run_relayer.sh`, then open http://localhost:3000. Or skip setup and use the live app at https://gmailpay.onrender.com.

## Project layout

```
contracts/gmailpay/        Gmail Pay: RS256 (rsa.rs), JWT (jwt.rs), WebAuthn (webauthn.rs), CCTP (cctp.rs), lib.rs, tests
contracts/google-signer/   Verifier: Google ID token as an external signer for OpenZeppelin smart accounts
contracts/google-account/  A deployable OpenZeppelin smart account controlled by a Google account
contracts/costcheck/       Runs the compiled .wasm in Soroban's metered VM and reports each step's cost
relayer/                   FastAPI relayer (pays fees, SEP-10/24, CCTP), attack_lab.py, smart_account_lab.py, tests
web/                       index.html (recipient), send.html (wallet, CSV, CCTP), verify.html (re-check a sign-in),
                           widget.html + widget.js (Pay-by-email button), share.js (claim/request links, QR),
                           core.js (keys, digests, passkeys, link and re-check helpers), vendor/qrcode.js (MIT)
.github/workflows/ci.yml   Contract, relayer, lint, browser and secret-scan checks on every push
scripts/                   deploy, run, send, provider key sync, attack labs, cost check
```

## What's next

Zero-knowledge proof to hide the email; 2-of-3 key registry with a public delay; a hosted key-sync bot; mainnet with an audit.

## Credits

Inspired by the "verify Web2 signatures on-chain" pattern (Sui zkLogin, Aptos Keyless, and Totient on Gno.land). Gmail Pay is a new implementation for Soroban. Uses OpenZeppelin `stellar-accounts`, Circle CCTP and Stellar's test anchor.

MIT © Shruti Gupta

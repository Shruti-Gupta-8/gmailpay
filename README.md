# Gmail Pay

[![CI](https://github.com/Shruti-Gupta-8/gmailpay/actions/workflows/ci.yml/badge.svg)](https://github.com/Shruti-Gupta-8/gmailpay/actions/workflows/ci.yml)

**Send USDC on Stellar to any email address. The person claims it by signing in with Google (or Microsoft). A Soroban contract checks the provider's own RSA signature, so no login server sits in the middle.**

No wallet, no seed phrase, no XLM and no trustline for the person you pay. Small payments need only the Google sign-in; big ones also need the account's passkey.

> Built for **Stellar Hacks: Full Orbit**. Testnet, unaudited beta, amounts capped. Every "on testnet" claim below links to a real transaction.

- **Live app:** https://gmailpay.onrender.com · sender page: https://gmailpay.onrender.com/send.html
- **Demo video (3 min):** https://youtu.be/o9VTsISemnw
- **Contracts (testnet):** Gmail Pay v2 (USDC) [`CCHNR5E6EMH5AQK3Q7WK73EMAUZ65U6Z2BUUUQVTCTILRIIEWIIQX2QL`](https://stellar.expert/explorer/testnet/contract/CCHNR5E6EMH5AQK3Q7WK73EMAUZ65U6Z2BUUUQVTCTILRIIEWIIQX2QL) · Google Signer [`CD2N6FPSEAHVEL3CIUCZX66B7R6TKO7UEP3W62MVGPJX3WLZORVK6H7J`](https://stellar.expert/explorer/testnet/contract/CD2N6FPSEAHVEL3CIUCZX66B7R6TKO7UEP3W62MVGPJX3WLZORVK6H7J) · Attack Lab [`CCEPKIKOLIYSBA42GQ3NBSRVEABE56M7S56QHJH277KFEALVAORFXS5R`](https://stellar.expert/explorer/testnet/contract/CCEPKIKOLIYSBA42GQ3NBSRVEABE56M7S56QHJH277KFEALVAORFXS5R)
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

- **RS256 verified inside Soroban.** Google and Microsoft sign ID tokens with RSA-2048. Soroban has no RSA host function, so the contract does the maths in Wasm: Montgomery multiplication on 32-bit limbs, with each key's `R² mod n` computed on-chain once when the key is registered. A full login (signature and 15 checks) costs **about 27% of one transaction's CPU budget**, measured in Soroban's metered Wasm VM. As far as we know, this is the first Soroban contract that verifies Google sign-in tokens directly; the existing Stellar zkLogin prototype relies on an off-chain attestation.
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

### Attack Lab on testnet: 32 of 32 attacks refused

A separate copy of the contract ([`CCEPKIKOLIYSBA42GQ3NBSRVEABE56M7S56QHJH277KFEALVAORFXS5R`](https://stellar.expert/explorer/testnet/contract/CCEPKIKOLIYSBA42GQ3NBSRVEABE56M7S56QHJH277KFEALVAORFXS5R)) trusts a **test** signing key in place of Google's (and as a "Microsoft" key), so the lab can mint sign-in tokens for made-up people (`alice@example.com`) and then break them. Each attack is simulated (the refusal reason must be exactly the expected one), then sent anyway, so the failed transaction is on the ledger. Run it: `./scripts/attack_lab.sh`.

| # | Attack | What the attacker tried | Contract's answer | On-chain |
|---|---|---|---|---|
| L1 | ✅ Forged signature | Attacker signs a token with their own RSA key | Sign-in signature did not verify (#10) | [`4f280d3d97…`](https://stellar.expert/explorer/testnet/tx/4f280d3d97aa9ff46922194caa06e522c22eee9fa8c70eef52b5f4fb176ccec7) |
| L2 | ✅ Edited token | Takes Alice's real token and changes the email inside it | Sign-in signature did not verify (#10) | [`7431ac61d7…`](https://stellar.expert/explorer/testnet/tx/7431ac61d77a63e376d306b13f8ce8dd3bbd0f16544d119ce156f53fe75a15b6) |
| L3 | ✅ alg:none token | Header says alg none and the signature is blank | Sign-in signature did not verify (#10) | [`07a0f0713c…`](https://stellar.expert/explorer/testnet/tx/07a0f0713c6ad8ef309f5efb09ea09deb72c04db8c26a9022e8a424a90711b04) |
| L4 | ✅ Unknown signing key | Points at a key id the contract never registered | Unknown signing key (kid). Run the key sync. (#4) | [`59d3bde66c…`](https://stellar.expert/explorer/testnet/tx/59d3bde66c349510224a4f1c27f39b77c9eca6c0fc952eda4d4bbba1f94dfd74) |
| L5 | ✅ Key id swap | Verified with one key but the header names another | Token key id does not match (#20) | [`380663c859…`](https://stellar.expert/explorer/testnet/tx/380663c859efcd4fa860544ef6e0b2bf6c71f6883e0489c45c4a47d7e33bb564) |
| L6 | ✅ Token for another app | Real signature, but issued to a different client ID | Token was issued for a different app (#13) | [`e316ba0c4d…`](https://stellar.expert/explorer/testnet/tx/e316ba0c4ddfd8db705d9a16b894b0de2f676b963d4b63fd099ed24c162a131a) |
| L7 | ✅ Wrong issuer | Token claims to come from someone other than Google | Token issuer not accepted for this key (#12) | [`17b1afa802…`](https://stellar.expert/explorer/testnet/tx/17b1afa80214b810a6479bfcb82b590cccbbdc51c3384180cb9de004953306e7) |
| L8 | ✅ Expired token | A sign-in that expired 10 minutes ago | Sign-in token expired, sign in again (#14) | [`ae62a47544…`](https://stellar.expert/explorer/testnet/tx/ae62a47544a2fe32993506c069a1534d101d0886b7e2e0563c5220d1f22f2922) |
| L9 | ✅ Token from the future | Issued an hour from now | Token is not valid yet (#15) | [`0aade82442…`](https://stellar.expert/explorer/testnet/tx/0aade8244223b0bca93aa2fd86b14a0e90258a5065dc28a7fc5b546808c0d38d) |
| L10 | ✅ Unverified email | Google says the email is not verified | Provider says this email is not verified (#16) | [`9273c8001d…`](https://stellar.expert/explorer/testnet/tx/9273c8001d9e80886a4d29ce7b08dcec1fb12a7ead47472a1e7f9a77214dac7a) |
| L11 | ✅ Stolen token | Alice's real token, used with the attacker's session key | Token is not bound to this session key (#17) | [`fdcba24436…`](https://stellar.expert/explorer/testnet/tx/fdcba24436cf896de4d767f29e85c41bdf4bbbe71bc41451e5b3f9d02319bcf6) |
| L12 | ✅ Replayed sign-in | Sends Alice's already-used token again | This sign-in was already used (#18) | [`7ba159157b…`](https://stellar.expert/explorer/testnet/tx/7ba159157bb33c964a80e969d8d6f6234118d1eade6ecaef75cb19865b58087b) |
| A1 | ✅ Relayer forges a claim | Relayer signs Alice's claim with its own key | Session signature did not verify | [`c524362fe7…`](https://stellar.expert/explorer/testnet/tx/c524362fe780cf8b7eeb8bd88a8071d37e31e585f0f2ab4485bec6acfec7c9ce) |
| A2 | ✅ Claim someone else's gift | Alice, signed in, claims the gift sent to Bob | This gift was sent to a different email (#24) | [`96b7fe0100…`](https://stellar.expert/explorer/testnet/tx/96b7fe0100e0ee705b3320ac34fa9cd05e649db71c5578d39775ee75ee0fba1e) |
| A3 | ✅ Act without signing in | Claims with an identity that has no session | No session, sign in first (#21) | [`49ff6cd5e0…`](https://stellar.expert/explorer/testnet/tx/49ff6cd5e030c1f6fc9197df0900bd7e9bdb8062c9c6a352a001754926ea660d) |
| A4 | ✅ Replayed action signature | Resends Alice's used claim signature | Session signature did not verify | [`9798f2185e…`](https://stellar.expert/explorer/testnet/tx/9798f2185ec6da1dc352d18dc0f6cd60b7fdf1be4a3547ce7b372c11d636f5b8) |
| A5 | ✅ Double claim | Alice signs a fresh claim for a gift she already took | Gift already claimed or refunded (#25) | [`2d97394dd1…`](https://stellar.expert/explorer/testnet/tx/2d97394dd1730fd929797705326b99e27089b24fc5b88637665f08a3f33c3437) |
| A6 | ✅ Relayer redirects a withdrawal | Alice signs 1 XLM to her wallet; relayer swaps in its own address | Session signature did not verify | [`463c1503cb…`](https://stellar.expert/explorer/testnet/tx/463c1503cb4bb781d9a0d59425dfe9c137b406146f4aa3ec35741840928fef12) |
| A7 | ✅ Drain past the daily limit | Withdraws 3 XLM when Google-only spending is capped at 2 XLM a day | Daily limit reached (#30) | [`c566e680c9…`](https://stellar.expert/explorer/testnet/tx/c566e680c94d8419c211aa4a9407067142412ccbf2146268e374889229a01031) |
| A8 | ✅ Relayer changes who gets paid | Alice pays Bob; relayer swaps Bob's email for Mallory's | Session signature did not verify | [`83ad259e7d…`](https://stellar.expert/explorer/testnet/tx/83ad259e7d0404995ff7787ce4c6db41628b347d54f316445688be20ee17f6bc) |
| A9 | ✅ Spend more than the balance | Pays 6 XLM from a 5 XLM balance | Not enough balance (#28) | [`4be0268f3c…`](https://stellar.expert/explorer/testnet/tx/4be0268f3c7b0b475b4b9424237832729b1b7d0ca162353b4e59eed860a2922e) |
| A10 | ✅ Attacker registers their own 'Google' key | Calls set_key without the admin's signature | Missing the admin's signature | [`d5a3b68703…`](https://stellar.expert/explorer/testnet/tx/d5a3b68703db989f92ae99a6186614f9e6aedb631e86ddd92653cf84a40d5da1) |
| A11 | ✅ Gift above the beta cap | A wallet tries to send 11 XLM when the cap is 10 XLM | Invalid amount (#29) | [`4765e4faef…`](https://stellar.expert/explorer/testnet/tx/4765e4faef1c5084b45c3f485010bd50f7e2f273a34dd6e7b7aa237a50cdbb1d) |
| B1 | ✅ Relayer edits a bulk payout | Alice signs a 2-person payout; relayer swaps Carol for Mallory | Session signature did not verify | [`eaf8207826…`](https://stellar.expert/explorer/testnet/tx/eaf82078266a334cd1e6c7f471e02fb7a62f0062544654f7c4eb03bb0f62ccfc) |
| P1 | ✅ Stolen Google login swaps the passkey | With only Alice's Google session, registers the attacker's passkey | Passkey approval required (#34) | [`a4fa7c1231…`](https://stellar.expert/explorer/testnet/tx/a4fa7c1231966741c7d3695014f0fda5e8ddfa8d698604626abe10c3ff650a23) |
| P2 | ✅ Attacker's own passkey | Tries to replace Alice's passkey, confirming with the attacker's passkey | Session signature did not verify | [`32a2fb3d06…`](https://stellar.expert/explorer/testnet/tx/32a2fb3d06b32b320e31aa439eafaa8e18ee3a7f8b2eadc3896da2fde0d8e98a) |
| P3 | ✅ Phished passkey approval | A passkey approval for a different action, reused for a 3 XLM withdrawal | Passkey approval does not match this action (#35) | [`3078250e19…`](https://stellar.expert/explorer/testnet/tx/3078250e19e6c2b5b96534f0afe49f7af10eddc10c746179079b9e952fc1b02c) |
| M1 | ✅ Microsoft key, Google issuer | A token signed with the Microsoft key that claims to come from Google | Token issuer not accepted for this key (#12) | [`345f2e779d…`](https://stellar.expert/explorer/testnet/tx/345f2e779d02ac18c14cad701fce64cb0b1c7d2696ae897be9f39b677d3c057e) |
| M2 | ✅ Work or school tenant | A Microsoft token from an organisation tenant, not personal accounts | Token issuer not accepted for this key (#12) | [`5d94c651c7…`](https://stellar.expert/explorer/testnet/tx/5d94c651c7edd0f689a94b15850298cb6eb3bd3d672c4af0872fdf8a09cc1842) |
| M3 | ✅ Microsoft says unverified | A Microsoft token that explicitly says email_verified: false | Provider says this email is not verified (#16) | [`95041cfa0c…`](https://stellar.expert/explorer/testnet/tx/95041cfa0c681ee3b7ec170263a1fc19bc747d6c97ca6b9587d2d58bb9626522) |
| C1 | ✅ Bridge message for someone else | A CCTP message whose hook names another contract | Bridge message is not for this contract (#38) | [`c4b18005f0…`](https://stellar.expert/explorer/testnet/tx/c4b18005f09d7c4015fb4c9019c17439a3ed53cb976c5d4074e64ee128b3533c) |
| C2 | ✅ Forged Circle attestation | A CCTP message naming Gmail Pay, with a made-up attestation | Circle's forwarder refused the attestation (#7302) | [`a3c9ca7788…`](https://stellar.expert/explorer/testnet/tx/a3c9ca77880f19e7bf9c42352c3dc2a1f3129320d740e062e97436c689e3eb52) |

Honest steps in the same run (these succeed):

- Wallet sends 5 XLM to alice@example.com: [`72af38cdf4…`](https://stellar.expert/explorer/testnet/tx/72af38cdf40c464cdad071a10a42002859cae705e40d1375d62cac0e1a939a3c)
- Wallet sends 3 XLM to bob@example.com: [`127c71ef68…`](https://stellar.expert/explorer/testnet/tx/127c71ef681781d00303da297ad623e1efaed60cecb71c97b969ff97d3611743)
- Alice signs in (contract verifies the RS256 token): [`ec37bbd85d…`](https://stellar.expert/explorer/testnet/tx/ec37bbd85df0a913bdc1b99c7d413aaa8bcce3ca9c3f8f1d1215474b2bad98c9)
- Alice claims her 5 XLM gift (signed with her session key): [`0d366a3a3a…`](https://stellar.expert/explorer/testnet/tx/0d366a3a3af79be97f63f2fd6daaad8dc858889213d232604098a3557a3cc27c)
- Alice withdraws 1 XLM to a Stellar wallet (within the limit): [`70b04cba3d…`](https://stellar.expert/explorer/testnet/tx/70b04cba3da40adef9b325b9f244087a873817fcde764fa3a07c539da281f911)
- Alice adds a passkey (registered on-chain): [`ebca7e701a…`](https://stellar.expert/explorer/testnet/tx/ebca7e701aa345b0469d46860a93f9f69984d56ce7c791817deda2d8386f36e5)
- Alice withdraws 3 XLM, above the 2 XLM Google-only limit, with Google + passkey: [`8ad157354c…`](https://stellar.expert/explorer/testnet/tx/8ad157354c249f460b0ec7879c839c7b72e8972e96a4bcc146a7768a6672cd60)
- Ada signs in with a Microsoft personal account (ada@outlook.com): [`775e231304…`](https://stellar.expert/explorer/testnet/tx/775e231304cfd93300d7ebd1ff242e67605742f806b208d949902a5c1cd57ebd)

### Google Signer on a real OpenZeppelin smart account

Smart account [`CDYHPYBWEI6XFBXI3SUA7QIJJ7O5FCCDNYF47W2G3KPJPH7IIAH7PZGL`](https://stellar.expert/explorer/testnet/contract/CDYHPYBWEI6XFBXI3SUA7QIJJ7O5FCCDNYF47W2G3KPJPH7IIAH7PZGL) (OpenZeppelin stellar-accounts 0.8) has one signer: `Signer::External(google-signer, sub)`, verifier [`CDLZJJIZ5JMJQNRKAFKOQV3E6CGIBOYVCAZZZFURB6IRRVGXRUAZ7VQB`](https://stellar.expert/explorer/testnet/contract/CDLZJJIZ5JMJQNRKAFKOQV3E6CGIBOYVCAZZZFURB6IRRVGXRUAZ7VQB). This lab verifier trusts the test key, so tokens can be minted; the production verifier registers Google's keys.

| Step | Transaction | Result |
|---|---|---|
| Wallet funds the Google smart account with 5 XLM | [`1627e8e3da…`](https://stellar.expert/explorer/testnet/tx/1627e8e3da0b028cedd2c4e27e0892d6d5b1d29c3cb6f40ab9aa2d4e3f8b66a7) | SUCCESS |
| ✅ Google sign-in authorises a 2 XLM transfer out of the smart account | [`415aaac7e8…`](https://stellar.expert/explorer/testnet/tx/415aaac7e8d2134e5b65fc66ee18266fdc4d651ee65bd1fda0a1d60f7f93f1fe) | SUCCESS |
| ✅ Attack: token for a 0.1 XLM payment reused for 3 XLM | [`2f521352af…`](https://stellar.expert/explorer/testnet/tx/2f521352afab8d702a04ac23506dc47ce63ff83eea335d37e168584131af9535) | refused (HostError: Error(Auth, InvalidAction)) · on-chain FAILED |
| ✅ Attack: another Google user's token | [`edbcb97112…`](https://stellar.expert/explorer/testnet/tx/edbcb97112e5e10873c55be40d455d3f5c3b4fe4fc319564ff0f1b84c985f0c7) | refused (HostError: Error(Auth, InvalidAction)) · on-chain FAILED |
| ✅ Attack: no signature at all | [`7a2294d3b9…`](https://stellar.expert/explorer/testnet/tx/7a2294d3b9d0231d065a58e727c407a9c8c630eaf02f6e4386ac7bd049af8f76) | refused (HostError: Error(Auth, InvalidAction)) · on-chain FAILED |

### Live run with real Google accounts (USDC, testnet)

Two demo Google accounts (`gmailpay.demo1@gmail.com`, `gmailpay.demo2@gmail.com`) used the hosted app; every step below is a real transaction.

| Step | Transaction |
|---|---|
| Real Google sign-in, RS256 verified by the contract ([re-check it in your browser](https://gmailpay.onrender.com/verify.html?tx=60026bad674b65dc2175c56548e6358600ab4c19b8b708734566f2d0b3481841)) | [`60026bad67…`](https://stellar.expert/explorer/testnet/tx/60026bad674b65dc2175c56548e6358600ab4c19b8b708734566f2d0b3481841) |
| Free test gift sent to an email | [`631e9668f6…`](https://stellar.expert/explorer/testnet/tx/631e9668f61d19b0fd95068f56afca353bffa662a73ae087307042adc58f2f73) |
| Gift claimed with the session key | [`f70e7048bd…`](https://stellar.expert/explorer/testnet/tx/f70e7048bd11a776ab302cd36e9ed7c0c975a0cb0f1f66c6e77974c354500c60) |
| Pay another email from the Gmail Pay balance | [`ecb1e1ee9d…`](https://stellar.expert/explorer/testnet/tx/ecb1e1ee9d4c0f4e90dbaac564a3602fee0c4734a8d15c8a34a3c49961d03e41) |
| Bulk payout to several emails in one transaction | [`ac06eef319…`](https://stellar.expert/explorer/testnet/tx/ac06eef319404354f6b91f84527a12107e51191f3546e86c034b47c8a4929f2b) |
| Withdraw to a Stellar wallet | [`9700217182…`](https://stellar.expert/explorer/testnet/tx/97002171822369013c4fba65d9402fea197fe104c4f15a97a92e67d9a23e6b36) |
| Withdraw approved with Google + passkey | [`da5f27820b…`](https://stellar.expert/explorer/testnet/tx/da5f27820bf13a32803e2e750f360744a62afe16bb7b604c8b1e937d53a1dd34) |
| Cash-out 1/3: sponsored temporary account for the session key | [`4781cd5e01…`](https://stellar.expert/explorer/testnet/tx/4781cd5e01949a2c95b2435b930c7e17d9d43567b2614b4a2f300bdd8639c668) |
| Cash-out 2/3: 1 USDC moved out of Gmail Pay into it | [`d2edd94bb6…`](https://stellar.expert/explorer/testnet/tx/d2edd94bb6198b0fc71e550adb8bdb32d013ab6a348df512ad6c1d5bb9c83efc) |
| Cash-out 3/3: paid Stellar's test anchor with its memo (SEP-24 payout completed, 0.9 USD after a 0.1 fee) | [`7aad38e20a…`](https://stellar.expert/explorer/testnet/tx/7aad38e20a7edf83af80209236506b0225b856b932045939a24b8d93fac33ce4) |

### Tests

- **59 contract tests** (`cargo test`): every attack above, plus passkeys, bulk pay, Microsoft and CCTP (with a stand-in for Circle's forwarder).
- **Google Signer: 12 tests inside a real OpenZeppelin smart account** (`contracts/google-signer`), and 5 for the deployable account (`contracts/google-account`).
- The Attack Lab's own tokens and passkey approvals are checked against the contract in Rust before they go to testnet.
- RSA maths checked against Python `cryptography`; browser and relayer encoders checked byte-for-byte against values exported from the contract tests (`node web/core.test.mjs`, `pytest relayer`).
- **17 relayer tests** against a fake network: each endpoint builds exactly the contract call the contract expects, plus free test gifts and their limits, live numbers, reading a sign-in back out of a real transaction envelope, browser signatures that survive serialization, and the anchor request format.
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
- **Hosted on Render's free plan.** After about 15 idle minutes the server sleeps; the first visit wakes it in under a minute.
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

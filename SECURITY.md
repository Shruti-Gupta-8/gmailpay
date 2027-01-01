# Security model

Gmail Pay is an **unaudited beta on Stellar testnet**. Amounts are capped. This page says what the system trusts, what it defends against and how, and what it doesn't protect yet. Every defence below links to a test or an on-chain Attack Lab result you can check.

## What's being protected

| Asset | Where it lives |
|---|---|
| Gifts waiting for an email | Contract storage, keyed by `sha256(lowercase email)` |
| A signed-in user's balance | Contract storage, keyed by `identity = sha256(provider ":" sub)` |
| Who may act for an identity | A one-hour ed25519 session key, plus an optional passkey (P-256) |
| Which signing keys count as "Google" or "Microsoft" | Contract storage, set by the admin |

## Who we trust, and for what

| Party | Trusted to | If they misbehave |
|---|---|---|
| **Google / Microsoft** | Sign ID tokens only for the real account owner | They could sign a login for any account. The daily Google-only limit caps what a login alone can move, and a passkey is needed above it and to change signers. |
| **Admin key** | Register the providers' public signing keys | A fake key lets someone forge logins. Today one admin key does this; multi-party approval with a delay is the next step. |
| **Relayer** | Pay fees and submit transactions | Nothing else. It can't sign for users, change amounts or recipients, or replay actions (see A1, A4, A6, A8, B1). If it goes down, the money stays safe in the contract. |
| **Browser** | Hold the session key and build the digests it signs | The digest is computed in the page from the network, contract, identity, action, sequence number and exact payload, so the relayer can't substitute a different action. |
| **Circle (CCTP)** | Attest burns on the source chain | A forged attestation is refused by Circle's forwarder (C2), and a message for another recipient is refused by the contract (C1). |

## Defences, with proof

**Sign-in (contract checks every token on-chain)**
- RSA-2048 PKCS#1 v1.5 SHA-256 signature verified in Wasm against a registered key. Forged, edited and `alg:none` tokens are refused (Attack Lab L1–L3).
- Key id must be registered and match the key used (L4, L5).
- `aud` must be our client id, `iss` must be the provider's issuer, and the email must be verified (L6, L7, L10, M1–M3).
- `exp` and `iat`/`nbf` are checked against the ledger time (L8, L9).
- The `nonce` must equal `sha256(network id ‖ contract ‖ session key)`, so a token only opens a session for the key, network and contract it was made for. A stolen token is useless elsewhere (L11).
- Each token can be used once (L12).

**Actions (claim, pay, bulk pay, withdraw, passkey changes)**
- Signed by the session key over `sha256(network id ‖ contract ‖ identity ‖ action ‖ sequence ‖ payload)`. Changing anything breaks the signature (A1, A4, A6, A8, B1).
- A sequence number per identity makes every signature single-use (A4).
- Gifts can only be claimed by the identity whose verified email hashes to the gift's email hash (A2), and only once (A5).
- No session, no action (A3).

**Money limits**
- A per-gift cap and a daily Google-only spending limit (A7, A11). Balances can't go negative (A9).
- **Passkey:** above the daily limit, and for adding or replacing a passkey, the contract also needs a WebAuthn assertion whose challenge is the action digest, with the user-present flag set and a low-S P-256 signature verified by the host. A stolen Google login can't swap the passkey (P1), an attacker's own passkey doesn't count (P2), and an assertion for a different action is refused (P3).

**Admin**
- Only the admin can register signing keys (A10).

**Free test gifts (testnet only)**
- Turned on only when a demo wallet key is configured and the network is testnet. Fixed small amount, one per email per day, three per IP per day, and a daily total. The gifts come from the demo wallet, not from the contract or other users.

## Run the checks yourself

```bash
./scripts/attack_lab.sh          # 32 attacks on testnet, each a real failed transaction -> attack-lab/RESULTS.md
./scripts/smart_account_lab.sh   # Google Signer on an OpenZeppelin smart account, with 3 forgery attempts
cargo test --workspace           # 59 contract tests, including the Attack Lab vectors
```

The same tests run on every push in GitHub Actions (see the CI badge in the README).

## Known gaps

- **Unaudited.** Don't use it with real money.
- **Privacy:** the ID token is posted in the login transaction, so the email and the provider's account id are public on-chain. Gift email hashes can be guessed for common addresses. A zero-knowledge proof of the token would fix this.
- **Single admin key** for provider keys. Planned: multi-party approval and a public delay before a new key counts, with the ability to revoke.
- **Passkey origin is not pinned on-chain.** The contract checks that the passkey signed this exact action and that a user was present, not which website asked. Planned: store the relying-party id hash.
- **Provider key rotation** relies on running the key sync script. If Google rotates keys before the sync, sign-ins fail (safely) until the new key is registered.
- **Relayer availability:** if the relayer is down, nobody loses money, but users can't act until it's back or they run their own relayer.
- The free-test-gift limits are kept in the relayer's memory and reset when it restarts.

## Reporting a problem

Open a GitHub issue with "security" in the title, or contact the maintainer through the DoraHacks project page. Please don't include working exploits against other people's accounts. This is testnet software, so there is no bounty.

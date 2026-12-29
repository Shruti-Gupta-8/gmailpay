#!/usr/bin/env python3
"""Google Signer on testnet: an OpenZeppelin smart account (contracts/google-account) controlled by a
Google account through the google-signer verifier (contracts/google-signer).

Like the Attack Lab, the verifier here trusts the TEST key, so the script can mint sign-in tokens. It
  1. funds the smart account with 5 XLM,
  2. moves 2 XLM out of it, authorised only by a "Google" token whose nonce is the auth digest,
  3. tries three attacks (token for a smaller payment, another Google user, no signature).
Writes ../attack-lab/SMART_ACCOUNT.md.
"""
import hashlib
import json
import os
import time
from pathlib import Path

from stellar_sdk import Address, Keypair, Network, SorobanServer, TransactionBuilder, scval, xdr as sxdr
from stellar_sdk.auth import _get_address_credentials, build_authorization_preimage
from stellar_sdk.exceptions import PrepareTransactionException
from stellar_sdk.soroban_rpc import GetTransactionStatus, SendTransactionStatus

import core
from attack_lab import Minter, ROOT

LAB_CLIENT_ID = "attack-lab.apps.googleusercontent.com"
LAB_KID = "attack-lab-test-key"
SUB = "100000000000000000777"
XLM = 10_000_000

RPC = os.environ.get("STELLAR_RPC_URL", "https://soroban-testnet.stellar.org")
PASS = os.environ.get("STELLAR_NETWORK_PASSPHRASE", Network.TESTNET_NETWORK_PASSPHRASE)
EXPLORER = os.environ.get("EXPLORER_URL", "https://stellar.expert/explorer/testnet")
ACCOUNT = os.environ["GOOGLE_ACCOUNT_LAB_ID"]
VERIFIER = os.environ["GOOGLE_SIGNER_LAB_ID"]
XLM_SAC = os.environ["XLM_SAC_ID"]
relayer = Keypair.from_secret(os.environ["GMAILPAY_RELAYER_SECRET"])
sender = Keypair.from_secret(os.environ["GMAILPAY_SENDER_SECRET"])
server = SorobanServer(RPC)
net_id = hashlib.sha256(PASS.encode()).digest()
m = Minter(net_id, ACCOUNT, client_id=LAB_CLIENT_ID, kid=LAB_KID, sub=SUB)


def tx(contract, fn, args, source):
    return (TransactionBuilder(server.load_account(source.public_key), PASS, base_fee=1_000_000)
            .append_invoke_contract_function_op(contract, fn, args).set_timeout(120).build())


def submit(t, source):
    t.sign(source)
    sent = server.send_transaction(t)
    if sent.status == SendTransactionStatus.ERROR:
        return sent.hash, "rejected"
    for _ in range(60):
        r = server.get_transaction(sent.hash)
        if r.status != GetTransactionStatus.NOT_FOUND:
            return sent.hash, r.status.value
        time.sleep(1)
    return sent.hash, "timeout"


def signer_scval():
    # Signer::External(verifier, key_data = sub)
    return scval.to_vec([scval.to_symbol("External"), scval.to_address(VERIFIER), scval.to_bytes(SUB.encode())])


def creds(entry: sxdr.SorobanAuthorizationEntry) -> sxdr.SorobanAddressCredentials:
    """Address credentials, in either the classic or the address-bound (CAP-71) format."""
    c = _get_address_credentials(entry.credentials)
    if c is None:
        raise SystemExit("simulation returned source-account credentials; expected the smart account")
    return c


def auth_digest(entry: sxdr.SorobanAuthorizationEntry, expiration: int) -> bytes:
    # The SDK builds the right preimage for the entry's credential format.
    pre = build_authorization_preimage(entry, expiration, PASS)
    payload = hashlib.sha256(pre.to_xdr_bytes()).digest()
    preimage = scval.to_struct({"account": scval.to_address(ACCOUNT), "context_rule_ids": scval.to_vec([scval.to_uint32(0)]),
                                "signature_payload": scval.to_bytes(payload)})
    return hashlib.sha256(preimage.to_xdr_bytes()).digest()


def google_sig_data(nonce_hex: str, sub: str = SUB) -> bytes:
    si, sig = m.token(m.claims(b"\x00" * 32, int(time.time()), sub=sub, nonce=nonce_hex))
    v = scval.to_struct({"kid": scval.to_string(LAB_KID), "signature": scval.to_bytes(sig), "signing_input": scval.to_bytes(si)})
    return v.to_xdr_bytes()


def transfer_from_account(amount: int, sign_for_amount: int | None = None, sub: str = SUB, sign=True):
    """Builds account -> sender transfer; signs the auth entry with a Google token; submits."""
    args = [scval.to_address(ACCOUNT), scval.to_address(sender.public_key), scval.to_int128(amount)]
    sim = server.simulate_transaction(tx(XLM_SAC, "transfer", args, relayer))
    if sim.error:
        return None, f"simulation: {core.explain(sim.error)}"
    entry = sxdr.SorobanAuthorizationEntry.from_xdr(sim.results[0].auth[0])
    expiration = server.get_latest_ledger().sequence + 100
    if sign:
        digest_entry = entry
        if sign_for_amount is not None:  # the token was obtained for a different (smaller) payment
            other = server.simulate_transaction(tx(XLM_SAC, "transfer", args[:2] + [scval.to_int128(sign_for_amount)], relayer))
            digest_entry = sxdr.SorobanAuthorizationEntry.from_xdr(other.results[0].auth[0])
            creds(digest_entry).nonce = creds(entry).nonce
        nonce_hex = auth_digest(digest_entry, expiration).hex()
        payload = scval.to_struct({
            "context_rule_ids": scval.to_vec([scval.to_uint32(0)]),
            "signers": sxdr.SCVal(type=sxdr.SCValType.SCV_MAP, map=sxdr.SCMap([
                sxdr.SCMapEntry(key=signer_scval(), val=scval.to_bytes(google_sig_data(nonce_hex, sub)))])),
        })
        creds(entry).signature = payload
    creds(entry).signature_expiration_ledger = sxdr.Uint32(expiration)
    t = (TransactionBuilder(server.load_account(relayer.public_key), PASS, base_fee=1_000_000)
         .append_invoke_contract_function_op(XLM_SAC, "transfer", args, auth=[entry]).set_timeout(120).build())
    try:
        t = server.prepare_transaction(t)  # enforcing simulation runs __check_auth -> real footprint
    except PrepareTransactionException as e:
        # Refused in simulation. Send it anyway (recording footprint) so the refusal is on the ledger.
        sim2 = server.simulate_transaction(tx(XLM_SAC, "transfer", args, relayer))
        t.transaction.soroban_data = sxdr.SorobanTransactionData.from_xdr(sim2.transaction_data)
        t.transaction.soroban_data.resources.instructions = sxdr.Uint32(60_000_000)
        t.transaction.soroban_data.resource_fee = sxdr.Int64(sim2.min_resource_fee * 3 + 5_000_000)
        t.transaction.fee = t.transaction.soroban_data.resource_fee.int64 + 100_000
        h, status = submit(t, relayer)
        return h, f"refused ({core.explain(e.simulate_transaction_response.error)[:80]}) · on-chain {status}"
    h, status = submit(t, relayer)
    return h, status


def main():
    rows = []
    print("Fund the smart account with 5 XLM (from the demo wallet)")
    h, st = submit(server.prepare_transaction(tx(XLM_SAC, "transfer", [scval.to_address(sender.public_key), scval.to_address(ACCOUNT),
                                                                         scval.to_int128(5 * XLM)], sender)), sender)
    rows.append(("Wallet funds the Google smart account with 5 XLM", h, st))
    print(" ", st, f"{EXPLORER}/tx/{h}")
    for title, kw, want in [
        ("Google sign-in authorises a 2 XLM transfer out of the smart account", dict(amount=2 * XLM), "SUCCESS"),
        ("Attack: token for a 0.1 XLM payment reused for 3 XLM", dict(amount=3 * XLM, sign_for_amount=XLM // 10), "refused"),
        ("Attack: another Google user's token", dict(amount=1 * XLM, sub="999999999999999999999"), "refused"),
        ("Attack: no signature at all", dict(amount=1 * XLM, sign=False), "refused"),
    ]:
        print(title, "...", end=" ", flush=True)
        h, st = transfer_from_account(**kw)
        ok = st.startswith(want) or (want == "refused" and "FAILED" in st)
        print(("OK" if ok else "CHECK"), st, f"{EXPLORER}/tx/{h}" if h else "")
        rows.append((("✅ " if ok else "⚠️ ") + title, h, st))
    out = ROOT / "attack-lab"
    out.mkdir(exist_ok=True)
    lines = ["# Google Signer on a real OpenZeppelin smart account (testnet)", "",
             f"Smart account [`{ACCOUNT}`]({EXPLORER}/contract/{ACCOUNT}) (OpenZeppelin stellar-accounts 0.8) has one signer: "
             f"`Signer::External(google-signer, sub)`, verifier [`{VERIFIER}`]({EXPLORER}/contract/{VERIFIER}). "
             "This lab verifier trusts the test key, so tokens can be minted; the production verifier registers Google's keys.", "",
             "| Step | Transaction | Result |", "|---|---|---|"]
    lines += [f"| {t} | " + (f"[`{h[:10]}…`]({EXPLORER}/tx/{h})" if h else "—") + f" | {st} |" for t, h, st in rows]
    (out / "SMART_ACCOUNT.md").write_text("\n".join(lines) + "\n")
    print("\nReport: attack-lab/SMART_ACCOUNT.md")


if __name__ == "__main__":
    main()

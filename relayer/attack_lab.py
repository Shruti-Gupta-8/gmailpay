#!/usr/bin/env python3
"""Gmail Pay Attack Lab: real attacks against a live contract on Stellar testnet.

It runs against a separate copy of the contract that trusts a TEST signing key instead of
Google's, so it can mint sign-in tokens for made-up people (alice@example.com) and then break
them on purpose. Every attack is:
  1. simulated, and the contract's refusal code must be exactly the expected one, then
  2. sent to the network anyway, so a FAILED transaction is on the ledger as proof.

  python attack_lab.py                      # run everything, write ../attack-lab/RESULTS.md
  python attack_lab.py --emit-rust FILE     # write the login attacks as Rust test vectors
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import core

ROOT = Path(__file__).resolve().parent.parent
PEM = ROOT / "contracts/gmailpay/src/testdata/test_key.pem"
KID = "attack-lab-test-key"
CLIENT_ID = "attack-lab.apps.googleusercontent.com"
MS_KID = "attack-lab-ms-key"
MS_CLIENT_ID = "attack-lab-ms-client"
MS_ISS = "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"
WORK_ISS = "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0"
ISS = "https://accounts.google.com"
XLM = 10_000_000
ACT_CLAIM, ACT_WITHDRAW, ACT_LOGOUT, ACT_PAY_EMAIL, ACT_SET_PASSKEY, ACT_REMOVE_PASSKEY, ACT_PAY_MANY = 1, 2, 3, 4, 5, 6, 7


# ------------------------------------------------------------------ pure part (no network)

def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def load_test_key():
    return serialization.load_pem_private_key(PEM.read_bytes(), password=None)


def modulus_hex(key) -> str:
    return key.public_key().public_numbers().n.to_bytes(256, "big").hex()


class Minter:
    """Plays the part of Google, with the test key. Same token shape as Google's ID tokens."""

    def __init__(self, net_id: bytes, contract: str, client_id: str = CLIENT_ID, kid: str = KID,
                 sub: str = "100000000000000000001"):
        self.net_id, self.contract, self.client_id, self.kid, self.sub = net_id, contract, client_id, kid, sub
        self.key = load_test_key()

    def claims(self, session_pub: bytes, now: int, email="alice@example.com", sub=None, **over):
        sub = sub or self.sub
        c = {"iss": ISS, "azp": self.client_id, "aud": self.client_id, "sub": sub, "email": email,
             "email_verified": True, "nonce": core.nonce_for(self.net_id, self.contract, session_pub),
             "nbf": now - 60, "iat": now - 60, "exp": now + 3600, "jti": "lab"}
        c.update(over)
        return c

    def token(self, claims: dict, alg="RS256", kid=None, key=None) -> tuple[bytes, bytes]:
        header = {"alg": alg, "kid": kid or self.kid, "typ": "JWT"}
        si = f"{b64u(json.dumps(header, separators=(',', ':')).encode())}.{b64u(json.dumps(claims, separators=(',', ':')).encode())}"
        sig = (key or self.key).sign(si.encode(), padding.PKCS1v15(), hashes.SHA256())
        return si.encode(), sig


class Passkey:
    """A WebAuthn passkey (P-256), as a phone or laptop would hold it."""
    N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pub = self.key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        self.cred_id = os.urandom(16)

    def assert_(self, challenge: bytes, typ="webauthn.get") -> dict:
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        ad = hashlib.sha256(b"localhost").digest() + b"\x05" + (1).to_bytes(4, "big")
        cd = json.dumps({"type": typ, "challenge": b64u(challenge), "origin": "http://localhost:3000", "crossOrigin": False},
                        separators=(",", ":")).encode()
        r, s_ = decode_dss_signature(self.key.sign(ad + hashlib.sha256(cd).digest(), ec.ECDSA(hashes.SHA256())))
        s_ = min(s_, self.N - s_)  # Soroban accepts low-s only
        return {"authenticator_data": ad, "client_data_json": cd, "signature": r.to_bytes(32, "big") + s_.to_bytes(32, "big")}


def act_digest(net_id: bytes, contract: str, identity: bytes, action: int, seq: int, payload: bytes) -> bytes:
    return hashlib.sha256(net_id + core.address_xdr(contract) + identity + action.to_bytes(4, "big")
                          + seq.to_bytes(8, "big") + payload).digest()


def i128(v: int) -> bytes:
    return v.to_bytes(16, "big", signed=True)


def login_cases(m: Minter, now: int, alice_pub: bytes, attacker_pub: bytes):
    """The honest login first, then sign-in attacks. Each: (id, title, how, kid, signing_input, sig, session_pub, code)."""
    rogue = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ok = m.claims(alice_pub, now)
    si_ok, sig_ok = m.token(ok)
    hdr, body = si_ok.split(b".")
    tampered = json.loads(base64.urlsafe_b64decode(body + b"=" * (-len(body) % 4)))
    tampered["email"] = "victim@example.com"
    si_tampered = hdr + b"." + b64u(json.dumps(tampered, separators=(",", ":")).encode()).encode()
    none_hdr = b64u(json.dumps({"alg": "none", "kid": m.kid}, separators=(",", ":")).encode())
    none_si = (none_hdr + "." + body.decode()).encode()
    c = []
    add = lambda *a: c.append(a)
    add("honest", "Honest sign-in", "Valid token, bound to Alice's session key", m.kid, si_ok, sig_ok, alice_pub, 0)
    add("L1", "Forged signature", "Attacker signs a token with their own RSA key", m.kid,
        *m.token(m.claims(attacker_pub, now), key=rogue), attacker_pub, 10)
    add("L2", "Edited token", "Takes Alice's real token and changes the email inside it", m.kid,
        si_tampered, sig_ok, alice_pub, 10)
    add("L3", "alg:none token", "Header says alg none and the signature is blank", m.kid,
        none_si, b"\x00" * 256, alice_pub, 10)
    add("L4", "Unknown signing key", "Points at a key id the contract never registered", "rogue-key-id",
        *m.token(m.claims(attacker_pub, now), kid="rogue-key-id", key=rogue), attacker_pub, 4)
    add("L5", "Key id swap", "Verified with one key but the header names another", m.kid,
        *m.token(m.claims(attacker_pub, now), kid="other-key-id"), attacker_pub, 20)
    add("L6", "Token for another app", "Real signature, but issued to a different client ID", m.kid,
        *m.token(m.claims(attacker_pub, now, aud="evil-app.apps.googleusercontent.com",
                          azp="evil-app.apps.googleusercontent.com")), attacker_pub, 13)
    add("L7", "Wrong issuer", "Token claims to come from someone other than Google", m.kid,
        *m.token(m.claims(attacker_pub, now, iss="https://evil.example.com")), attacker_pub, 12)
    add("L8", "Expired token", "A sign-in that expired 10 minutes ago", m.kid,
        *m.token(m.claims(attacker_pub, now, iat=now - 4200, nbf=now - 4200, exp=now - 600)), attacker_pub, 14)
    add("L9", "Token from the future", "Issued an hour from now", m.kid,
        *m.token(m.claims(attacker_pub, now, iat=now + 3600, nbf=now + 3600, exp=now + 7200)), attacker_pub, 15)
    add("L10", "Unverified email", "Google says the email is not verified", m.kid,
        *m.token(m.claims(attacker_pub, now, email_verified=False)), attacker_pub, 16)
    add("L11", "Stolen token", "Alice's real token, used with the attacker's session key", m.kid,
        si_ok, sig_ok, attacker_pub, 17)
    return c


def emit_rust(path: str, contract: str, now: int):
    """Login attacks as Rust vectors, so `cargo test` checks this script's tokens against the real contract."""
    m = Minter(b"\x00" * 32, contract, client_id="test-client.apps.googleusercontent.com", kid="test-kid")
    alice, attacker = bytes([31]) * 32, bytes([32]) * 32  # ed25519 public keys are just bytes to login()
    lines = ["// Generated by relayer/attack_lab.py --emit-rust. TEST KEY ONLY.", "#[allow(dead_code)]",
             f'pub const LAB_CONTRACT: &str = "{contract}";', f"pub const LAB_NOW: u64 = {now};",
             "pub const LAB_CASES: &[(&str, &str, &[u8], &[u8], [u8; 32], u32)] = &["]
    for cid, _t, _h, kid, si, sig, pub, code in login_cases(m, now, alice, attacker):
        lines.append(f'    ("{cid}", "{kid}", &{list(si)}, &{list(sig)}, {list(pub)}, {code}),')
    lines.append("];")
    # Microsoft provider (the Rust test registers it as provider 1 with these values).
    msm = Minter(b"\x00" * 32, contract, client_id="11111111-2222-3333-4444-555555555555", kid="ms-test-kid",
                 sub="AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ")
    base = lambda **o: {k: v for k, v in {**msm.claims(alice, now, email="ada@outlook.com"), "iss": MS_ISS, **o}.items() if k != "email_verified"}
    ms_cases = [("ms-honest", base(), 0), ("M1", base(iss=ISS), 12), ("M2", base(iss=WORK_ISS), 12), ("M3", {**base(), "email_verified": False}, 16)]
    lines.append("pub const LAB_MS_CASES: &[(&str, &[u8], &[u8], [u8; 32], u32)] = &[")
    for cid, cl, code in ms_cases:
        si, sig = msm.token(cl)
        lines.append(f'    ("{cid}", &{list(si)}, &{list(sig)}, {list(alice)}, {code}),')
    lines.append("];")
    # A passkey assertion exactly as the lab sends it, over a fixed challenge.
    pk = Passkey()
    a = pk.assert_(bytes([9]) * 32)
    lines.append(f"pub const LAB_PK_PUB: [u8; 65] = {list(pk.pub)};")
    for k in ("authenticator_data", "client_data_json", "signature"):
        lines.append(f"pub const LAB_PK_{k.upper()}: &[u8] = &{list(a[k])};")
    Path(path).write_text("\n".join(lines) + "\n")
    print(f"wrote {path}")


# ------------------------------------------------------------------ network part

def run():
    from stellar_sdk import Address, Keypair, SorobanServer, TransactionBuilder, scval, xdr as sxdr
    from stellar_sdk.exceptions import PrepareTransactionException
    from stellar_sdk.soroban_rpc import GetTransactionStatus, SendTransactionStatus

    rpc = os.environ.get("STELLAR_RPC_URL", "https://soroban-testnet.stellar.org")
    passphrase = os.environ.get("STELLAR_NETWORK_PASSPHRASE", "Test SDF Network ; September 2015")
    explorer = os.environ.get("EXPLORER_URL", "https://stellar.expert/explorer/testnet")
    contract = os.environ["GMAILPAY_ATTACK_CONTRACT_ID"]
    relayer = Keypair.from_secret(os.environ["GMAILPAY_RELAYER_SECRET"])
    sender = Keypair.from_secret(os.environ["GMAILPAY_SENDER_SECRET"])
    admin = os.environ["GMAILPAY_ADMIN_ADDRESS"]
    server = SorobanServer(rpc)
    net_id = core.network_id(passphrase)
    m = Minter(net_id, contract, sub=f"1{int(time.time())}")  # a fresh Alice each run, so reruns start clean
    results = []

    def tx(fn, args, source=relayer, base_fee=100):
        acct = server.load_account(source.public_key)
        return (TransactionBuilder(acct, passphrase, base_fee=base_fee)
                .append_invoke_contract_function_op(contract, fn, args).set_timeout(120).build())

    def send(t):
        for _ in range(5):
            sent = server.send_transaction(t)
            if sent.status != SendTransactionStatus.TRY_AGAIN_LATER:
                return sent
            time.sleep(3)
        return sent

    def wait(h):
        for _ in range(60):
            r = server.get_transaction(h)
            if r.status != GetTransactionStatus.NOT_FOUND:
                return r
            time.sleep(1)
        raise SystemExit(f"timed out waiting for {h}")

    def honest(fn, args, source=relayer):
        """A normal call that must succeed. Returns (hash, return value, soroban data)."""
        try:
            t = server.prepare_transaction(tx(fn, args, source))
        except PrepareTransactionException as e:
            raise SystemExit(f"honest {fn} was refused: {core.explain(e.simulate_transaction_response.error)}")
        t.sign(source)
        sent = send(t)
        if sent.status == SendTransactionStatus.ERROR:
            raise SystemExit(f"honest {fn} rejected by the network: {sent.error_result_xdr}")
        r = wait(sent.hash)
        if r.status != GetTransactionStatus.SUCCESS:
            raise SystemExit(f"honest {fn} failed: {explorer}/tx/{sent.hash}")
        meta = sxdr.TransactionMeta.from_xdr(r.result_meta_xdr)
        inner = meta.v4 or meta.v3
        rv = inner.soroban_meta.return_value if inner and inner.soroban_meta else None
        return sent.hash, (scval.to_native(rv) if rv is not None else None), t.transaction.soroban_data

    def view(fn, args):
        sim = server.simulate_transaction(tx(fn, args))
        if sim.error:
            raise SystemExit(f"view {fn}: {sim.error}")
        return scval.to_native(sxdr.SCVal.from_xdr(sim.results[0].xdr))

    def twin(fn, args, source=relayer):
        """Footprint and resources of the honest version of a call (simulated, never sent)."""
        sim = server.simulate_transaction(tx(fn, args, source))
        if sim.error:
            raise SystemExit(f"twin {fn} was refused: {core.explain(sim.error)}")
        return sxdr.SorobanTransactionData.from_xdr(sim.transaction_data)

    def key(variant, *vals, durability="PERSISTENT"):
        k = scval.to_vec([scval.to_symbol(variant), *vals])
        return sxdr.LedgerKey(type=sxdr.LedgerEntryType.CONTRACT_DATA, contract_data=sxdr.LedgerKeyContractData(
            contract=Address(contract).to_xdr_sc_address(), key=k,
            durability=getattr(sxdr.ContractDataDurability, durability)))

    def merge(datas, extra=()):
        ro, rw = {}, {}
        for d in datas:
            for k in d.resources.footprint.read_only:
                ro[k.to_xdr()] = k
            for k in d.resources.footprint.read_write:
                rw[k.to_xdr()] = k
        for k in extra:
            ro[k.to_xdr()] = k
        ro = {x: k for x, k in ro.items() if x not in rw}
        res = [d.resources for d in datas]
        resources = sxdr.SorobanResources(
            footprint=sxdr.LedgerFootprint(read_only=list(ro.values()), read_write=list(rw.values())),
            instructions=sxdr.Uint32(min(int(max(r.instructions.uint32 for r in res) * 1.5) + 5_000_000, 100_000_000)),
            disk_read_bytes=sxdr.Uint32(sum(r.disk_read_bytes.uint32 for r in res) + 10_000),
            write_bytes=sxdr.Uint32(sum(r.write_bytes.uint32 for r in res) + 1_000))
        fee = sum(d.resource_fee.int64 for d in datas) * 2 + 2_000_000
        return sxdr.SorobanTransactionData(ext=sxdr.SorobanTransactionDataExt(0), resources=resources,
                                           resource_fee=sxdr.Int64(fee))

    def attack(aid, title, how, fn, args, expect, twins, extra=(), source=relayer, signed_auth=None):
        """Simulate (refusal must match), then send anyway so the refusal is on the ledger."""
        print(f"[{aid}] {title} ...", end=" ", flush=True)
        sim = server.simulate_transaction(tx(fn, args, source))
        raw = sim.error or ""
        if expect == "auth":
            got_ok = not sim.error  # simulation records the missing auth; the network must reject it
        elif expect == "crypto":
            got_ok = "Error(Crypto" in raw
        elif expect == "any":
            got_ok = bool(sim.error)
        else:
            mm = re.search(r"Error\(Contract, #(\d+)\)", raw)
            got_ok = bool(mm) and int(mm.group(1)) == expect
        reason = ("Missing the admin's signature" if expect == "auth" else core.explain(raw))
        entry = {"id": aid, "title": title, "how": how, "function": fn, "expected": expect,
                 "reason": reason, "matched": got_ok, "tx": None, "onchain": None}
        try:
            if expect == "auth":
                t = server.prepare_transaction(tx(fn, args, source))  # auth entries left unsigned
            else:
                data = merge(twins, extra)
                t = tx(fn, args, source, base_fee=data.resource_fee.int64 + 100_000)
                t.transaction.soroban_data = data
                t.transaction.fee = data.resource_fee.int64 + 100_000
            t.sign(source)
            sent = send(t)
            if sent.status in (SendTransactionStatus.ERROR, SendTransactionStatus.TRY_AGAIN_LATER):
                entry["onchain"] = "rejected before execution"
            else:
                r = wait(sent.hash)
                entry["tx"] = sent.hash
                entry["onchain"] = "FAILED" if r.status == GetTransactionStatus.FAILED else str(r.status)
        except Exception as e:  # the simulation result still stands
            entry["onchain"] = f"not sent ({type(e).__name__})"
        ok = got_ok and entry["onchain"] in ("FAILED", "rejected before execution")
        entry["refused"] = ok
        print(("REFUSED" if ok else "CHECK") + f" · {reason}" + (f" · {explorer}/tx/{entry['tx']}" if entry["tx"] else ""))
        results.append(entry)

    def sign_act(kp, identity, action, payload):
        seq = view("seq", [scval.to_bytes(identity)])
        return kp.sign(act_digest(net_id, contract, identity, action, seq, payload))

    now = int(time.time())
    expires = now + 7 * 86400
    alice_kp, attacker_kp = Keypair.random(), Keypair.random()
    alice_pub, attacker_pub = alice_kp.raw_public_key(), attacker_kp.raw_public_key()
    alice_h, bob_h, mallory_h = (core.email_hash(e) for e in ("alice@example.com", "bob@example.com", "mallory@example.com"))
    steps = []

    print("Setup: two gifts from a normal wallet (honest)")
    h, gift_a, _ = honest("send", [scval.to_address(sender.public_key), scval.to_bytes(alice_h), scval.to_int128(5 * XLM),
                                   scval.to_uint64(expires)], source=sender)
    steps.append(("Wallet sends 5 XLM to alice@example.com", h))
    h, gift_b, _ = honest("send", [scval.to_address(sender.public_key), scval.to_bytes(bob_h), scval.to_int128(3 * XLM),
                                   scval.to_uint64(expires)], source=sender)
    steps.append(("Wallet sends 3 XLM to bob@example.com", h))

    cases = login_cases(m, now, alice_pub, attacker_pub)
    login_args = lambda kid, si, sig, pub: [scval.to_string(kid), scval.to_bytes(si), scval.to_bytes(sig), scval.to_bytes(pub)]

    # Twin for sign-in attacks: an honest login for a throwaway session key (simulated only).
    spare = Keypair.random().raw_public_key()
    login_twin = twin("login", login_args(KID, *m.token(m.claims(spare, now)), spare))

    _, _, _, kid0, si0, sig0, pub0, _ = cases[0]
    h, identity, login_data = honest("login", login_args(kid0, si0, sig0, pub0))
    steps.append(("Alice signs in (contract verifies the RS256 token)", h))

    print("\nSign-in attacks")
    for cid, title, how, kid, si, sig, pub, code in cases[1:]:
        extra = [key("Key", scval.to_string(kid))] if code == 4 else []
        attack(cid, title, how, "login", login_args(kid, si, sig, pub), code, [login_twin], extra)
    attack("L12", "Replayed sign-in", "Sends Alice's already-used token again", "login",
           login_args(kid0, si0, sig0, pub0), 18, [login_data])

    print("\nAttacks on actions (claim, pay, withdraw)")
    claim_args = lambda gid, sig, ident=identity: [scval.to_bytes(ident), scval.to_uint64(gid), scval.to_bytes(sig)]
    good_claim_sig = sign_act(alice_kp, identity, ACT_CLAIM, gift_a.to_bytes(8, "big"))
    claim_twin = twin("claim", claim_args(gift_a, good_claim_sig))

    attack("A1", "Relayer forges a claim", "Relayer signs Alice's claim with its own key", "claim",
           claim_args(gift_a, relayer.sign(act_digest(net_id, contract, identity, ACT_CLAIM, 0, gift_a.to_bytes(8, "big")))),
           "crypto", [claim_twin])
    bob_sig = sign_act(alice_kp, identity, ACT_CLAIM, gift_b.to_bytes(8, "big"))
    attack("A2", "Claim someone else's gift", "Alice, signed in, claims the gift sent to Bob", "claim",
           claim_args(gift_b, bob_sig), 24, [claim_twin], [key("Gift", scval.to_uint64(gift_b))])
    ghost = os.urandom(32)
    attack("A3", "Act without signing in", "Claims with an identity that has no session", "claim",
           claim_args(gift_a, good_claim_sig, ghost), 21, [claim_twin], [key("Session", scval.to_bytes(ghost), durability="TEMPORARY")])

    h, _, claim_data = honest("claim", claim_args(gift_a, good_claim_sig))
    steps.append(("Alice claims her 5 XLM gift (signed with her session key)", h))

    attack("A4", "Replayed action signature", "Resends Alice's used claim signature", "claim",
           claim_args(gift_a, good_claim_sig), "crypto", [claim_data])
    attack("A5", "Double claim", "Alice signs a fresh claim for a gift she already took", "claim",
           claim_args(gift_a, sign_act(alice_kp, identity, ACT_CLAIM, gift_a.to_bytes(8, "big"))), 25, [claim_data])

    def pk_val(a):
        if a is None:
            return scval.to_void()
        return scval.to_struct({k: scval.to_bytes(v) for k, v in a.items()})

    wd_args = lambda to, amt, sig, pk=None: [scval.to_bytes(identity), scval.to_address(to), scval.to_int128(amt),
                                             scval.to_bytes(sig), pk_val(pk)]
    wd_sig = lambda to, amt: sign_act(alice_kp, identity, ACT_WITHDRAW, core.address_xdr(to) + i128(amt))
    wd_twin = twin("withdraw", wd_args(sender.public_key, 1 * XLM, wd_sig(sender.public_key, 1 * XLM)))
    attack("A6", "Relayer redirects a withdrawal", "Alice signs 1 XLM to her wallet; relayer swaps in its own address",
           "withdraw", wd_args(relayer.public_key, 1 * XLM, wd_sig(sender.public_key, 1 * XLM)), "crypto", [wd_twin])
    attack("A7", "Drain past the daily limit", "Withdraws 3 XLM when Google-only spending is capped at 2 XLM a day",
           "withdraw", wd_args(sender.public_key, 3 * XLM, wd_sig(sender.public_key, 3 * XLM)), 30, [wd_twin])

    pay_args = lambda eh, amt, sig: [scval.to_bytes(identity), scval.to_bytes(eh), scval.to_int128(amt),
                                     scval.to_uint64(expires), scval.to_bytes(sig), scval.to_void()]
    pay_sig = lambda eh, amt: sign_act(alice_kp, identity, ACT_PAY_EMAIL, eh + i128(amt) + expires.to_bytes(8, "big"))
    pay_twin = twin("pay_email", pay_args(bob_h, 1 * XLM, pay_sig(bob_h, 1 * XLM)))
    attack("A8", "Relayer changes who gets paid", "Alice pays Bob; relayer swaps Bob's email for Mallory's",
           "pay_email", pay_args(mallory_h, 1 * XLM, pay_sig(bob_h, 1 * XLM)), "crypto", [pay_twin])
    attack("A9", "Spend more than the balance", "Pays 6 XLM from a 5 XLM balance",
           "pay_email", pay_args(bob_h, 6 * XLM, pay_sig(bob_h, 6 * XLM)), 28, [pay_twin])

    attack("A10", "Attacker registers their own 'Google' key", "Calls set_key without the admin's signature",
           "set_key", [scval.to_string("attacker-key"), scval.to_bytes(m.key.public_key().public_numbers().n.to_bytes(256, "big"))],
           "auth", [], source=relayer)
    attack("A11", "Gift above the beta cap", "A wallet tries to send 11 XLM when the cap is 10 XLM",
           "send", [scval.to_address(sender.public_key), scval.to_bytes(alice_h), scval.to_int128(11 * XLM), scval.to_uint64(expires)],
           29, [twin("send", [scval.to_address(sender.public_key), scval.to_bytes(alice_h), scval.to_int128(1 * XLM),
                              scval.to_uint64(expires)], source=sender)], source=sender)

    h, _, _ = honest("withdraw", wd_args(sender.public_key, 1 * XLM, wd_sig(sender.public_key, 1 * XLM)))
    steps.append(("Alice withdraws 1 XLM to a Stellar wallet (within the limit)", h))

    print("\nBulk payouts")
    carol_h = core.email_hash("carol@example.com")
    many = lambda entries: scval.to_vec([scval.to_vec([scval.to_bytes(e), scval.to_int128(a)]) for e, a in entries])
    many_payload = lambda entries: b"".join(e + i128(a) for e, a in entries) + expires.to_bytes(8, "big")
    good = [(bob_h, XLM // 2), (carol_h, XLM // 2)]
    many_sig = sign_act(alice_kp, identity, ACT_PAY_MANY, many_payload(good))
    many_args = lambda entries: [scval.to_bytes(identity), many(entries), scval.to_uint64(expires), scval.to_bytes(many_sig), scval.to_void()]
    attack("B1", "Relayer edits a bulk payout", "Alice signs a 2-person payout; relayer swaps Carol for Mallory",
           "pay_many", many_args([(bob_h, XLM // 2), (mallory_h, XLM // 2)]), "crypto", [twin("pay_many", many_args(good))])

    print("\nPasskeys (Google for small payments, passkey for big ones)")
    pk = Passkey()
    pk_payload = pk.pub + hashlib.sha256(pk.cred_id).digest()
    h, _, _ = honest("set_passkey", [scval.to_bytes(identity), scval.to_bytes(pk.pub), scval.to_bytes(pk.cred_id),
                                     scval.to_bytes(sign_act(alice_kp, identity, ACT_SET_PASSKEY, pk_payload)), scval.to_void()])
    steps.append(("Alice adds a passkey (registered on-chain)", h))
    thief = Passkey()
    thief_payload = thief.pub + hashlib.sha256(thief.cred_id).digest()
    set_args = lambda sig, a=None: [scval.to_bytes(identity), scval.to_bytes(thief.pub), scval.to_bytes(thief.cred_id),
                                    scval.to_bytes(sig), pk_val(a)]
    thief_sig = sign_act(alice_kp, identity, ACT_SET_PASSKEY, thief_payload)
    set_twin = twin("remove_passkey", [scval.to_bytes(identity), scval.to_bytes(sign_act(alice_kp, identity, ACT_REMOVE_PASSKEY, b"")),
                                       pk_val(pk.assert_(act_digest(net_id, contract, identity, ACT_REMOVE_PASSKEY,
                                                                    view("seq", [scval.to_bytes(identity)]), b"")))])
    attack("P1", "Stolen Google login swaps the passkey", "With only Alice's Google session, registers the attacker's passkey",
           "set_passkey", set_args(thief_sig), 34, [set_twin])
    attack("P2", "Attacker's own passkey", "Tries to replace Alice's passkey, confirming with the attacker's passkey",
           "set_passkey", set_args(thief_sig, thief.assert_(act_digest(net_id, contract, identity, ACT_SET_PASSKEY,
                                                                     view("seq", [scval.to_bytes(identity)]), thief_payload))),
           "crypto", [set_twin])
    big = 3 * XLM
    big_payload = core.address_xdr(sender.public_key) + i128(big)
    big_sig = sign_act(alice_kp, identity, ACT_WITHDRAW, big_payload)
    big_digest = act_digest(net_id, contract, identity, ACT_WITHDRAW, view("seq", [scval.to_bytes(identity)]), big_payload)
    big_twin = twin("withdraw", wd_args(sender.public_key, big, big_sig, pk.assert_(big_digest)))
    attack("P3", "Phished passkey approval", "A passkey approval for a different action, reused for a 3 XLM withdrawal",
           "withdraw", wd_args(sender.public_key, big, big_sig, pk.assert_(os.urandom(32))), 35, [big_twin])
    h, _, _ = honest("withdraw", wd_args(sender.public_key, big, big_sig, pk.assert_(big_digest)))
    steps.append(("Alice withdraws 3 XLM, above the 2 XLM Google-only limit, with Google + passkey", h))

    print("\nSign in with Microsoft (second provider)")
    ms = Minter(net_id, contract, client_id=MS_CLIENT_ID, kid=MS_KID, sub="AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ")
    ms_pub = Keypair.random().raw_public_key()
    ms_claims = lambda **o: {k: v for k, v in {**ms.claims(ms_pub, now, email="ada@outlook.com"), "iss": MS_ISS, **o}.items()
                             if k != "email_verified"}
    ms_twin = twin("login", login_args(MS_KID, *ms.token(ms_claims()), ms_pub))
    attack("M1", "Microsoft key, Google issuer", "A token signed with the Microsoft key that claims to come from Google",
           "login", login_args(MS_KID, *ms.token(ms_claims(iss=ISS)), ms_pub), 12, [ms_twin])
    attack("M2", "Work or school tenant", "A Microsoft token from an organisation tenant, not personal accounts",
           "login", login_args(MS_KID, *ms.token(ms_claims(iss=WORK_ISS)), ms_pub), 12, [ms_twin])
    attack("M3", "Microsoft says unverified", "A Microsoft token that explicitly says email_verified: false",
           "login", login_args(MS_KID, *ms.token({**ms_claims(), "email_verified": False}), ms_pub), 16, [ms_twin])
    h, _, _ = honest("login", login_args(MS_KID, *ms.token(ms_claims()), ms_pub))
    steps.append(("Ada signs in with a Microsoft personal account (ada@outlook.com)", h))

    print("\nCross-chain USDC (Circle CCTP)")
    other = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAJLK"
    def cctp_msg(recipient):
        body = (1).to_bytes(4, "big") + os.urandom(32) * 2 + (1_000_000).to_bytes(32, "big") + os.urandom(32) + bytes(96)
        hdr = (1).to_bytes(4, "big") + (26).to_bytes(4, "big") + (27).to_bytes(4, "big") + os.urandom(32 * 4) + (2000).to_bytes(4, "big") * 2
        hook = bytes(24) + (0).to_bytes(4, "big") + len(recipient).to_bytes(4, "big") + recipient.encode() + alice_h + expires.to_bytes(8, "big")
        return hdr + body + hook
    attack("C1", "Bridge message for someone else", "A CCTP message whose hook names another contract",
           "receive_cctp", [scval.to_bytes(cctp_msg(other)), scval.to_bytes(os.urandom(130))], 38, [login_twin])
    attack("C2", "Forged Circle attestation", "A CCTP message naming Gmail Pay, with a made-up attestation",
           "receive_cctp", [scval.to_bytes(cctp_msg(contract)), scval.to_bytes(os.urandom(130))], "any", [login_twin])

    write_report(contract, explorer, steps, results)


def write_report(contract, explorer, steps, results):
    out = ROOT / "attack-lab"
    out.mkdir(exist_ok=True)
    (out / "results.json").write_text(json.dumps({"contract": contract, "honest": steps, "attacks": results}, indent=2))
    refused = sum(r["refused"] for r in results)
    lines = ["# Attack Lab results", "",
             f"Attack contract: [`{contract}`]({explorer}/contract/{contract}) on Stellar testnet. It trusts a **test** "
             "signing key in place of Google's, so the lab can mint and break sign-in tokens for made-up people.", "",
             f"**{refused} of {len(results)} attacks refused.** Each one was simulated first (the refusal reason below "
             "comes from the contract), then sent to the network anyway, so the failed transaction is on the ledger.", "",
             "## Honest steps (these succeed)", "", "| Step | Transaction |", "|---|---|"]
    lines += [f"| {s} | [`{h[:10]}…`]({explorer}/tx/{h}) |" for s, h in steps]
    lines += ["", "## Attacks (all must fail)", "", "| # | Attack | What the attacker tried | Contract's answer | On-chain |",
              "|---|---|---|---|---|"]
    for r in results:
        link = f"[`{r['tx'][:10]}…`]({explorer}/tx/{r['tx']})" if r["tx"] else r["onchain"]
        mark = "✅" if r["refused"] else "⚠️"
        lines.append(f"| {r['id']} | {mark} {r['title']} | {r['how']} | {r['reason']} | {link} |")
    (out / "RESULTS.md").write_text("\n".join(lines) + "\n")
    print(f"\n{refused}/{len(results)} attacks refused. Report: attack-lab/RESULTS.md")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--emit-rust")
    ap.add_argument("--contract", default="CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAITA4")
    ap.add_argument("--now", type=int, default=1_767_000_000)
    ap.add_argument("--modulus", action="store_true", help="print the test key's modulus (hex) and exit")
    a = ap.parse_args()
    if a.modulus:
        print(modulus_hex(load_test_key()))
    elif a.emit_rust:
        emit_rust(a.emit_rust, a.contract, a.now)
    else:
        run()

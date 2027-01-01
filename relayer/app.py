"""Gmail Pay relayer.

Pays transaction fees so users need no wallet and no XLM. It can't act for a user:
the contract checks the provider's signature on login and the session key's signature
(plus the passkey's, above the daily cap) on every action, and the browser builds every
digest it signs.

Run:  uvicorn app:app --port 3000   (from the relayer/ folder, with .env loaded)
"""
import base64
import json
import logging
import os
import re
import threading
import time
from pathlib import Path

import requests
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from stellar_sdk import (
    Address,
    Asset,
    DecoratedSignature,
    Durability,
    Keypair,
    SorobanServer,
    StrKey,
    TransactionBuilder,
    TransactionEnvelope,
    scval,
)
from stellar_sdk import xdr as sxdr
from stellar_sdk.exceptions import BaseRequestError, PrepareTransactionException, SorobanRpcErrorResponse
from stellar_sdk.soroban_rpc import GetTransactionStatus, SendTransactionStatus

import core
from core import explain

log = logging.getLogger("gmailpay")

RPC_URL = os.environ.get("STELLAR_RPC_URL", "https://soroban-testnet.stellar.org")
PASSPHRASE = os.environ.get("STELLAR_NETWORK_PASSPHRASE", "Test SDF Network ; September 2015")
EXPLORER = os.environ.get("EXPLORER_URL", "https://stellar.expert/explorer/testnet")
CONTRACT = os.environ["GMAILPAY_CONTRACT_ID"]
CLIENT_ID = os.environ["GOOGLE_CLIENT_ID"]
MS_CLIENT_ID = os.environ.get("MICROSOFT_CLIENT_ID", "")
RELAYER = Keypair.from_secret(os.environ["GMAILPAY_RELAYER_SECRET"])
ASSET_CODE = os.environ.get("GMAILPAY_ASSET_CODE", "XLM")          # XLM or USDC
ASSET_ISSUER = os.environ.get("GMAILPAY_ASSET_ISSUER", "")         # empty for native XLM
ANCHOR = os.environ.get("GMAILPAY_ANCHOR", "testanchor.stellar.org")
CCTP_ON = os.environ.get("GMAILPAY_CCTP", "") == "1"
IRIS = os.environ.get("CCTP_IRIS_URL", "https://iris-api-sandbox.circle.com")
CCTP_FORWARDER = os.environ.get("CCTP_FORWARDER", "CA66Q2WFBND6V4UEB7RD4SAXSVIWMD6RA4X3U32ELVFGXV5PJK4T4VSZ")
WEB = Path(__file__).resolve().parent.parent / "web"
LAB_RESULTS = Path(__file__).resolve().parent.parent / "attack-lab" / "results.json"
# Free test gifts so anyone (e.g. a judge) can try the app alone. Testnet only; off unless a key is set.
_faucet_secret = os.environ.get("GMAILPAY_FAUCET_SECRET") or os.environ.get("GMAILPAY_SENDER_SECRET") or ""
FAUCET = Keypair.from_secret(_faucet_secret) if _faucet_secret and "Test SDF" in PASSPHRASE else None
FAUCET_AMOUNT = round(float(os.environ.get("GMAILPAY_FAUCET_AMOUNT", "1")) * 10_000_000)
FAUCET_LIMITS = {"email": 1, "ip": 3, "all": int(os.environ.get("GMAILPAY_FAUCET_DAILY", "40"))}

server = SorobanServer(RPC_URL)
app = FastAPI(title="Gmail Pay relayer")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    """Safe defaults for every response. (No CSP: Google sign-in and the wallet scripts load from their own origins.)"""
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    if request.url.path.startswith("/api/"):
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp
http = requests.Session()
http.headers["User-Agent"] = "gmailpay-relayer"


class ContractError(Exception):
    pass


# ------------------------------------------------------------------ chain helpers

def _tx(fn: str, args: list, source: str | None = None):
    src = server.load_account(source or RELAYER.public_key)
    return (TransactionBuilder(src, PASSPHRASE, base_fee=1_000_000)
            .append_invoke_contract_function_op(CONTRACT, fn, args).set_timeout(60).build())


def view(fn: str, args: list):
    sim = server.simulate_transaction(_tx(fn, args))
    if sim.error:
        raise ContractError(explain(sim.error))
    return scval.to_native(sxdr.SCVal.from_xdr(sim.results[0].xdr))


def _return_value(meta_xdr: str):
    meta = sxdr.TransactionMeta.from_xdr(meta_xdr)
    inner = meta.v4 or meta.v3
    rv = inner.soroban_meta.return_value if inner and inner.soroban_meta else None
    return scval.to_native(rv) if rv is not None else None


def send_and_wait(tx) -> dict:
    sent = server.send_transaction(tx)
    for _ in range(4):
        if sent.status != SendTransactionStatus.TRY_AGAIN_LATER:
            break
        time.sleep(2)
        sent = server.send_transaction(tx)
    if sent.status == SendTransactionStatus.ERROR:
        raise ContractError(f"Network rejected the transaction: {sent.error_result_xdr}")
    for _ in range(40):
        r = server.get_transaction(sent.hash)
        if r.status == GetTransactionStatus.SUCCESS:
            out = {"tx": sent.hash, "explorer": f"{EXPLORER}/tx/{sent.hash}"}
            try:
                out["result"] = _return_value(r.result_meta_xdr)
            except Exception:
                out["result"] = None
            return out
        if r.status == GetTransactionStatus.FAILED:
            raise ContractError(f"Transaction failed on-chain: {EXPLORER}/tx/{sent.hash}")
        time.sleep(1)
    raise ContractError(f"Timed out waiting for {sent.hash}")


def invoke(fn: str, args: list, signer: Keypair | None = None) -> dict:
    signer = signer or RELAYER
    try:
        tx = server.prepare_transaction(_tx(fn, args, source=signer.public_key))
    except PrepareTransactionException as e:
        raise ContractError(explain(e.simulate_transaction_response.error)) from None
    tx.sign(signer)
    return send_and_wait(tx)


def plain(v):
    """Make contract values JSON-safe: Address -> strkey, bytes -> hex, recursively."""
    if isinstance(v, Address):
        return v.address
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).hex()
    if isinstance(v, dict):
        return {str(k): plain(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [plain(x) for x in v]
    return v


def run(f):
    try:
        return plain(f())
    except ContractError as e:
        raise HTTPException(400, str(e)) from None
    except (ValueError, KeyError) as e:
        raise HTTPException(400, str(e)) from None
    except requests.RequestException as e:
        raise HTTPException(502, f"Upstream service failed: {e}") from None
    except HTTPException:
        raise
    except SorobanRpcErrorResponse as e:
        raise HTTPException(502, f"Stellar RPC error: {e.message}") from None
    except BaseRequestError as e:
        raise HTTPException(502, f"Stellar network request failed: {e}") from None
    except Exception as e:
        log.exception("unexpected error")
        raise HTTPException(500, f"Server error ({type(e).__name__}). Please try again.") from None


def b32(h: str, name: str) -> bytes:
    b = bytes.fromhex(h)
    if len(b) != 32:
        raise ValueError(f"{name} must be 32 bytes hex")
    return b


def attach(envelope: TransactionEnvelope, pub_hex: str, sig_hex: str):
    """Add a signature made in the browser (ed25519 over the transaction hash)."""
    pub = bytes.fromhex(pub_hex)
    sig = bytes.fromhex(sig_hex)
    try:
        Keypair.from_raw_ed25519_public_key(pub).verify(envelope.hash(), sig)
    except Exception:
        raise ValueError("signature from the browser does not match this transaction") from None
    envelope.signatures.append(DecoratedSignature(pub[-4:], sig))


# ------------------------------------------------------------------ requests

class Passkey(BaseModel):
    authenticator_data: str
    client_data_json: str
    signature: str


def passkey_val(p: Passkey | None):
    if p is None:
        return scval.to_void()
    return scval.to_struct({"authenticator_data": scval.to_bytes(bytes.fromhex(p.authenticator_data)),
                            "client_data_json": scval.to_bytes(bytes.fromhex(p.client_data_json)),
                            "signature": scval.to_bytes(bytes.fromhex(p.signature))})


class LoginReq(BaseModel):
    id_token: str
    session_pubkey: str = Field(description="hex ed25519 public key")


class ClaimReq(BaseModel):
    identity: str
    gift_id: int
    sig: str


class WithdrawReq(BaseModel):
    identity: str
    to: str
    amount: int
    sig: str
    passkey: Passkey | None = None


class LogoutReq(BaseModel):
    identity: str
    sig: str


class PayReq(BaseModel):
    identity: str
    email_hash: str
    amount: int
    expires_at: int
    sig: str
    passkey: Passkey | None = None


class Entry(BaseModel):
    email_hash: str
    amount: int


class PayManyReq(BaseModel):
    identity: str
    gifts: list[Entry]
    expires_at: int
    sig: str
    passkey: Passkey | None = None


class SetPasskeyReq(BaseModel):
    identity: str
    pubkey: str
    cred_id: str
    sig: str
    passkey: Passkey | None = None


class RemovePasskeyReq(BaseModel):
    identity: str
    sig: str
    passkey: Passkey


# ------------------------------------------------------------------ Gmail Pay API

@app.get("/api/config")
def config():
    cfg = run(lambda: view("config", []))
    return {
        "contract": CONTRACT, "client_id": CLIENT_ID, "microsoft_client_id": MS_CLIENT_ID,
        "network_passphrase": PASSPHRASE, "explorer": EXPLORER, "relayer": RELAYER.public_key,
        "token": plain(cfg["token"]), "max_gift": cfg["max_gift"], "daily_limit": cfg["daily_limit"],
        "asset_code": ASSET_CODE, "asset_issuer": ASSET_ISSUER, "anchor": ANCHOR,
        "faucet": {"enabled": FAUCET is not None, "amount": FAUCET_AMOUNT},
        "rpc_url": RPC_URL, "client_ids": [c for c in (CLIENT_ID, MS_CLIENT_ID) if c],
        "cctp": {"enabled": CCTP_ON, "forwarder": CCTP_FORWARDER, "forwarder_hex": StrKey.decode_contract(CCTP_FORWARDER).hex(),
                 "arc_chain_id": 5042002, "arc_rpc": "https://rpc.testnet.arc.io",
                 "arc_usdc": "0x3600000000000000000000000000000000000000",
                 "arc_token_messenger": "0x8FE6B999Dc680CcFDD5Bf7EB0974218be2542DAA",
                 "arc_explorer": "https://testnet.arcscan.app", "stellar_domain": 27, "arc_domain": 26},
    }


@app.post("/api/login")
def login(r: LoginReq):
    def go():
        signing_input, sig, kid = core.split_id_token(r.id_token)
        res = invoke("login", [scval.to_string(kid), scval.to_bytes(signing_input), scval.to_bytes(sig),
                               scval.to_bytes(b32(r.session_pubkey, "session_pubkey"))])
        res["identity"] = bytes(res.pop("result")).hex()
        return res
    return run(go)


@app.post("/api/claim")
def claim(r: ClaimReq):
    return run(lambda: invoke("claim", [scval.to_bytes(b32(r.identity, "identity")), scval.to_uint64(r.gift_id),
                                        scval.to_bytes(bytes.fromhex(r.sig))]))


@app.post("/api/withdraw")
def withdraw(r: WithdrawReq):
    return run(lambda: invoke("withdraw", [scval.to_bytes(b32(r.identity, "identity")), scval.to_address(r.to),
                                           scval.to_int128(r.amount), scval.to_bytes(bytes.fromhex(r.sig)),
                                           passkey_val(r.passkey)]))


@app.post("/api/pay_email")
def pay_email(r: PayReq):
    return run(lambda: invoke("pay_email", [scval.to_bytes(b32(r.identity, "identity")),
                                            scval.to_bytes(b32(r.email_hash, "email_hash")), scval.to_int128(r.amount),
                                            scval.to_uint64(r.expires_at), scval.to_bytes(bytes.fromhex(r.sig)),
                                            passkey_val(r.passkey)]))


@app.post("/api/pay_many")
def pay_many(r: PayManyReq):
    gifts = scval.to_vec([scval.to_vec([scval.to_bytes(b32(g.email_hash, "email_hash")), scval.to_int128(g.amount)])
                          for g in r.gifts])
    return run(lambda: invoke("pay_many", [scval.to_bytes(b32(r.identity, "identity")), gifts,
                                           scval.to_uint64(r.expires_at), scval.to_bytes(bytes.fromhex(r.sig)),
                                           passkey_val(r.passkey)]))


@app.post("/api/set_passkey")
def set_passkey(r: SetPasskeyReq):
    pub = bytes.fromhex(r.pubkey)
    if len(pub) != 65:
        raise HTTPException(400, "passkey public key must be 65 bytes (uncompressed P-256)")
    return run(lambda: invoke("set_passkey", [scval.to_bytes(b32(r.identity, "identity")), scval.to_bytes(pub),
                                              scval.to_bytes(bytes.fromhex(r.cred_id)), scval.to_bytes(bytes.fromhex(r.sig)),
                                              passkey_val(r.passkey)]))


@app.post("/api/remove_passkey")
def remove_passkey(r: RemovePasskeyReq):
    return run(lambda: invoke("remove_passkey", [scval.to_bytes(b32(r.identity, "identity")),
                                                 scval.to_bytes(bytes.fromhex(r.sig)), passkey_val(r.passkey)]))


@app.post("/api/logout")
def logout(r: LogoutReq):
    return run(lambda: invoke("logout", [scval.to_bytes(b32(r.identity, "identity")), scval.to_bytes(bytes.fromhex(r.sig))]))


@app.get("/api/account/{identity}")
def account(identity: str):
    def go():
        idb = scval.to_bytes(b32(identity, "identity"))
        s = view("session", [idb])
        pk = view("passkey", [idb])
        return {
            "balance": view("balance", [idb]), "seq": view("seq", [idb]), "spent_today": view("spent_today", [idb]),
            "session": None if s is None else {"pubkey": s["pubkey"].hex(), "expires_at": s["expires_at"]},
            "passkey": None if pk is None else {"pubkey": pk["pubkey"].hex(), "cred_id": pk["cred_id"].hex()},
        }
    return run(go)


def _gift_json(gid: int, g: dict) -> dict:
    sender = g["from"]  # enum: ['Wallet', address] | ['Google', bytes] | ['Bridge', domain, bytes]
    kind = sender[0] if isinstance(sender, (list, tuple)) else "?"
    if kind == "Bridge":
        who = {"domain": sender[1], "sender": bytes(sender[2]).hex()}
    else:
        w = sender[1] if isinstance(sender, (list, tuple)) and len(sender) > 1 else sender
        who = w.hex() if isinstance(w, (bytes, bytearray)) else getattr(w, "address", str(w))
    status = g["status"] if isinstance(g["status"], int) else getattr(g["status"], "value", g["status"])
    return {"id": gid, "amount": g["amount"], "expires_at": g["expires_at"],
            "status": ["open", "claimed", "refunded"][int(status)],
            "from": {"kind": str(kind).lower(), "who": who}, "email_hash": bytes(g["email_hash"]).hex()}


@app.get("/api/gifts")
def gifts(email: str, limit: int = 200):
    """Open gifts for an email (scans the most recent gifts; fine for a hackathon demo)."""
    def go():
        h = core.email_hash(email)
        n = view("gift_count", [])
        out = []
        for gid in range(n, max(0, n - limit), -1):
            g = view("gift", [scval.to_uint64(gid)])
            if g and bytes(g["email_hash"]) == h:
                out.append(_gift_json(gid, g))
        return {"email_hash": h.hex(), "gifts": out}
    return run(go)


@app.get("/api/gift/{gid}")
def gift(gid: int):
    def go():
        g = view("gift", [scval.to_uint64(gid)])
        if not g:
            raise ContractError("Gift not found")
        return _gift_json(gid, g)
    return run(go)


# ------------------------------------------------------------------ wallet senders (Freighter)

class WalletSendReq(BaseModel):
    source: str = Field(description="G... address of the sender's wallet")
    gifts: list[Entry]
    expires_at: int


class SignedXdr(BaseModel):
    xdr: str


@app.post("/api/wallet/prepare_send")
def wallet_prepare_send(r: WalletSendReq):
    """Builds send / send_many for a wallet to sign (Freighter). The relayer never holds the key."""
    def go():
        if not r.gifts or len(r.gifts) > 50:
            raise ValueError("between 1 and 50 gifts")
        if len(r.gifts) == 1:
            g = r.gifts[0]
            fn, args = "send", [scval.to_address(r.source), scval.to_bytes(b32(g.email_hash, "email_hash")),
                                scval.to_int128(g.amount), scval.to_uint64(r.expires_at)]
        else:
            fn = "send_many"
            args = [scval.to_address(r.source),
                    scval.to_vec([scval.to_vec([scval.to_bytes(b32(g.email_hash, "email_hash")), scval.to_int128(g.amount)])
                                  for g in r.gifts]),
                    scval.to_uint64(r.expires_at)]
        try:
            tx = server.prepare_transaction(_tx(fn, args, source=r.source))
        except PrepareTransactionException as e:
            raise ContractError(explain(e.simulate_transaction_response.error)) from None
        return {"xdr": tx.to_xdr(), "network_passphrase": PASSPHRASE}
    return run(go)


@app.post("/api/wallet/submit")
def wallet_submit(r: SignedXdr):
    return run(lambda: send_and_wait(TransactionEnvelope.from_xdr(r.xdr, PASSPHRASE)))


# ------------------------------------------------------------------ CCTP: USDC from Arc testnet

@app.get("/api/cctp/status")
def cctp_status(burn_tx: str):
    """Asks Circle for the attestation of a burn on Arc testnet."""
    def go():
        res = http.get(f"{IRIS}/v2/messages/26", params={"transactionHash": burn_tx}, timeout=20)
        if res.status_code == 404:
            return {"status": "pending"}
        res.raise_for_status()
        msgs = res.json().get("messages") or []
        if not msgs:
            return {"status": "pending"}
        m = msgs[0]
        return {"status": m.get("status"), "ready": m.get("status") == "complete" and bool(m.get("attestation"))}
    return run(go)


class CctpReq(BaseModel):
    burn_tx: str


@app.post("/api/cctp/complete")
def cctp_complete(r: CctpReq):
    """Fetches Circle's attested message and calls receive_cctp, which mints the USDC into a gift."""
    def go():
        res = http.get(f"{IRIS}/v2/messages/26", params={"transactionHash": r.burn_tx}, timeout=20)
        res.raise_for_status()
        msgs = res.json().get("messages") or []
        if not msgs or msgs[0].get("status") != "complete":
            raise ContractError("Circle has not attested this burn yet; try again in a few seconds")
        msg = bytes.fromhex(msgs[0]["message"].removeprefix("0x"))
        att = bytes.fromhex(msgs[0]["attestation"].removeprefix("0x"))
        out = invoke("receive_cctp", [scval.to_bytes(msg), scval.to_bytes(att)])
        out["gift_id"] = out.pop("result")
        return out
    return run(go)


# ------------------------------------------------------------------ SEP-24 cash-out (test anchor)
#
# The browser's session key doubles as a Stellar account for the cash-out. The relayer sponsors
# its reserves (so it holds no XLM), Gmail Pay withdraws into it, and the browser signs SEP-10
# and the payment to the anchor. Every signature on that account comes from the browser.

def anchor_toml() -> dict:
    import tomllib
    return tomllib.loads(http.get(f"https://{ANCHOR}/.well-known/stellar.toml", timeout=20).text)


def cash_asset() -> Asset:
    return Asset.native() if ASSET_CODE == "XLM" and not ASSET_ISSUER else Asset(ASSET_CODE, ASSET_ISSUER)


class CashoutAccountReq(BaseModel):
    session_pubkey: str


class CashoutSigned(BaseModel):
    xdr: str
    session_pubkey: str
    sig: str


@app.post("/api/cashout/prepare_account")
def cashout_prepare_account(r: CashoutAccountReq):
    """A sponsored account for the session key (plus a trustline for USDC). Returns the tx for the browser to sign."""
    def go():
        g = StrKey.encode_ed25519_public_key(b32(r.session_pubkey, "session_pubkey"))
        if http.get(f"https://horizon-testnet.stellar.org/accounts/{g}", timeout=15).status_code == 200:
            return {"account": g, "exists": True}
        src = server.load_account(RELAYER.public_key)
        b = (TransactionBuilder(src, PASSPHRASE, base_fee=10_000)
             .append_begin_sponsoring_future_reserves_op(g)
             .append_create_account_op(g, "0"))
        if not cash_asset().is_native():
            b = b.append_change_trust_op(cash_asset(), source=g)
        tx = b.append_end_sponsoring_future_reserves_op(source=g).set_timeout(300).build()
        tx.sign(RELAYER)
        return {"account": g, "exists": False, "xdr": tx.to_xdr(), "hash": tx.hash().hex()}
    return run(go)


@app.post("/api/cashout/submit")
def cashout_submit(r: CashoutSigned):
    def go():
        env = TransactionEnvelope.from_xdr(r.xdr, PASSPHRASE)
        attach(env, r.session_pubkey, r.sig)
        return send_and_wait(env)
    return run(go)


class Sep10Start(BaseModel):
    account: str


@app.post("/api/cashout/sep10/start")
def sep10_start(r: Sep10Start):
    from stellar_sdk.sep.stellar_web_authentication import read_challenge_transaction
    def go():
        t = anchor_toml()
        res = http.get(t["WEB_AUTH_ENDPOINT"], params={"account": r.account}, timeout=20)
        res.raise_for_status()
        xdr = res.json()["transaction"]
        auth_host = t["WEB_AUTH_ENDPOINT"].split("/")[2]
        read_challenge_transaction(xdr, t["SIGNING_KEY"], ANCHOR, auth_host, PASSPHRASE)  # checks the anchor signed it
        return {"xdr": xdr, "hash": TransactionEnvelope.from_xdr(xdr, PASSPHRASE).hash().hex()}
    return run(go)


@app.post("/api/cashout/sep10/finish")
def sep10_finish(r: CashoutSigned):
    def go():
        env = TransactionEnvelope.from_xdr(r.xdr, PASSPHRASE)
        attach(env, r.session_pubkey, r.sig)
        res = http.post(anchor_toml()["WEB_AUTH_ENDPOINT"], json={"transaction": env.to_xdr()}, timeout=20)
        res.raise_for_status()
        return {"token": res.json()["token"]}
    return run(go)


class Sep24Start(BaseModel):
    token: str
    account: str
    amount: str


@app.post("/api/cashout/interactive")
def sep24_interactive(r: Sep24Start):
    def go():
        t = anchor_toml()
        a = cash_asset()
        data = {"asset_code": "native" if a.is_native() else a.code, "account": r.account, "amount": r.amount, "lang": "en"}
        if not a.is_native():
            data["asset_issuer"] = a.issuer
        # multipart/form-data: the SDF test anchor answers 500 to urlencoded bodies.
        res = http.post(f"{t['TRANSFER_SERVER_SEP0024']}/transactions/withdraw/interactive",
                        files={k: (None, v) for k, v in data.items()},
                        headers={"Authorization": f"Bearer {r.token}"}, timeout=20)
        res.raise_for_status()
        return res.json()  # {type, url, id}
    return run(go)


@app.get("/api/cashout/status")
def sep24_status(token: str, id: str):
    def go():
        t = anchor_toml()
        res = http.get(f"{t['TRANSFER_SERVER_SEP0024']}/transaction", params={"id": id},
                       headers={"Authorization": f"Bearer {token}"}, timeout=20)
        res.raise_for_status()
        return res.json()["transaction"]
    return run(go)


class PayAnchorReq(BaseModel):
    account: str
    to: str
    amount: str
    memo: str | None = None
    memo_type: str | None = None


@app.post("/api/cashout/prepare_payment")
def cashout_prepare_payment(r: PayAnchorReq):
    """The payment from the cash-out account to the anchor, with the anchor's memo. The browser signs it."""
    def go():
        src = server.load_account(r.account)
        b = TransactionBuilder(src, PASSPHRASE, base_fee=100).append_payment_op(r.to, cash_asset(), r.amount)
        if r.memo:
            if r.memo_type == "id":
                b = b.add_id_memo(int(r.memo))
            elif r.memo_type == "hash":
                import base64
                b = b.add_hash_memo(base64.b64decode(r.memo))
            else:
                b = b.add_text_memo(r.memo)
        tx = b.set_timeout(300).build()
        return {"xdr": tx.to_xdr(), "hash": tx.hash().hex()}
    return run(go)


@app.post("/api/cashout/submit_payment")
def cashout_submit_payment(r: CashoutSigned):
    """Wraps the signed payment in a fee bump paid by the relayer (the cash-out account holds no XLM)."""
    def go():
        inner = TransactionEnvelope.from_xdr(r.xdr, PASSPHRASE)
        attach(inner, r.session_pubkey, r.sig)
        bump = TransactionBuilder.build_fee_bump_transaction(RELAYER, 10_000, inner, PASSPHRASE)
        bump.sign(RELAYER)
        return send_and_wait(bump)
    return run(go)


# ------------------------------------------------------------------ re-check a sign-in yourself

@app.get("/api/proof/{tx_hash}")
def proof(tx_hash: str):
    """Reads a login transaction from the chain and returns the token it carried. verify.html prefers
    reading the chain directly; this is its fallback. The browser checks the signature either way."""
    tx_hash = tx_hash.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", tx_hash):
        raise HTTPException(400, "A transaction hash is 64 hex characters")

    def go():
        r = server.get_transaction(tx_hash)
        if r.status == GetTransactionStatus.NOT_FOUND:
            raise ContractError("Transaction not found on this network. Testnet RPC keeps about a week of history.")
        return login_from_envelope(r.envelope_xdr) | {
            "tx": tx_hash, "status": r.status.value if hasattr(r.status, "value") else str(r.status),
            "ledger": r.ledger, "created_at": r.create_at, "explorer": f"{EXPLORER}/tx/{tx_hash}"}
    return run(go)


def login_from_envelope(envelope_xdr: str) -> dict:
    env = TransactionBuilder.from_xdr(envelope_xdr, PASSPHRASE)
    tx = env.transaction
    if hasattr(tx, "inner_transaction_envelope"):  # fee-bumped
        tx = tx.inner_transaction_envelope.transaction
    op = tx.operations[0] if tx.operations else None
    hf = getattr(op, "host_function", None)
    ic = getattr(hf, "invoke_contract", None) if hf is not None else None
    if ic is None:
        raise ContractError("That transaction isn't a contract call")
    contract = Address.from_xdr_sc_address(ic.contract_address).address
    fn = ic.function_name.sc_symbol.decode()
    if fn != "login" or len(ic.args) != 4:
        raise ContractError(f"That transaction calls {fn}, not a Gmail Pay sign-in")
    kid, signing_input, signature, session = (scval.to_native(a) for a in ic.args)
    b64 = lambda b: base64.urlsafe_b64encode(bytes(b)).rstrip(b"=").decode()
    return {"contract": contract, "function": fn, "kid": kid, "signing_input": b64(signing_input),
            "signature": b64(signature), "session_pubkey": bytes(session).hex()}


@app.get("/api/key/{kid}")
def onchain_key(kid: str):
    """The provider key registered in the contract for this key id (what the contract checks signatures against)."""
    if not re.fullmatch(r"[A-Za-z0-9_\-]{1,128}", kid):
        raise HTTPException(400, "Bad key id")

    def go():
        e = server.get_contract_data(CONTRACT, scval.to_vec([scval.to_symbol("Key"), scval.to_string(kid)]), Durability.PERSISTENT)
        if e is None:
            raise ContractError("No key with that id is registered in the contract")
        val = scval.to_native(sxdr.LedgerEntryData.from_xdr(e.xdr).contract_data.val)
        return {"kid": kid, "modulus": bytes(val["modulus"]).hex(), "provider": int(val["provider"])}
    return run(go)


# ------------------------------------------------------------------ free test gifts (testnet)

class FaucetReq(BaseModel):
    email: str


EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")
_faucet_log: dict = {"email": {}, "ip": {}, "all": []}
_faucet_lock = threading.Lock()


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "")
    return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "?")


@app.post("/api/faucet")
def faucet(r: FaucetReq, request: Request):
    """Sends one small test gift to an email from the demo wallet, so anyone can try claiming without a second person."""
    if FAUCET is None:
        raise HTTPException(404, "Test gifts are not enabled on this deployment")
    email = r.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(400, "Enter a valid email")
    now, ip = time.time(), _client_ip(request)
    with _faucet_lock:
        recent = lambda ts: [t for t in ts if now - t < 86400]
        by_email = recent(_faucet_log["email"].get(email, []))
        by_ip = recent(_faucet_log["ip"].get(ip, []))
        _faucet_log["all"] = recent(_faucet_log["all"])
        if len(by_email) >= FAUCET_LIMITS["email"]:
            raise HTTPException(429, "This email already got a test gift today. Claim it in 'Money waiting for you'.")
        if len(by_ip) >= FAUCET_LIMITS["ip"] or len(_faucet_log["all"]) >= FAUCET_LIMITS["all"]:
            raise HTTPException(429, "Daily test-gift limit reached. Try again tomorrow, or ask someone to send you a gift.")
        try:
            res = invoke("send", [scval.to_address(FAUCET.public_key), scval.to_bytes(core.email_hash(email)),
                                  scval.to_int128(FAUCET_AMOUNT), scval.to_uint64(int(now) + 7 * 86400)], signer=FAUCET)
        except ContractError as e:
            msg = str(e)
            if "balance" in msg.lower() or "#10" in msg or "resulting balance" in msg.lower():
                msg = "The test-gift wallet is empty right now. Ask someone to send you a gift instead."
            raise HTTPException(400, msg) from None
        except requests.RequestException as e:
            raise HTTPException(502, f"Upstream service failed: {e}") from None
        _faucet_log["email"][email] = [*by_email, now]
        _faucet_log["ip"][ip] = [*by_ip, now]
        _faucet_log["all"].append(now)
    res["gift_id"] = res.pop("result")
    res["amount"] = FAUCET_AMOUNT
    return plain(res)


# ------------------------------------------------------------------ live numbers from the chain

_stats: dict = {"at": 0.0, "data": None}
_stats_lock = threading.Lock()


def _lab_summary():
    try:
        d = json.loads(LAB_RESULTS.read_text())
        a = d.get("attacks", [])
        return {"total": len(a), "refused": sum(1 for x in a if x.get("refused")), "contract": d.get("contract")}
    except Exception:
        return None


@app.get("/api/stats")
def stats():
    """Counts read from the contract (cached for a minute): gifts sent and claimed, and how much moved."""
    with _stats_lock:
        if _stats["data"] and time.time() - _stats["at"] < 60:
            return _stats["data"]

        def go():
            n = int(view("gift_count", []))
            out = {"gifts": n, "claimed": 0, "open": 0, "refunded": 0, "volume": 0, "claimed_volume": 0,
                   "from": {"wallet": 0, "google": 0, "bridge": 0}}
            for gid in range(max(1, n - 299), n + 1):
                g = view("gift", [scval.to_uint64(gid)])
                if not g:
                    continue
                j = _gift_json(gid, g)
                out[j["status"]] += 1
                out["volume"] += int(j["amount"])
                if j["status"] == "claimed":
                    out["claimed_volume"] += int(j["amount"])
                k = j["from"]["kind"]
                if k in out["from"]:
                    out["from"][k] += 1
            out["attack_lab"] = _lab_summary()
            out["asset_code"] = ASSET_CODE
            out["updated_at"] = int(time.time())
            return out
        data = run(go)
        _stats.update(at=time.time(), data=data)
        return data


# ------------------------------------------------------------------ web app

@app.get("/")
def index():
    return FileResponse(WEB / "index.html")


app.mount("/", StaticFiles(directory=WEB, html=True), name="web")

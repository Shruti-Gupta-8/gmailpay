"""Relayer endpoint tests against a fake network: each endpoint must build exactly the contract call
the contract expects (function name, argument order and types). Run: pytest -q"""
import os
import types

import pytest
from stellar_sdk import Account, Keypair, StrKey, TransactionEnvelope, scval
from stellar_sdk import xdr as sxdr

RELAYER = Keypair.random()
FAUCET_KP = Keypair.random()
os.environ.update(GMAILPAY_CONTRACT_ID="CC3I2JORXTYP4MR5U4HB5X7GGY2X7MQSO4XISW4IPVGMO5XQEQ6P7EGQ",
                  GOOGLE_CLIENT_ID="x.apps.googleusercontent.com", GMAILPAY_RELAYER_SECRET=RELAYER.secret,
                  GMAILPAY_SENDER_SECRET=FAUCET_KP.secret)
from fastapi.testclient import TestClient

import app

O = types.SimpleNamespace
CALLS = []


def fn_and_args(env: TransactionEnvelope):
    op = env.transaction.operations[0]
    ic = op.host_function.invoke_contract
    return ic.function_name.sc_symbol.decode(), list(ic.args)


class FakeServer:
    def load_account(self, a):
        return Account(a, 1)

    def simulate_transaction(self, tx):
        fn, _ = fn_and_args(tx)
        val = {"config": scval.to_map({scval.to_symbol("token"): scval.to_address(RELAYER.public_key),
                                       scval.to_symbol("max_gift"): scval.to_int128(10),
                                       scval.to_symbol("daily_limit"): scval.to_int128(5)}),
               "passkey": scval.to_void(), "session": scval.to_void()}.get(fn, scval.to_uint64(0))
        return O(error=None, results=[O(xdr=val.to_xdr())])

    def prepare_transaction(self, tx):
        return tx

    def send_transaction(self, tx):
        CALLS.append(tx)
        return O(status=app.SendTransactionStatus.PENDING, hash="ab" * 32)

    def get_transaction(self, h):
        return O(status=app.GetTransactionStatus.SUCCESS, result_meta_xdr="")


@pytest.fixture(autouse=True)
def fake(monkeypatch):
    monkeypatch.setattr(app, "server", FakeServer())
    monkeypatch.setattr(app, "_return_value", lambda m: 7)
    CALLS.clear()


c = TestClient(app.app)
ID = "11" * 32
PK = {"authenticator_data": "aa" * 37, "client_data_json": "7b7d", "signature": "cc" * 64}


def last():
    return fn_and_args(CALLS[-1])


def test_config():
    r = c.get("/api/config").json()
    assert r["asset_code"] == "XLM" and r["daily_limit"] == 5 and r["cctp"]["forwarder_hex"]


def test_withdraw_without_and_with_passkey():
    assert c.post("/api/withdraw", json={"identity": ID, "to": RELAYER.public_key, "amount": 3, "sig": "00" * 64}).status_code == 200
    fn, args = last()
    assert fn == "withdraw" and len(args) == 5 and args[4].type == sxdr.SCValType.SCV_VOID
    c.post("/api/withdraw", json={"identity": ID, "to": RELAYER.public_key, "amount": 3, "sig": "00" * 64, "passkey": PK})
    _, args = last()
    keys = [e.key.sym.sc_symbol for e in args[4].map.sc_map]
    assert keys == [b"authenticator_data", b"client_data_json", b"signature"]


def test_pay_many_args():
    r = c.post("/api/pay_many", json={"identity": ID, "gifts": [{"email_hash": "22" * 32, "amount": 1}, {"email_hash": "33" * 32, "amount": 2}],
                                      "expires_at": 99, "sig": "00" * 64})
    assert r.status_code == 200
    fn, args = last()
    assert fn == "pay_many" and len(args[1].vec.sc_vec) == 2 and len(args) == 5
    first = args[1].vec.sc_vec[0].vec.sc_vec
    assert first[0].bytes.sc_bytes == bytes.fromhex("22" * 32) and scval.to_native(first[1]) == 1


def test_set_passkey_checks_key_size():
    assert c.post("/api/set_passkey", json={"identity": ID, "pubkey": "04" * 64, "cred_id": "01", "sig": "00" * 64}).status_code == 400
    assert c.post("/api/set_passkey", json={"identity": ID, "pubkey": "04" * 65, "cred_id": "01", "sig": "00" * 64}).status_code == 200
    fn, args = last()
    assert fn == "set_passkey" and len(args) == 5


def test_wallet_send_single_and_bulk():
    w = Keypair.random().public_key
    r = c.post("/api/wallet/prepare_send", json={"source": w, "gifts": [{"email_hash": "22" * 32, "amount": 5}], "expires_at": 9}).json()
    env = TransactionEnvelope.from_xdr(r["xdr"], app.PASSPHRASE)
    assert env.transaction.source.account_id == w and fn_and_args(env)[0] == "send"
    r = c.post("/api/wallet/prepare_send", json={"source": w, "gifts": [{"email_hash": "22" * 32, "amount": 5}] * 3, "expires_at": 9}).json()
    assert fn_and_args(TransactionEnvelope.from_xdr(r["xdr"], app.PASSPHRASE))[0] == "send_many"


def test_browser_signature_must_match():
    kp = Keypair.random()
    env = app.TransactionBuilder(Account(kp.public_key, 1), app.PASSPHRASE, base_fee=100).append_bump_sequence_op(2).set_timeout(60).build()
    good = kp.sign(env.hash()).hex()
    app.attach(env, kp.raw_public_key().hex(), good)
    assert len(env.signatures) == 1
    # The signed envelope must serialize and round-trip (this is what sendTransaction does).
    back = TransactionEnvelope.from_xdr(env.to_xdr(), app.PASSPHRASE)
    kp.verify(back.hash(), back.signatures[0].signature)
    with pytest.raises(ValueError):
        app.attach(env, kp.raw_public_key().hex(), "00" * 64)


def test_cashout_account_is_sponsored(monkeypatch):
    monkeypatch.setattr(app.http, "get", lambda *a, **k: O(status_code=404))
    pub = Keypair.random().raw_public_key()
    r = c.post("/api/cashout/prepare_account", json={"session_pubkey": pub.hex()}).json()
    env = TransactionEnvelope.from_xdr(r["xdr"], app.PASSPHRASE)
    kinds = [type(o).__name__ for o in env.transaction.operations]
    assert kinds == ["BeginSponsoringFutureReserves", "CreateAccount", "EndSponsoringFutureReserves"]  # XLM: no trustline
    assert r["account"] == StrKey.encode_ed25519_public_key(pub)


def test_gift_json_kinds():
    from stellar_sdk import Address
    w = app._gift_json(1, {"from": ["Wallet", Address(RELAYER.public_key)], "email_hash": b"\1" * 32, "amount": 5, "expires_at": 9, "status": 0})
    b = app._gift_json(2, {"from": ["Bridge", 26, b"\xab" * 32], "email_hash": b"\1" * 32, "amount": 5, "expires_at": 9, "status": 1})
    assert w["from"] == {"kind": "wallet", "who": RELAYER.public_key}
    assert b["from"] == {"kind": "bridge", "who": {"domain": 26, "sender": "ab" * 32}} and b["status"] == "claimed"


def test_faucet_sends_one_gift_from_the_demo_wallet_and_rate_limits():
    app._faucet_log.update(email={}, ip={}, all=[])
    assert c.get("/api/config").json()["faucet"]["enabled"] is True
    r = c.post("/api/faucet", json={"email": "Judge@Example.com "})
    assert r.status_code == 200 and r.json()["gift_id"] == 7
    env = CALLS[-1]
    fn, args = fn_and_args(env)
    assert fn == "send" and len(args) == 4
    assert env.transaction.source.account_id == FAUCET_KP.public_key  # the demo wallet pays, not the relayer
    assert scval.to_native(args[0]).address == FAUCET_KP.public_key
    import core
    assert scval.to_native(args[1]) == core.email_hash("judge@example.com")
    assert scval.to_native(args[2]) == app.FAUCET_AMOUNT
    assert c.post("/api/faucet", json={"email": "judge@example.com"}).status_code == 429
    assert c.post("/api/faucet", json={"email": "not-an-email"}).status_code == 400


def test_stats_reads_the_chain_and_attack_lab():
    app._stats.update(at=0.0, data=None)
    r = c.get("/api/stats").json()
    assert r["gifts"] == 0 and r["claimed"] == 0 and r["asset_code"] == "XLM"
    assert r["attack_lab"]["total"] == 32 and r["attack_lab"]["refused"] == 32


def _login_envelope(fn="login"):
    from stellar_sdk import Network, TransactionBuilder
    kid, si, sig, sess = "kid1", b"eyJhbGciOiJSUzI1NiJ9.eyJhIjoxfQ", bytes(range(256)), bytes([9] * 32)
    tx = (TransactionBuilder(Account(RELAYER.public_key, 5), Network.TESTNET_NETWORK_PASSPHRASE, base_fee=100)
          .append_invoke_contract_function_op(app.CONTRACT, fn, [scval.to_string(kid), scval.to_bytes(si),
                                                                 scval.to_bytes(sig), scval.to_bytes(sess)])
          .set_timeout(30).build())
    tx.sign(RELAYER)
    return tx.to_xdr(), kid, si, sig, sess


def test_proof_returns_the_token_from_a_login_transaction(monkeypatch):
    import base64
    xdr_b64, kid, si, sig, sess = _login_envelope()
    monkeypatch.setattr(app.server, "get_transaction", lambda h: O(status=app.GetTransactionStatus.SUCCESS,
                        envelope_xdr=xdr_b64, ledger=123, create_at=1798500000), raising=False)
    r = c.get("/api/proof/" + "ab" * 32)
    assert r.status_code == 200, r.text
    j = r.json()
    unb = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    assert j["function"] == "login" and j["contract"] == app.CONTRACT and j["kid"] == kid
    assert unb(j["signing_input"]) == si and unb(j["signature"]) == sig and j["session_pubkey"] == sess.hex()
    assert j["ledger"] == 123 and j["created_at"] == 1798500000
    assert c.get("/api/proof/not-a-hash").status_code == 400


def test_proof_refuses_transactions_that_are_not_sign_ins(monkeypatch):
    xdr_b64, *_ = _login_envelope(fn="claim")
    monkeypatch.setattr(app.server, "get_transaction", lambda h: O(status=app.GetTransactionStatus.SUCCESS,
                        envelope_xdr=xdr_b64, ledger=1, create_at=1), raising=False)
    r = c.get("/api/proof/" + "cd" * 32)
    assert r.status_code == 400 and "not a Gmail Pay sign-in" in r.text


def test_onchain_key_reads_the_registered_modulus(monkeypatch):
    from stellar_sdk import Address
    mod, rr = bytes([7] * 256), bytes([3] * 256)
    val = scval.to_struct({"modulus": scval.to_bytes(mod), "provider": scval.to_uint32(1), "rr": scval.to_bytes(rr)})
    key = scval.to_vec([scval.to_symbol("Key"), scval.to_string("kid1")])
    seen = {}

    def get_contract_data(contract, k, durability):
        seen["key"] = k.to_xdr()
        led = sxdr.LedgerEntryData(type=sxdr.LedgerEntryType.CONTRACT_DATA, contract_data=sxdr.ContractDataEntry(
            ext=sxdr.ExtensionPoint(0), contract=Address(contract).to_xdr_sc_address(), key=k,
            durability=sxdr.ContractDataDurability.PERSISTENT, val=val))
        return O(xdr=led.to_xdr())
    monkeypatch.setattr(app.server, "get_contract_data", get_contract_data, raising=False)
    r = c.get("/api/key/kid1").json()
    assert r == {"kid": "kid1", "modulus": mod.hex(), "provider": 1}
    assert seen["key"] == key.to_xdr()  # the DataKey::Key(kid) the contract stores keys under
    assert c.get("/api/key/bad%20kid").status_code == 400


def test_security_headers_on_every_response():
    r = c.get("/api/stats")
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"
    assert c.get("/").headers["referrer-policy"] == "strict-origin-when-cross-origin"


def test_unexpected_errors_have_a_message(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("x")
    monkeypatch.setattr(app, "send_and_wait", boom)
    kp = Keypair.random()
    env = app.TransactionBuilder(Account(kp.public_key, 1), app.PASSPHRASE, base_fee=100).append_bump_sequence_op(2).set_timeout(60).build()
    r = c.post("/api/cashout/submit", json={"xdr": env.to_xdr(), "session_pubkey": kp.raw_public_key().hex(), "sig": kp.sign(env.hash()).hex()})
    assert r.status_code == 500 and "RuntimeError" in r.json()["detail"]


def test_interactive_withdraw_sends_multipart(monkeypatch):
    seen = {}
    monkeypatch.setattr(app, "anchor_toml", lambda: {"TRANSFER_SERVER_SEP0024": "https://anchor.test/sep24"})
    def post(url, **kw):
        seen.update(kw, url=url)
        return O(raise_for_status=lambda: None, json=lambda: {"type": "interactive_customer_info_needed", "url": "u", "id": "1"})
    monkeypatch.setattr(app.http, "post", post)
    r = c.post("/api/cashout/interactive", json={"token": "t", "account": Keypair.random().public_key, "amount": "1"})
    assert r.status_code == 200 and "data" not in seen
    assert seen["files"]["amount"] == (None, "1") and "asset_code" in seen["files"]

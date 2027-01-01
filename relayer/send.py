#!/usr/bin/env python3
"""Send money (the contract's token: XLM or USDC) to Gmail addresses from a normal Stellar wallet (the demo sender in .env).

  python send.py friend@gmail.com 25            # one gift
  python send.py --csv payouts.csv              # bulk: lines of "email,amount"
  python send.py --refund 12                    # take back an expired, unclaimed gift
"""
import argparse
import csv
import os
import sys
import time

from stellar_sdk import Keypair, SorobanServer, TransactionBuilder, scval
from stellar_sdk import xdr as sxdr
from stellar_sdk.exceptions import PrepareTransactionException
from stellar_sdk.soroban_rpc import GetTransactionStatus

import core

UNIT = os.environ.get("GMAILPAY_ASSET_CODE", "XLM")

RPC = os.environ.get("STELLAR_RPC_URL", "https://soroban-testnet.stellar.org")
PASS = os.environ.get("STELLAR_NETWORK_PASSPHRASE", "Test SDF Network ; September 2015")
EXPLORER = os.environ.get("EXPLORER_URL", "https://stellar.expert/explorer/testnet")
APP_URL = os.environ.get("GMAILPAY_APP_URL", "https://gmailpay.onrender.com").rstrip("/")
CONTRACT = os.environ["GMAILPAY_CONTRACT_ID"]
SENDER = Keypair.from_secret(os.environ["GMAILPAY_SENDER_SECRET"])
server = SorobanServer(RPC)


def invoke(fn, args):
    src = server.load_account(SENDER.public_key)
    tx = TransactionBuilder(src, PASS, base_fee=1_000_000).append_invoke_contract_function_op(CONTRACT, fn, args).set_timeout(60).build()
    try:
        tx = server.prepare_transaction(tx)
    except PrepareTransactionException as e:
        sys.exit(f"Refused: {e.simulate_transaction_response.error}")
    tx.sign(SENDER)
    h = server.send_transaction(tx).hash
    for _ in range(40):
        r = server.get_transaction(h)
        if r.status == GetTransactionStatus.SUCCESS:
            meta = sxdr.TransactionMeta.from_xdr(r.result_meta_xdr)
            inner = meta.v4 or meta.v3
            return h, scval.to_native(inner.soroban_meta.return_value)
        if r.status == GetTransactionStatus.FAILED:
            sys.exit(f"Failed on-chain: {EXPLORER}/tx/{h}")
        time.sleep(1)
    sys.exit(f"Timed out: {h}")


def stroops(xlm: str) -> int:
    return round(float(xlm) * 10_000_000)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("email", nargs="?")
    p.add_argument("amount", nargs="?")
    p.add_argument("--csv")
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--refund", type=int)
    a = p.parse_args()
    if a.refund:
        h, _ = invoke("refund", [scval.to_uint64(a.refund)])
        print(f"Refunded gift #{a.refund}: {EXPLORER}/tx/{h}")
        return
    expires = int(time.time()) + a.days * 86400
    if a.csv:
        with open(a.csv, newline="") as f:
            rows = [(r[0].strip(), stroops(r[1])) for r in csv.reader(f) if r and not r[0].startswith("#") and "@" in r[0]]
        items = [scval.to_tuple_struct([scval.to_bytes(core.email_hash(e)), scval.to_int128(amt)]) for e, amt in rows]
        h, ids = invoke("send_many", [scval.to_address(SENDER.public_key), scval.to_vec(items), scval.to_uint64(expires)])
        for (e, amt), gid in zip(rows, ids, strict=True):
            print(f"  gift #{gid}: {amt / 1e7:g} {UNIT} -> {e}   claim link: {APP_URL}/?gift={gid}")
        print(f"{len(rows)} gifts in one transaction: {EXPLORER}/tx/{h}")
    else:
        if not (a.email and a.amount):
            p.error("give an email and an amount, or --csv")
        h, gid = invoke("send", [scval.to_address(SENDER.public_key), scval.to_bytes(core.email_hash(a.email)),
                                 scval.to_int128(stroops(a.amount)), scval.to_uint64(expires)])
        print(f"Gift #{gid}: {a.amount} {UNIT} -> {a.email}  {EXPLORER}/tx/{h}")
        print(f"Claim link to send them: {APP_URL}/?gift={gid}")
    print(f"They claim it at {APP_URL} by signing in with Google.")


if __name__ == "__main__":
    main()

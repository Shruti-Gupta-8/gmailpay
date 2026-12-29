#!/usr/bin/env python3
"""Adds a USDC trustline to the demo sender wallet (so it can hold Circle's testnet USDC) and prints its balances."""
import os

import requests
from stellar_sdk import Asset, Keypair, Network, Server, TransactionBuilder

HORIZON = "https://horizon-testnet.stellar.org"
issuer = os.environ.get("GMAILPAY_ASSET_ISSUER", "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5")
usdc = Asset("USDC", issuer)
kp = Keypair.from_secret(os.environ["GMAILPAY_SENDER_SECRET"])
h = Server(HORIZON)

acct = requests.get(f"{HORIZON}/accounts/{kp.public_key}", timeout=20).json()
has = any(b.get("asset_code") == "USDC" and b.get("asset_issuer") == issuer for b in acct.get("balances", []))
if not has:
    tx = (TransactionBuilder(h.load_account(kp.public_key), Network.TESTNET_NETWORK_PASSPHRASE, base_fee=1000)
          .append_change_trust_op(usdc).set_timeout(120).build())
    tx.sign(kp)
    h.submit_transaction(tx)
    print(f"    USDC trustline added for {kp.public_key}")
acct = requests.get(f"{HORIZON}/accounts/{kp.public_key}", timeout=20).json()
for b in acct["balances"]:
    print(f"    {b.get('asset_code', 'XLM')}: {b['balance']}")

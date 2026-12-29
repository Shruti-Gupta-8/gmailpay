"""Checks the relayer helpers against values exported from the contract's own tests."""
from core import address_xdr, email_hash, nonce_for

CONTRACT = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAITA4"


def test_matches_contract_vectors():
    net = bytes(32)
    pub = bytes.fromhex("20828bf5c5bdcacb684863336c202fb5599da48be5596615742170705beca9f7")
    assert nonce_for(net, CONTRACT, pub) == "156b37fd53313d1d48e1bb51f0c823c158bbc15808f056ca91c5824ba75c5f9c"
    assert email_hash("Friend@Gmail.com").hex() == "d85b358da3a9d85cce2bc7bd6c76aaece0bbcb6f6ed4c337f69a91b571723d26"
    assert len(address_xdr(CONTRACT)) == 40
    assert len(address_xdr("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF")) == 44

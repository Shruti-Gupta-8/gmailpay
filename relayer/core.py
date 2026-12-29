"""Pure helpers shared by the relayer and scripts. Same formats as web/core.js and the contract."""
import base64
import hashlib
import json
import re

from stellar_sdk import StrKey


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def network_id(passphrase: str) -> bytes:
    return hashlib.sha256(passphrase.encode()).digest()


def address_xdr(strkey: str) -> bytes:
    """Address as ScVal XDR, exactly what the contract's `to_xdr` produces."""
    if strkey.startswith("C"):
        return (18).to_bytes(4, "big") + (1).to_bytes(4, "big") + StrKey.decode_contract(strkey)
    if strkey.startswith("G"):
        return (18).to_bytes(4, "big") + (0).to_bytes(4, "big") + (0).to_bytes(4, "big") + StrKey.decode_ed25519_public_key(strkey)
    raise ValueError("unsupported address")


def nonce_for(net_id: bytes, contract_id: str, session_pub: bytes) -> str:
    return hashlib.sha256(net_id + address_xdr(contract_id) + session_pub).hexdigest()


def email_hash(email: str) -> bytes:
    return hashlib.sha256(email.strip().lower().encode()).digest()


def split_id_token(id_token: str) -> tuple[bytes, bytes, str]:
    """Returns (signing_input, signature, kid) from a Google ID token."""
    parts = id_token.split(".")
    if len(parts) != 3:
        raise ValueError("not a JWT")
    header = json.loads(b64url_decode(parts[0]))
    sig = b64url_decode(parts[2])
    if header.get("alg") != "RS256" or len(sig) != 256 or not header.get("kid"):
        raise ValueError("expected an RS256 token signed with a 2048-bit key")
    return f"{parts[0]}.{parts[1]}".encode(), sig, header["kid"]


def jwk_modulus(jwk: dict) -> bytes:
    """Big-endian 256-byte modulus from a JWKS entry (Google's published keys)."""
    n = b64url_decode(jwk["n"])
    if len(n) == 257 and n[0] == 0:
        n = n[1:]
    if len(n) != 256 or jwk.get("e") != "AQAB" or jwk.get("kty") != "RSA":
        raise ValueError(f"unsupported key {jwk.get('kid')}")
    return n


ERRORS = {
    2: "Contract is not initialised", 3: "Invalid RSA key", 4: "Unknown signing key (kid). Run the key sync.",
    10: "Sign-in signature did not verify", 11: "Malformed sign-in token", 12: "Token issuer not accepted for this key",
    13: "Token was issued for a different app", 14: "Sign-in token expired, sign in again",
    15: "Token is not valid yet", 16: "Provider says this email is not verified",
    17: "Token is not bound to this session key", 18: "This sign-in was already used",
    19: "Wrong token algorithm", 20: "Token key id does not match", 21: "No session, sign in first",
    22: "Session expired, sign in again", 23: "Gift not found", 24: "This gift was sent to a different email",
    25: "Gift already claimed or refunded", 26: "Gift expired", 27: "Gift has not expired yet",
    28: "Not enough balance", 29: "Invalid amount", 30: "Daily limit reached", 31: "Invalid expiry",
    32: "Too many gifts in one batch", 33: "No passkey on this account", 34: "Passkey approval required",
    35: "Passkey approval does not match this action", 36: "Unknown sign-in provider",
    37: "Cross-chain transfers not configured", 38: "Bridge message is not for this contract",
    39: "Nothing arrived from the bridge", 40: "Gifts from another chain can't be refunded",
    7302: "Circle's forwarder refused the attestation",
}


def explain(raw: str) -> str:
    m = re.search(r"Error\(Contract, #(\d+)\)", raw or "")
    if m:
        code = int(m.group(1))
        return f"{ERRORS.get(code, 'Contract error')} (#{code})"
    if "Error(Crypto" in (raw or "") or "ed25519" in (raw or "").lower():
        return "Session signature did not verify"
    return (raw or "Transaction failed")[:300]

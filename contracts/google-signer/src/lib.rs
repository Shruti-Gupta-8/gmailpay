#![no_std]
//! Google Signer: "Sign in with Google" as an external signer for any OpenZeppelin smart
//! account on Stellar (stellar-accounts 0.8, `Signer::External(verifier, key_data)`).
//!
//! - `key_data` is the Google account's `sub` (stable user id).
//! - `sig_data` is the XDR of [`GoogleSigData`]: a Google ID token split into
//!   signing input, RS256 signature and key id.
//! - The token's `nonce` must be hex(auth digest). The smart account hands this contract
//!   the auth digest as `hash`, so a token authorises exactly one auth entry and nothing else.
//!
//! The same RS256 verifier and token parser as Gmail Pay are used (shared source files).

use soroban_sdk::{contract, contractimpl, contracttype, xdr::FromXdr, Address, Bytes, BytesN, Env, String, Vec};

#[path = "../../gmailpay/src/jwt.rs"]
pub mod jwt;
#[path = "../../gmailpay/src/rsa.rs"]
pub mod rsa;

const CLOCK_SKEW: u64 = 300;
const LEDGERS_PER_DAY: u32 = 17_280;

#[contracttype]
#[derive(Clone)]
pub struct Config {
    pub admin: Address,
    /// The OAuth client ID the tokens must be issued to (`aud`).
    pub client_id: String,
}

#[contracttype]
#[derive(Clone)]
pub struct RsaKey {
    pub modulus: BytesN<256>,
    pub rr: BytesN<256>,
}

/// What the wallet puts in the smart account's AuthPayload for this signer (XDR-encoded).
#[contracttype]
#[derive(Clone)]
pub struct GoogleSigData {
    pub kid: String,
    pub signing_input: Bytes,
    pub signature: BytesN<256>,
}

#[contracttype]
enum DataKey {
    Config,
    Key(String),
}

fn eq_str(s: &String, bytes: &[u8]) -> bool {
    if s.len() as usize != bytes.len() || bytes.len() > 256 {
        return false;
    }
    let mut buf = [0u8; 256];
    s.copy_into_slice(&mut buf[..bytes.len()]);
    &buf[..bytes.len()] == bytes
}

fn hex32(d: &[u8]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, b) in d.iter().take(32).enumerate() {
        out[2 * i] = HEX[(b >> 4) as usize];
        out[2 * i + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

#[contract]
pub struct GoogleSigner;

#[contractimpl]
impl GoogleSigner {
    pub fn __constructor(env: Env, admin: Address, client_id: String) {
        env.storage().instance().set(&DataKey::Config, &Config { admin, client_id });
        env.storage().instance().extend_ttl(30 * LEDGERS_PER_DAY, 120 * LEDGERS_PER_DAY);
    }

    /// Register one of Google's published signing keys (JWKS) under its key id.
    pub fn set_key(env: Env, kid: String, modulus: BytesN<256>) {
        let cfg: Config = env.storage().instance().get(&DataKey::Config).unwrap();
        cfg.admin.require_auth();
        let m = modulus.to_array();
        if !rsa::valid_modulus(&m) {
            panic!("invalid modulus");
        }
        let rr = BytesN::from_array(&env, &rsa::r_squared(&m));
        let k = DataKey::Key(kid);
        env.storage().persistent().set(&k, &RsaKey { modulus, rr });
        env.storage().persistent().extend_ttl(&k, 30 * LEDGERS_PER_DAY, 120 * LEDGERS_PER_DAY);
    }

    pub fn remove_key(env: Env, kid: String) {
        let cfg: Config = env.storage().instance().get(&DataKey::Config).unwrap();
        cfg.admin.require_auth();
        env.storage().persistent().remove(&DataKey::Key(kid));
    }

    // ------------------------------------------------ OpenZeppelin Verifier interface

    /// True when `sig_data` is a Google ID token for user `key_data` (their `sub`),
    /// issued to this app, unexpired, whose nonce is hex(`hash`).
    pub fn verify(env: Env, hash: Bytes, key_data: Bytes, sig_data: Bytes) -> bool {
        Self::check(&env, &hash, &key_data, &sig_data).is_some()
    }

    pub fn canonicalize_key(_env: Env, key_data: Bytes) -> Bytes {
        key_data
    }

    pub fn batch_canonicalize_key(_env: Env, key_data: Vec<Bytes>) -> Vec<Bytes> {
        key_data
    }

    fn check(env: &Env, hash: &Bytes, key_data: &Bytes, sig_data: &Bytes) -> Option<()> {
        if hash.len() != 32 || key_data.len() == 0 || key_data.len() > 255 {
            return None;
        }
        let cfg: Config = env.storage().instance().get(&DataKey::Config)?;
        let sig = GoogleSigData::from_xdr(env, sig_data).ok()?;
        let key: RsaKey = env.storage().persistent().get(&DataKey::Key(sig.kid.clone()))?;
        let digest = env.crypto().sha256(&sig.signing_input).to_array();
        if !rsa::verify_pkcs1_sha256(&key.modulus.to_array(), &key.rr.to_array(), &digest, &sig.signature.to_array()) {
            return None;
        }

        let len = sig.signing_input.len() as usize;
        if len > jwt::MAX_TOKEN {
            return None;
        }
        let mut buf = [0u8; jwt::MAX_TOKEN];
        sig.signing_input.copy_into_slice(&mut buf[..len]);
        let tok = &buf[..len];
        let dot = tok.iter().position(|c| *c == b'.')?;
        if tok[dot + 1..].contains(&b'.') {
            return None;
        }
        let mut hbuf = [0u8; jwt::MAX_HEADER];
        let hlen = jwt::b64url_decode(&tok[..dot], &mut hbuf).ok()?;
        let mut pbuf = [0u8; jwt::MAX_PAYLOAD];
        let plen = jwt::b64url_decode(&tok[dot + 1..], &mut pbuf).ok()?;

        let h = jwt::parse_header(&hbuf[..hlen]).ok()?;
        if jwt::as_str(h.alg).ok()? != Some(&b"RS256"[..]) {
            return None;
        }
        match jwt::as_str(h.kid).ok()? {
            Some(k) if eq_str(&sig.kid, k) => {}
            _ => return None,
        }
        let c = jwt::parse_claims(&pbuf[..plen]).ok()?;
        match jwt::as_str(c.iss).ok()? {
            Some(i) if i == &b"https://accounts.google.com"[..] || i == &b"accounts.google.com"[..] => {}
            _ => return None,
        }
        match jwt::as_str(c.aud).ok()? {
            Some(a) if eq_str(&cfg.client_id, a) => {}
            _ => return None,
        }
        let now = env.ledger().timestamp();
        match c.exp {
            Some(jwt::Value::Num(v)) if v > now => {}
            _ => return None,
        }
        match c.iat {
            Some(jwt::Value::Num(v)) if v <= now + CLOCK_SKEW => {}
            _ => return None,
        }
        // The signer is the Google user, not an email: sub must equal the registered key data.
        let sub = jwt::as_str(c.sub).ok()??;
        let mut kd = [0u8; 255];
        let kl = key_data.len() as usize;
        key_data.copy_into_slice(&mut kd[..kl]);
        if sub != &kd[..kl] {
            return None;
        }
        // One token, one auth entry: nonce = hex(auth digest).
        let mut hb = [0u8; 32];
        hash.copy_into_slice(&mut hb);
        let nonce = jwt::as_str(c.nonce).ok()??;
        if nonce != &hex32(&hb)[..] {
            return None;
        }
        Some(())
    }
}

#[cfg(test)]
mod test;

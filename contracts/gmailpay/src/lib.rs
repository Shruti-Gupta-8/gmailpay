#![no_std]
//! Gmail Pay: send money on Stellar to any Gmail address.
//!
//! - Google's RS256 signature on a sign-in token is checked *inside* this contract.
//!   No login server, no prover, no attester.
//! - Each login is bound (through the token's `nonce`) to a browser session key,
//!   this network and this contract, and can be used only once.
//! - After login, the session key signs each action. A relayer pays the fee but
//!   cannot change the action, because the contract checks that signature.
//! - Google-only spending is capped per day. Above the cap, and for any change of
//!   signers, the account's passkey (WebAuthn, secp256r1) must sign too.
//! - Other OpenID providers (e.g. Microsoft personal accounts) can be added; each
//!   provider has its own issuer, client ID and identity namespace.

use soroban_sdk::{
    IntoVal,
    contract, contracterror, contractimpl, contracttype, token, xdr::ToXdr, Address, Bytes, BytesN, Env, String, Vec,
};

pub mod jwt;
pub mod cctp;
pub mod rsa;
pub mod webauthn;

const DAY: u64 = 86_400;
const SESSION_MAX: u64 = 3_600; // a session lives at most 1 hour
const CLOCK_SKEW: u64 = 300;
const MAX_GIFT_DAYS: u64 = 90;
const MAX_BATCH: u32 = 50;
const LEDGERS_PER_DAY: u32 = 17_280;

const ACT_CLAIM: u32 = 1;
const ACT_WITHDRAW: u32 = 2;
const ACT_LOGOUT: u32 = 3;
const ACT_PAY_EMAIL: u32 = 4;
const ACT_SET_PASSKEY: u32 = 5;
const ACT_REMOVE_PASSKEY: u32 = 6;
const ACT_PAY_MANY: u32 = 7;

/// Provider 0 is Google, configured by the constructor's `client_id`.
const GOOGLE: u32 = 0;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    NotInitialized = 2,
    InvalidKey = 3,
    UnknownKey = 4,
    BadSignature = 10,
    BadToken = 11,
    WrongIssuer = 12,
    WrongAudience = 13,
    TokenExpired = 14,
    TokenNotYetValid = 15,
    EmailNotVerified = 16,
    WrongNonce = 17,
    TokenReplayed = 18,
    WrongAlgorithm = 19,
    WrongKeyId = 20,
    NoSession = 21,
    SessionExpired = 22,
    GiftNotFound = 23,
    NotYourGift = 24,
    GiftClosed = 25,
    GiftExpired = 26,
    NotExpiredYet = 27,
    InsufficientBalance = 28,
    InvalidAmount = 29,
    DailyLimitExceeded = 30,
    BadExpiry = 31,
    BatchTooLarge = 32,
    NoPasskey = 33,
    PasskeyRequired = 34,
    BadPasskeyAssertion = 35,
    UnknownProvider = 36,
    BridgeNotConfigured = 37,
    BadBridgeMessage = 38,
    NothingBridged = 39,
    NotRefundable = 40,
}

#[contracttype]
#[derive(Clone)]
pub struct Config {
    pub admin: Address,
    /// Google OAuth client ID: the only accepted `aud`.
    pub client_id: String,
    /// Stellar asset contract that gifts are paid in (USDC or XLM on testnet).
    pub token: Address,
    /// Beta cap per gift (unaudited software).
    pub max_gift: i128,
    /// Most a Google-only session can withdraw per day.
    pub daily_limit: i128,
}

#[contracttype]
#[derive(Clone)]
pub struct RsaKey {
    pub modulus: BytesN<256>,
    /// R^2 mod n, computed on-chain at registration so nobody can supply a bad one.
    pub rr: BytesN<256>,
    /// Which sign-in provider this key belongs to (0 = Google).
    pub provider: u32,
}

/// An extra OpenID provider, e.g. Microsoft personal accounts.
#[contracttype]
#[derive(Clone)]
pub struct Provider {
    /// Identity namespace: identity = sha256(name + ":" + sub).
    pub name: String,
    /// The only accepted `iss`.
    pub issuer: String,
    /// The only accepted `aud`.
    pub client_id: String,
    /// When true the token must say `email_verified: true`. When false a missing claim
    /// is accepted (Microsoft omits it) but an explicit `false` is still refused.
    pub require_verified: bool,
}

/// A WebAuthn passkey (P-256). `cred_id` lets the browser find it.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Passkey {
    pub pubkey: BytesN<65>,
    pub cred_id: Bytes,
}

/// A WebAuthn assertion over an action. Its challenge must be the action digest.
#[contracttype]
#[derive(Clone)]
pub struct WebAuthn {
    pub authenticator_data: Bytes,
    pub client_data_json: Bytes,
    /// Raw r || s, with s normalised to the low half (the browser code does this).
    pub signature: BytesN<64>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Session {
    pub pubkey: BytesN<32>,
    pub email_hash: BytesN<32>,
    pub expires_at: u64,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GiftStatus {
    Open = 0,
    Claimed = 1,
    Refunded = 2,
}

/// Who funded a gift: a normal Stellar wallet, or another Gmail Pay (Google) account.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Sender {
    Wallet(Address),
    Google(BytesN<32>),
    /// USDC burned on another chain (CCTP source domain, sender as 32 bytes) and minted here.
    Bridge(u32, BytesN<32>),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gift {
    pub from: Sender,
    /// sha256 of the lowercase recipient email.
    pub email_hash: BytesN<32>,
    pub amount: i128,
    pub expires_at: u64,
    pub status: GiftStatus,
}

#[contracttype]
enum DataKey {
    Config,
    Key(String),
    GiftCount,
    Gift(u64),
    Balance(BytesN<32>),
    Seq(BytesN<32>),
    Session(BytesN<32>),
    UsedNonce(BytesN<32>),
    Spent(BytesN<32>, u64),
    Provider(u32),
    Passkey(BytesN<32>),
    Cctp,
}

fn config(env: &Env) -> Result<Config, Error> {
    env.storage().instance().get(&DataKey::Config).ok_or(Error::NotInitialized)
}

fn bump_instance(env: &Env) {
    env.storage().instance().extend_ttl(30 * LEDGERS_PER_DAY, 120 * LEDGERS_PER_DAY);
}

fn bump(env: &Env, key: &DataKey) {
    env.storage().persistent().extend_ttl(key, 30 * LEDGERS_PER_DAY, 120 * LEDGERS_PER_DAY);
}

fn eq_str(s: &String, bytes: &[u8]) -> bool {
    if s.len() as usize != bytes.len() || bytes.len() > 256 {
        return false;
    }
    let mut buf = [0u8; 256];
    s.copy_into_slice(&mut buf[..bytes.len()]);
    &buf[..bytes.len()] == bytes
}

fn hex32(digest: &[u8; 32]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, b) in digest.iter().enumerate() {
        out[2 * i] = HEX[(b >> 4) as usize];
        out[2 * i + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

/// Domain prefix for everything we hash: network id || this contract's address.
fn domain(env: &Env) -> Bytes {
    let mut b = Bytes::from_array(env, &env.ledger().network_id().to_array());
    b.append(&env.current_contract_address().to_xdr(env));
    b
}

/// The `nonce` the browser must put in Google's sign-in request for `session_pubkey`.
pub fn expected_nonce(env: &Env, session_pubkey: &BytesN<32>) -> [u8; 64] {
    let mut b = domain(env);
    b.append(&Bytes::from_array(env, &session_pubkey.to_array()));
    hex32(&env.crypto().sha256(&b).to_array())
}

fn add_balance(env: &Env, id: &BytesN<32>, delta: i128) {
    let k = DataKey::Balance(id.clone());
    let v: i128 = env.storage().persistent().get(&k).unwrap_or(0);
    env.storage().persistent().set(&k, &(v + delta));
    bump(env, &k);
}

#[contract]
pub struct GmailPay;

#[contractimpl]
impl GmailPay {
    pub fn __constructor(env: Env, admin: Address, client_id: String, token: Address, max_gift: i128, daily_limit: i128) {
        let cfg = Config { admin, client_id, token, max_gift, daily_limit };
        env.storage().instance().set(&DataKey::Config, &cfg);
        bump_instance(&env);
    }

    // ---------------------------------------------------------------- keys

    /// Register one of Google's signing keys (from its published JWKS) under its key id.
    /// Hackathon version: a single admin (see README, "Honest limits").
    pub fn set_key(env: Env, kid: String, modulus: BytesN<256>) -> Result<(), Error> {
        Self::set_provider_key(env, kid, modulus, GOOGLE)
    }

    /// Register a signing key for any provider (0 = Google).
    pub fn set_provider_key(env: Env, kid: String, modulus: BytesN<256>, provider: u32) -> Result<(), Error> {
        config(&env)?.admin.require_auth();
        if provider != GOOGLE && !env.storage().instance().has(&DataKey::Provider(provider)) {
            return Err(Error::UnknownProvider);
        }
        let m = modulus.to_array();
        if !rsa::valid_modulus(&m) {
            return Err(Error::InvalidKey);
        }
        let rr = BytesN::from_array(&env, &rsa::r_squared(&m));
        let k = DataKey::Key(kid);
        env.storage().persistent().set(&k, &RsaKey { modulus, rr, provider });
        bump(&env, &k);
        bump_instance(&env);
        Ok(())
    }

    /// Add or update an extra sign-in provider (ids 1 and up).
    pub fn set_provider(env: Env, id: u32, provider: Provider) -> Result<(), Error> {
        config(&env)?.admin.require_auth();
        if id == GOOGLE {
            return Err(Error::UnknownProvider);
        }
        if provider.name.len() == 0 || provider.name.len() > 32 || provider.issuer.len() > 256 || provider.client_id.len() > 256 {
            return Err(Error::UnknownProvider);
        }
        env.storage().instance().set(&DataKey::Provider(id), &provider);
        bump_instance(&env);
        Ok(())
    }

    pub fn provider(env: Env, id: u32) -> Option<Provider> {
        env.storage().instance().get(&DataKey::Provider(id))
    }

    pub fn remove_key(env: Env, kid: String) -> Result<(), Error> {
        config(&env)?.admin.require_auth();
        env.storage().persistent().remove(&DataKey::Key(kid));
        Ok(())
    }

    /// True when `signature` is a valid RS256 signature over `signing_input` by key `kid`.
    pub fn verify_rs256(env: Env, kid: String, signing_input: Bytes, signature: BytesN<256>) -> Result<bool, Error> {
        let key: RsaKey = env.storage().persistent().get(&DataKey::Key(kid)).ok_or(Error::UnknownKey)?;
        let digest = env.crypto().sha256(&signing_input).to_array();
        Ok(rsa::verify_pkcs1_sha256(&key.modulus.to_array(), &key.rr.to_array(), &digest, &signature.to_array()))
    }

    // --------------------------------------------------------------- login

    /// Sign in with a Google ID token. `signing_input` is the token's "header.payload"
    /// and `signature` its RS256 signature. Returns the caller's identity
    /// (sha256("google:" + sub)) and opens a session for `session_pubkey`.
    pub fn login(
        env: Env,
        kid: String,
        signing_input: Bytes,
        signature: BytesN<256>,
        session_pubkey: BytesN<32>,
    ) -> Result<BytesN<32>, Error> {
        let cfg = config(&env)?;
        bump_instance(&env);

        // 1. The provider's signature, checked here, before anything is parsed.
        let key: RsaKey = env.storage().persistent().get(&DataKey::Key(kid.clone())).ok_or(Error::UnknownKey)?;
        let digest = env.crypto().sha256(&signing_input).to_array();
        if !rsa::verify_pkcs1_sha256(&key.modulus.to_array(), &key.rr.to_array(), &digest, &signature.to_array()) {
            return Err(Error::BadSignature);
        }
        let extra: Option<Provider> = if key.provider == GOOGLE {
            None
        } else {
            Some(env.storage().instance().get(&DataKey::Provider(key.provider)).ok_or(Error::UnknownProvider)?)
        };

        // 2. Split and decode the token.
        let len = signing_input.len() as usize;
        if len > jwt::MAX_TOKEN {
            return Err(Error::BadToken);
        }
        let mut buf = [0u8; jwt::MAX_TOKEN];
        signing_input.copy_into_slice(&mut buf[..len]);
        let tok = &buf[..len];
        let dot = tok.iter().position(|c| *c == b'.').ok_or(Error::BadToken)?;
        if tok[dot + 1..].contains(&b'.') {
            return Err(Error::BadToken);
        }
        let mut hbuf = [0u8; jwt::MAX_HEADER];
        let hlen = jwt::b64url_decode(&tok[..dot], &mut hbuf).map_err(|_| Error::BadToken)?;
        let mut pbuf = [0u8; jwt::MAX_PAYLOAD];
        let plen = jwt::b64url_decode(&tok[dot + 1..], &mut pbuf).map_err(|_| Error::BadToken)?;

        // 3. Header: algorithm and key id must match what we verified with.
        let h = jwt::parse_header(&hbuf[..hlen]).map_err(|_| Error::BadToken)?;
        if jwt::as_str(h.alg).map_err(|_| Error::BadToken)? != Some(&b"RS256"[..]) {
            return Err(Error::WrongAlgorithm);
        }
        match jwt::as_str(h.kid).map_err(|_| Error::BadToken)? {
            Some(k) if eq_str(&kid, k) => {}
            _ => return Err(Error::WrongKeyId),
        }

        // 4. Claims.
        let c = jwt::parse_claims(&pbuf[..plen]).map_err(|_| Error::BadToken)?;
        let iss = jwt::as_str(c.iss).map_err(|_| Error::BadToken)?;
        let aud_ok = |a: &[u8]| match &extra {
            None => eq_str(&cfg.client_id, a),
            Some(p) => eq_str(&p.client_id, a),
        };
        let iss_ok = match (&extra, iss) {
            (None, Some(i)) => i == &b"https://accounts.google.com"[..] || i == &b"accounts.google.com"[..],
            (Some(p), Some(i)) => eq_str(&p.issuer, i),
            _ => false,
        };
        if !iss_ok {
            return Err(Error::WrongIssuer);
        }
        match jwt::as_str(c.aud).map_err(|_| Error::BadToken)? {
            Some(a) if aud_ok(a) => {}
            _ => return Err(Error::WrongAudience),
        }
        let now = env.ledger().timestamp();
        let exp = match c.exp {
            Some(jwt::Value::Num(v)) => v,
            _ => return Err(Error::BadToken),
        };
        if exp <= now {
            return Err(Error::TokenExpired);
        }
        match c.iat {
            Some(jwt::Value::Num(v)) if v <= now + CLOCK_SKEW => {}
            Some(jwt::Value::Num(_)) => return Err(Error::TokenNotYetValid),
            _ => return Err(Error::BadToken),
        }
        match c.nbf {
            None => {}
            Some(jwt::Value::Num(v)) if v <= now + CLOCK_SKEW => {}
            Some(jwt::Value::Num(_)) => return Err(Error::TokenNotYetValid),
            _ => return Err(Error::BadToken),
        }
        let require_verified = extra.as_ref().map(|p| p.require_verified).unwrap_or(true);
        match c.email_verified {
            Some(jwt::Value::Bool(true)) => {}
            None if !require_verified => {}
            _ => return Err(Error::EmailNotVerified),
        }
        let email = match (jwt::as_str(c.email).map_err(|_| Error::BadToken)?, &extra) {
            (Some(e), _) => e,
            // Microsoft personal accounts may carry the sign-in email only as preferred_username.
            (None, Some(_)) => jwt::as_str(c.preferred_username).map_err(|_| Error::BadToken)?.ok_or(Error::BadToken)?,
            (None, None) => return Err(Error::BadToken),
        };
        let sub = jwt::as_str(c.sub).map_err(|_| Error::BadToken)?.ok_or(Error::BadToken)?;
        if email.is_empty() || email.len() > 254 || sub.is_empty() || sub.len() > 255 {
            return Err(Error::BadToken);
        }

        // 5. The nonce binds this login to the session key, this network and this contract.
        let nonce = jwt::as_str(c.nonce).map_err(|_| Error::BadToken)?.ok_or(Error::WrongNonce)?;
        if nonce != &expected_nonce(&env, &session_pubkey)[..] {
            return Err(Error::WrongNonce);
        }

        // 6. One use per token.
        let nonce_key = DataKey::UsedNonce(env.crypto().sha256(&Bytes::from_slice(&env, nonce)).to_bytes());
        if env.storage().temporary().has(&nonce_key) {
            return Err(Error::TokenReplayed);
        }
        env.storage().temporary().set(&nonce_key, &true);
        env.storage().temporary().extend_ttl(&nonce_key, LEDGERS_PER_DAY, LEDGERS_PER_DAY);

        // 7. Identity and session.
        let mut idb = match &extra {
            None => Bytes::from_slice(&env, b"google:"),
            Some(p) => {
                let mut b = Bytes::new(&env);
                let mut nb = [0u8; 32];
                let n = (p.name.len() as usize).min(32);
                p.name.copy_into_slice(&mut nb[..n]);
                b.append(&Bytes::from_slice(&env, &nb[..n]));
                b.append(&Bytes::from_slice(&env, b":"));
                b
            }
        };
        idb.append(&Bytes::from_slice(&env, sub));
        let identity = env.crypto().sha256(&idb).to_bytes();

        let mut lower = [0u8; 254];
        for (i, ch) in email.iter().enumerate() {
            lower[i] = ch.to_ascii_lowercase();
        }
        let email_hash = env.crypto().sha256(&Bytes::from_slice(&env, &lower[..email.len()])).to_bytes();

        let expires_at = if exp < now + SESSION_MAX { exp } else { now + SESSION_MAX };
        let sk = DataKey::Session(identity.clone());
        env.storage().temporary().set(&sk, &Session { pubkey: session_pubkey, email_hash, expires_at });
        env.storage().temporary().extend_ttl(&sk, LEDGERS_PER_DAY, LEDGERS_PER_DAY);

        env.events().publish((soroban_sdk::symbol_short!("login"),), identity.clone());
        Ok(identity)
    }

    /// Checks the session key's signature over (domain, identity, action, seq, payload)
    /// and advances the sequence number so the signature can't be used twice.
    fn authorize(env: &Env, identity: &BytesN<32>, action: u32, payload: &Bytes, sig: &BytesN<64>) -> Result<Session, Error> {
        Self::authorize_digest(env, identity, action, payload, sig).map(|(s, _)| s)
    }

    /// Checks the session signature over the action and returns the session and the signed digest.
    fn authorize_digest(
        env: &Env,
        identity: &BytesN<32>,
        action: u32,
        payload: &Bytes,
        sig: &BytesN<64>,
    ) -> Result<(Session, BytesN<32>), Error> {
        let session: Session =
            env.storage().temporary().get(&DataKey::Session(identity.clone())).ok_or(Error::NoSession)?;
        if env.ledger().timestamp() > session.expires_at {
            return Err(Error::SessionExpired);
        }
        let seq_key = DataKey::Seq(identity.clone());
        let seq: u64 = env.storage().persistent().get(&seq_key).unwrap_or(0);
        let mut msg = domain(env);
        msg.append(&Bytes::from_array(env, &identity.to_array()));
        msg.append(&Bytes::from_array(env, &action.to_be_bytes()));
        msg.append(&Bytes::from_array(env, &seq.to_be_bytes()));
        msg.append(payload);
        let digest: Bytes = env.crypto().sha256(&msg).into();
        env.crypto().ed25519_verify(&session.pubkey, &digest, sig); // traps if invalid
        env.storage().persistent().set(&seq_key, &(seq + 1));
        bump(env, &seq_key);
        let d: [u8; 32] = {
            let mut a = [0u8; 32];
            digest.copy_into_slice(&mut a);
            a
        };
        Ok((session, BytesN::from_array(env, &d)))
    }

    /// Checks a WebAuthn assertion by the account's passkey over `digest` (the action digest).
    fn check_passkey(env: &Env, identity: &BytesN<32>, digest: &BytesN<32>, wa: &WebAuthn) -> Result<(), Error> {
        let pk: Passkey = env.storage().persistent().get(&DataKey::Passkey(identity.clone())).ok_or(Error::NoPasskey)?;
        Self::check_assertion(env, &pk.pubkey, digest, wa)
    }

    fn check_assertion(env: &Env, pubkey: &BytesN<65>, digest: &BytesN<32>, wa: &WebAuthn) -> Result<(), Error> {
        // authenticatorData: rpIdHash(32) | flags(1) | signCount(4) | ...; flag 0x01 = user present.
        if wa.authenticator_data.len() < 37 || wa.authenticator_data.get(32).unwrap_or(0) & 0x01 == 0 {
            return Err(Error::BadPasskeyAssertion);
        }
        let len = wa.client_data_json.len() as usize;
        if len > webauthn::MAX_CLIENT_DATA {
            return Err(Error::BadPasskeyAssertion);
        }
        let mut cd = [0u8; webauthn::MAX_CLIENT_DATA];
        wa.client_data_json.copy_into_slice(&mut cd[..len]);
        if !webauthn::client_data_ok(&cd[..len], &digest.to_array()) {
            return Err(Error::BadPasskeyAssertion);
        }
        let mut msg = wa.authenticator_data.clone();
        msg.append(&env.crypto().sha256(&wa.client_data_json).into());
        let h = env.crypto().sha256(&msg);
        env.crypto().secp256r1_verify(pubkey, &h, &wa.signature); // traps if invalid
        Ok(())
    }

    pub fn logout(env: Env, identity: BytesN<32>, sig: BytesN<64>) -> Result<(), Error> {
        Self::authorize(&env, &identity, ACT_LOGOUT, &Bytes::new(&env), &sig)?;
        env.storage().temporary().remove(&DataKey::Session(identity));
        Ok(())
    }

    // --------------------------------------------------------------- gifts

    /// Lock `amount` for whoever proves, with Google, that they own the email
    /// whose lowercase sha256 is `email_hash`. Refundable after `expires_at`.
    pub fn send(env: Env, from: Address, email_hash: BytesN<32>, amount: i128, expires_at: u64) -> Result<u64, Error> {
        from.require_auth();
        let cfg = config(&env)?;
        let id = Self::open_gift(&env, &cfg, Sender::Wallet(from.clone()), email_hash, amount, expires_at)?;
        token::TokenClient::new(&env, &cfg.token).transfer(&from, &env.current_contract_address(), &amount);
        Ok(id)
    }

    /// Bulk payouts: one transfer in, one gift per (email_hash, amount).
    pub fn send_many(env: Env, from: Address, gifts: Vec<(BytesN<32>, i128)>, expires_at: u64) -> Result<Vec<u64>, Error> {
        from.require_auth();
        if gifts.len() > MAX_BATCH {
            return Err(Error::BatchTooLarge);
        }
        let cfg = config(&env)?;
        let mut ids = Vec::new(&env);
        let mut total: i128 = 0;
        for (h, amt) in gifts.iter() {
            ids.push_back(Self::open_gift(&env, &cfg, Sender::Wallet(from.clone()), h, amt, expires_at)?);
            total += amt;
        }
        token::TokenClient::new(&env, &cfg.token).transfer(&from, &env.current_contract_address(), &total);
        Ok(ids)
    }

    fn open_gift(env: &Env, cfg: &Config, from: Sender, email_hash: BytesN<32>, amount: i128, expires_at: u64) -> Result<u64, Error> {
        if amount <= 0 || amount > cfg.max_gift {
            return Err(Error::InvalidAmount);
        }
        let now = env.ledger().timestamp();
        if expires_at <= now || expires_at > now + MAX_GIFT_DAYS * DAY {
            return Err(Error::BadExpiry);
        }
        let id: u64 = env.storage().instance().get(&DataKey::GiftCount).unwrap_or(0) + 1;
        env.storage().instance().set(&DataKey::GiftCount, &id);
        bump_instance(env);
        let k = DataKey::Gift(id);
        let gift = Gift { from, email_hash: email_hash.clone(), amount, expires_at, status: GiftStatus::Open };
        env.storage().persistent().set(&k, &gift);
        bump(env, &k);
        env.events().publish((soroban_sdk::symbol_short!("sent"), id), (email_hash, amount));
        Ok(id)
    }

    /// Claim a gift into the Google account `identity`. Signed by its session key.
    pub fn claim(env: Env, identity: BytesN<32>, gift_id: u64, sig: BytesN<64>) -> Result<i128, Error> {
        let payload = Bytes::from_array(&env, &gift_id.to_be_bytes());
        let session = Self::authorize(&env, &identity, ACT_CLAIM, &payload, &sig)?;
        let k = DataKey::Gift(gift_id);
        let mut gift: Gift = env.storage().persistent().get(&k).ok_or(Error::GiftNotFound)?;
        if gift.status != GiftStatus::Open {
            return Err(Error::GiftClosed);
        }
        if gift.email_hash != session.email_hash {
            return Err(Error::NotYourGift);
        }
        if env.ledger().timestamp() > gift.expires_at && !matches!(gift.from, Sender::Bridge(..)) {
            return Err(Error::GiftExpired);
        }
        gift.status = GiftStatus::Claimed;
        env.storage().persistent().set(&k, &gift);
        add_balance(&env, &identity, gift.amount);
        env.events().publish((soroban_sdk::symbol_short!("claimed"), gift_id), identity);
        Ok(gift.amount)
    }

    /// Return a gift nobody claimed before it expired to whoever funded it.
    /// Wallet senders must sign; Google-funded gifts go back to the sender's
    /// Gmail Pay balance, so anyone may trigger that.
    pub fn refund(env: Env, gift_id: u64) -> Result<(), Error> {
        let cfg = config(&env)?;
        let k = DataKey::Gift(gift_id);
        let mut gift: Gift = env.storage().persistent().get(&k).ok_or(Error::GiftNotFound)?;
        match &gift.from {
            Sender::Wallet(a) => a.require_auth(),
            // The sender is on another chain; the gift stays claimable instead.
            Sender::Bridge(..) => return Err(Error::NotRefundable),
            Sender::Google(_) => {}
        }
        if gift.status != GiftStatus::Open {
            return Err(Error::GiftClosed);
        }
        if env.ledger().timestamp() <= gift.expires_at {
            return Err(Error::NotExpiredYet);
        }
        gift.status = GiftStatus::Refunded;
        env.storage().persistent().set(&k, &gift);
        match &gift.from {
            Sender::Wallet(a) => token::TokenClient::new(&env, &cfg.token).transfer(&env.current_contract_address(), a, &gift.amount),
            Sender::Google(id) => add_balance(&env, id, gift.amount),
            Sender::Bridge(..) => return Err(Error::NotRefundable),
        }
        env.events().publish((soroban_sdk::symbol_short!("refunded"), gift_id), gift.amount);
        Ok(())
    }

    /// Pay another email from the balance. Above the daily cap, `passkey` must also sign.
    pub fn pay_email(
        env: Env,
        identity: BytesN<32>,
        email_hash: BytesN<32>,
        amount: i128,
        expires_at: u64,
        sig: BytesN<64>,
        passkey: Option<WebAuthn>,
    ) -> Result<u64, Error> {
        let mut payload = Bytes::from_array(&env, &email_hash.to_array());
        payload.append(&Bytes::from_array(&env, &amount.to_be_bytes()));
        payload.append(&Bytes::from_array(&env, &expires_at.to_be_bytes()));
        let (_, digest) = Self::authorize_digest(&env, &identity, ACT_PAY_EMAIL, &payload, &sig)?;
        let pk_ok = Self::passkey_gate(&env, &identity, &digest, &passkey)?;
        let cfg = config(&env)?;
        Self::spend(&env, &cfg, &identity, amount, pk_ok)?;
        Self::open_gift(&env, &cfg, Sender::Google(identity), email_hash, amount, expires_at)
    }

    /// Bulk payout from the balance: one signature for up to 50 emails.
    pub fn pay_many(
        env: Env,
        identity: BytesN<32>,
        gifts: Vec<(BytesN<32>, i128)>,
        expires_at: u64,
        sig: BytesN<64>,
        passkey: Option<WebAuthn>,
    ) -> Result<Vec<u64>, Error> {
        if gifts.len() == 0 || gifts.len() > MAX_BATCH {
            return Err(Error::BatchTooLarge);
        }
        let mut payload = Bytes::new(&env);
        let mut total: i128 = 0;
        for (h, a) in gifts.iter() {
            if a <= 0 {
                return Err(Error::InvalidAmount);
            }
            payload.append(&Bytes::from_array(&env, &h.to_array()));
            payload.append(&Bytes::from_array(&env, &a.to_be_bytes()));
            total = total.checked_add(a).ok_or(Error::InvalidAmount)?;
        }
        payload.append(&Bytes::from_array(&env, &expires_at.to_be_bytes()));
        let (_, digest) = Self::authorize_digest(&env, &identity, ACT_PAY_MANY, &payload, &sig)?;
        let pk_ok = Self::passkey_gate(&env, &identity, &digest, &passkey)?;
        let cfg = config(&env)?;
        Self::spend(&env, &cfg, &identity, total, pk_ok)?;
        let mut ids = Vec::new(&env);
        for (h, a) in gifts.iter() {
            ids.push_back(Self::open_gift(&env, &cfg, Sender::Google(identity.clone()), h, a, expires_at)?);
        }
        Ok(ids)
    }

    fn passkey_gate(env: &Env, identity: &BytesN<32>, digest: &BytesN<32>, passkey: &Option<WebAuthn>) -> Result<bool, Error> {
        match passkey {
            Some(wa) => Self::check_passkey(env, identity, digest, wa).map(|_| true),
            None => Ok(false),
        }
    }

    // ---------------------------------------------------------- cross-chain

    /// Set Circle's CctpForwarder contract (testnet: CA66Q2WF...T4VSZ). Admin only.
    pub fn set_cctp(env: Env, forwarder: Address) -> Result<(), Error> {
        config(&env)?.admin.require_auth();
        env.storage().instance().set(&DataKey::Cctp, &forwarder);
        bump_instance(&env);
        Ok(())
    }

    /// Finish a CCTP transfer from another chain and turn it into a gift.
    ///
    /// The sender burned USDC with `depositForBurnWithHook` (mintRecipient and destinationCaller =
    /// the CctpForwarder) and hook data = forwarder hook naming this contract, followed by
    /// email_hash (32) || expires_at (8, big-endian). Anyone may submit the message and Circle's
    /// attestation; the forwarder checks the attestation and mints, and the gift amount is the
    /// USDC this contract actually received.
    pub fn receive_cctp(env: Env, message: Bytes, attestation: Bytes) -> Result<u64, Error> {
        let cfg = config(&env)?;
        let fwd: Address = env.storage().instance().get(&DataKey::Cctp).ok_or(Error::BridgeNotConfigured)?;
        let me = env.current_contract_address();
        let (email_hash, expires_at, domain, sender) = cctp::parse(&env, &message, &me).ok_or(Error::BadBridgeMessage)?;
        let tok = token::TokenClient::new(&env, &cfg.token);
        let before = tok.balance(&me);
        env.invoke_contract::<soroban_sdk::Val>(
            &fwd,
            &soroban_sdk::Symbol::new(&env, "mint_and_forward"),
            soroban_sdk::vec![&env, message.into_val(&env), attestation.into_val(&env)],
        );
        let got = tok.balance(&me) - before;
        if got <= 0 {
            return Err(Error::NothingBridged);
        }
        let id = Self::open_gift(&env, &cfg, Sender::Bridge(domain, sender), email_hash, got, expires_at)?;
        env.events().publish((soroban_sdk::symbol_short!("bridged"), id), (domain, got));
        Ok(id)
    }

    // ------------------------------------------------------------ passkeys

    /// Add a passkey. If one is already set, replacing it needs the old passkey's assertion:
    /// a stolen Google login cannot swap the account's signers.
    pub fn set_passkey(
        env: Env,
        identity: BytesN<32>,
        pubkey: BytesN<65>,
        cred_id: Bytes,
        sig: BytesN<64>,
        passkey: Option<WebAuthn>,
    ) -> Result<(), Error> {
        if cred_id.len() == 0 || cred_id.len() > 1024 || pubkey.get(0) != Some(4) {
            return Err(Error::InvalidKey);
        }
        let mut payload = Bytes::from_array(&env, &pubkey.to_array());
        payload.append(&env.crypto().sha256(&cred_id).into());
        let (_, digest) = Self::authorize_digest(&env, &identity, ACT_SET_PASSKEY, &payload, &sig)?;
        let k = DataKey::Passkey(identity.clone());
        if env.storage().persistent().has(&k) {
            let wa = passkey.ok_or(Error::PasskeyRequired)?;
            Self::check_passkey(&env, &identity, &digest, &wa)?;
        }
        env.storage().persistent().set(&k, &Passkey { pubkey, cred_id });
        bump(&env, &k);
        env.events().publish((soroban_sdk::symbol_short!("passkey"),), identity);
        Ok(())
    }

    /// Remove the passkey. Needs the passkey itself.
    pub fn remove_passkey(env: Env, identity: BytesN<32>, sig: BytesN<64>, passkey: WebAuthn) -> Result<(), Error> {
        let (_, digest) = Self::authorize_digest(&env, &identity, ACT_REMOVE_PASSKEY, &Bytes::new(&env), &sig)?;
        Self::check_passkey(&env, &identity, &digest, &passkey)?;
        env.storage().persistent().remove(&DataKey::Passkey(identity));
        Ok(())
    }

    pub fn passkey(env: Env, identity: BytesN<32>) -> Option<Passkey> {
        env.storage().persistent().get(&DataKey::Passkey(identity))
    }

    /// How much this account has spent today (Google-only spending is capped per day).
    pub fn spent_today(env: Env, identity: BytesN<32>) -> i128 {
        env.storage().temporary().get(&DataKey::Spent(identity, env.ledger().timestamp() / DAY)).unwrap_or(0)
    }

    /// Takes `amount` from a Google account's balance, enforcing the daily limit.
    fn spend(env: &Env, cfg: &Config, identity: &BytesN<32>, amount: i128, passkey_ok: bool) -> Result<(), Error> {
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        let bal: i128 = env.storage().persistent().get(&DataKey::Balance(identity.clone())).unwrap_or(0);
        if amount > bal {
            return Err(Error::InsufficientBalance);
        }
        let day = env.ledger().timestamp() / DAY;
        let sk = DataKey::Spent(identity.clone(), day);
        let spent: i128 = env.storage().temporary().get(&sk).unwrap_or(0);
        // Above the daily cap, Google alone is not enough: the passkey must have signed.
        if spent + amount > cfg.daily_limit && !passkey_ok {
            return Err(Error::DailyLimitExceeded);
        }
        env.storage().temporary().set(&sk, &(spent + amount));
        env.storage().temporary().extend_ttl(&sk, 2 * LEDGERS_PER_DAY, 2 * LEDGERS_PER_DAY);
        add_balance(env, identity, -amount);
        Ok(())
    }

    /// Move money from the Google account to any Stellar address, within the daily limit.
    pub fn withdraw(
        env: Env,
        identity: BytesN<32>,
        to: Address,
        amount: i128,
        sig: BytesN<64>,
        passkey: Option<WebAuthn>,
    ) -> Result<(), Error> {
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        let mut payload = to.clone().to_xdr(&env);
        payload.append(&Bytes::from_array(&env, &amount.to_be_bytes()));
        let (_, digest) = Self::authorize_digest(&env, &identity, ACT_WITHDRAW, &payload, &sig)?;
        let pk_ok = Self::passkey_gate(&env, &identity, &digest, &passkey)?;
        let cfg = config(&env)?;
        Self::spend(&env, &cfg, &identity, amount, pk_ok)?;
        token::TokenClient::new(&env, &cfg.token).transfer(&env.current_contract_address(), &to, &amount);
        env.events().publish((soroban_sdk::symbol_short!("withdraw"),), (identity, to, amount));
        Ok(())
    }

    // --------------------------------------------------------------- views

    pub fn config(env: Env) -> Result<Config, Error> {
        config(&env)
    }
    pub fn gift(env: Env, gift_id: u64) -> Option<Gift> {
        env.storage().persistent().get(&DataKey::Gift(gift_id))
    }
    pub fn gift_count(env: Env) -> u64 {
        env.storage().instance().get(&DataKey::GiftCount).unwrap_or(0)
    }
    pub fn balance(env: Env, identity: BytesN<32>) -> i128 {
        env.storage().persistent().get(&DataKey::Balance(identity)).unwrap_or(0)
    }
    pub fn seq(env: Env, identity: BytesN<32>) -> u64 {
        env.storage().persistent().get(&DataKey::Seq(identity)).unwrap_or(0)
    }
    pub fn session(env: Env, identity: BytesN<32>) -> Option<Session> {
        env.storage().temporary().get(&DataKey::Session(identity))
    }
    /// The nonce to request from Google for this session key (hex).
    pub fn nonce_for(env: Env, session_pubkey: BytesN<32>) -> String {
        let n = expected_nonce(&env, &session_pubkey);
        String::from_bytes(&env, &n)
    }
}

#[cfg(test)]
mod vectors;
#[cfg(test)]
mod test;
#[cfg(test)]
mod attack_vectors;

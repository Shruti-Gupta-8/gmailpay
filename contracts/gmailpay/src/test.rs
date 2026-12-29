extern crate std;

use super::*;
use crate::vectors::N;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use ::rsa::{pkcs1v15::SigningKey as RsaSigner, pkcs8::DecodePrivateKey, signature::SignatureEncoding, RsaPrivateKey};
use sha2::{Digest, Sha256};
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::{StellarAssetClient, TokenClient},
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, String,
};
use std::{format, string::String as StdString, vec::Vec as StdVec};

const PEM: &str = include_str!("testdata/test_key.pem");
const CLIENT_ID: &str = "test-client.apps.googleusercontent.com";
const KID: &str = "test-kid";
const NOW: u64 = 1_767_000_000;

struct T {
    env: Env,
    c: GmailPayClient<'static>,
    token: TokenClient<'static>,
    sender: Address,
}

fn setup() -> T {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.timestamp = NOW);
    let admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(admin.clone());
    let token = TokenClient::new(&env, &sac.address());
    let sender = Address::generate(&env);
    StellarAssetClient::new(&env, &sac.address()).mint(&sender, &1_000_0000000);
    let id = env.register(
        GmailPay,
        (admin, String::from_str(&env, CLIENT_ID), sac.address(), 500_0000000i128, 100_0000000i128),
    );
    let c = GmailPayClient::new(&env, &id);
    c.set_key(&String::from_str(&env, KID), &BytesN::from_array(&env, &<[u8; 256]>::try_from(N).unwrap()));
    T { env, c, token, sender }
}

fn email_hash(env: &Env, email: &str) -> BytesN<32> {
    let d: [u8; 32] = Sha256::digest(email.to_lowercase().as_bytes()).into();
    BytesN::from_array(env, &d)
}

fn session_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn pubkey(env: &Env, k: &SigningKey) -> BytesN<32> {
    BytesN::from_array(env, &k.verifying_key().to_bytes())
}

/// What the browser does: nonce = hex(sha256(network_id || contract address XDR || session pubkey)).
fn nonce_for(t: &T, k: &SigningKey) -> StdString {
    let mut pre = t.env.ledger().network_id().to_array().to_vec();
    let addr = t.c.address.clone().to_xdr(&t.env);
    let mut ab = std::vec![0u8; addr.len() as usize];
    addr.copy_into_slice(&mut ab);
    pre.extend_from_slice(&ab);
    pre.extend_from_slice(&k.verifying_key().to_bytes());
    hex::encode(Sha256::digest(&pre))
}

struct Tok {
    alg: &'static str,
    kid: &'static str,
    iss: &'static str,
    aud: &'static str,
    email: &'static str,
    sub: &'static str,
    verified: bool,
    exp: u64,
    iat: u64,
    nonce: StdString,
}

fn tok(nonce: StdString) -> Tok {
    Tok {
        alg: "RS256",
        kid: KID,
        iss: "https://accounts.google.com",
        aud: CLIENT_ID,
        email: "Friend@Gmail.com",
        sub: "110169484474386276334",
        verified: true,
        exp: NOW + 3600,
        iat: NOW - 10,
        nonce,
    }
}

/// Signs a Google-shaped ID token with the test key. Returns (signing_input, signature).
fn sign(env: &Env, t: &Tok) -> (Bytes, BytesN<256>) {
    let header = format!(r#"{{"alg":"{}","kid":"{}","typ":"JWT"}}"#, t.alg, t.kid);
    let payload = format!(
        r#"{{"iss":"{}","azp":"{}","aud":"{}","sub":"{}","email":"{}","email_verified":{},"nonce":"{}","nbf":{},"iat":{},"exp":{},"jti":"abc"}}"#,
        t.iss, t.aud, t.aud, t.sub, t.email, t.verified, t.nonce, t.iat, t.iat, t.exp
    );
    let si = format!("{}.{}", URL_SAFE_NO_PAD.encode(header), URL_SAFE_NO_PAD.encode(payload));
    let key = RsaPrivateKey::from_pkcs8_pem(PEM).unwrap();
    let sig: StdVec<u8> = RsaSigner::<Sha256>::new(key).sign(si.as_bytes()).to_vec();
    (Bytes::from_slice(env, si.as_bytes()), BytesN::from_array(env, &<[u8; 256]>::try_from(sig.as_slice()).unwrap()))
}

fn login(t: &T, k: &SigningKey, tk: &Tok) -> Result<BytesN<32>, Error> {
    let (si, sig) = sign(&t.env, tk);
    match t.c.try_login(&String::from_str(&t.env, KID), &si, &sig, &pubkey(&t.env, k)) {
        Ok(Ok(id)) => Ok(id),
        Err(Ok(e)) => Err(e),
        other => panic!("unexpected {:?}", other.is_ok()),
    }
}

/// What the browser does to authorize an action with the session key.
fn act_sig(t: &T, k: &SigningKey, identity: &BytesN<32>, action: u32, payload: &[u8]) -> BytesN<64> {
    let seq = t.c.seq(identity);
    let mut m = t.env.ledger().network_id().to_array().to_vec();
    let addr = t.c.address.clone().to_xdr(&t.env);
    let mut ab = std::vec![0u8; addr.len() as usize];
    addr.copy_into_slice(&mut ab);
    m.extend_from_slice(&ab);
    m.extend_from_slice(&identity.to_array());
    m.extend_from_slice(&action.to_be_bytes());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(payload);
    let digest = Sha256::digest(&m);
    BytesN::from_array(&t.env, &k.sign(&digest).to_bytes())
}

fn send(t: &T, email: &str, amount: i128) -> u64 {
    t.c.send(&t.sender, &email_hash(&t.env, email), &amount, &(NOW + 7 * DAY))
}

// ------------------------------------------------------------------ happy path

#[test]
fn full_flow_send_login_claim_withdraw() {
    let t = setup();
    let gift = send(&t, "friend@gmail.com", 25_0000000);
    let k = session_key(1);
    let id = login(&t, &k, &tok(nonce_for(&t, &k))).unwrap();
    assert!(t.c.session(&id).is_some());

    let sig = act_sig(&t, &k, &id, ACT_CLAIM, &gift.to_be_bytes());
    assert_eq!(t.c.claim(&id, &gift, &sig), 25_0000000);
    assert_eq!(t.c.balance(&id), 25_0000000);

    let to = Address::generate(&t.env);
    let mut payload = StdVec::new();
    let x = to.clone().to_xdr(&t.env);
    let mut xb = std::vec![0u8; x.len() as usize];
    x.copy_into_slice(&mut xb);
    payload.extend_from_slice(&xb);
    payload.extend_from_slice(&10_0000000i128.to_be_bytes());
    let sig = act_sig(&t, &k, &id, ACT_WITHDRAW, &payload);
    t.c.withdraw(&id, &to, &10_0000000, &sig, &None);
    assert_eq!(t.token.balance(&to), 10_0000000);
    assert_eq!(t.c.balance(&id), 15_0000000);
}

#[test]
fn bulk_send_creates_one_gift_each() {
    let t = setup();
    let mut v = Vec::new(&t.env);
    for e in ["a@gmail.com", "b@gmail.com", "c@gmail.com"] {
        v.push_back((email_hash(&t.env, e), 5_0000000i128));
    }
    let ids = t.c.send_many(&t.sender, &v, &(NOW + DAY));
    assert_eq!(ids.len(), 3);
    assert_eq!(t.token.balance(&t.c.address), 15_0000000);
}

#[test]
fn email_match_ignores_case() {
    let t = setup();
    let gift = send(&t, "FRIEND@gmail.COM", 1_0000000);
    let k = session_key(2);
    let id = login(&t, &k, &tok(nonce_for(&t, &k))).unwrap(); // token email is "Friend@Gmail.com"
    let sig = act_sig(&t, &k, &id, ACT_CLAIM, &gift.to_be_bytes());
    assert_eq!(t.c.claim(&id, &gift, &sig), 1_0000000);
}

// ------------------------------------------------------------------ attack lab (login)

#[test]
fn attack_expired_token() {
    let t = setup();
    let k = session_key(3);
    let mut tk = tok(nonce_for(&t, &k));
    tk.exp = NOW - 1;
    assert_eq!(login(&t, &k, &tk), Err(Error::TokenExpired));
}

#[test]
fn attack_token_for_another_app() {
    let t = setup();
    let k = session_key(3);
    let mut tk = tok(nonce_for(&t, &k));
    tk.aud = "evil-app.apps.googleusercontent.com";
    assert_eq!(login(&t, &k, &tk), Err(Error::WrongAudience));
}

#[test]
fn attack_wrong_issuer() {
    let t = setup();
    let k = session_key(3);
    let mut tk = tok(nonce_for(&t, &k));
    tk.iss = "https://evil.example.com";
    assert_eq!(login(&t, &k, &tk), Err(Error::WrongIssuer));
}

#[test]
fn attack_unverified_email() {
    let t = setup();
    let k = session_key(3);
    let mut tk = tok(nonce_for(&t, &k));
    tk.verified = false;
    assert_eq!(login(&t, &k, &tk), Err(Error::EmailNotVerified));
}

#[test]
fn attack_alg_confusion() {
    let t = setup();
    let k = session_key(3);
    let mut tk = tok(nonce_for(&t, &k));
    tk.alg = "none";
    assert_eq!(login(&t, &k, &tk), Err(Error::WrongAlgorithm));
}

#[test]
fn attack_kid_mismatch() {
    let t = setup();
    let k = session_key(3);
    let mut tk = tok(nonce_for(&t, &k));
    tk.kid = "other-kid";
    assert_eq!(login(&t, &k, &tk), Err(Error::WrongKeyId));
}

#[test]
fn attack_token_issued_in_future() {
    let t = setup();
    let k = session_key(3);
    let mut tk = tok(nonce_for(&t, &k));
    tk.iat = NOW + 3000;
    assert_eq!(login(&t, &k, &tk), Err(Error::TokenNotYetValid));
}

#[test]
fn attack_stolen_token_with_other_session_key() {
    // A token made for victim's session key, replayed with the attacker's key.
    let t = setup();
    let victim = session_key(4);
    let attacker = session_key(5);
    let tk = tok(nonce_for(&t, &victim));
    assert_eq!(login(&t, &attacker, &tk), Err(Error::WrongNonce));
}

#[test]
fn attack_replayed_token() {
    let t = setup();
    let k = session_key(6);
    let tk = tok(nonce_for(&t, &k));
    assert!(login(&t, &k, &tk).is_ok());
    assert_eq!(login(&t, &k, &tk), Err(Error::TokenReplayed));
}

#[test]
fn attack_tampered_payload() {
    let t = setup();
    let k = session_key(7);
    let (si, sig) = sign(&t.env, &tok(nonce_for(&t, &k)));
    let mut raw = std::vec![0u8; si.len() as usize];
    si.copy_into_slice(&mut raw);
    let last = raw.len() - 2;
    raw[last] = if raw[last] == b'A' { b'B' } else { b'A' };
    let r = t.c.try_login(&String::from_str(&t.env, KID), &Bytes::from_slice(&t.env, &raw), &sig, &pubkey(&t.env, &k));
    assert_eq!(r, Err(Ok(Error::BadSignature)));
}

#[test]
fn attack_unknown_signing_key() {
    let t = setup();
    let k = session_key(8);
    let (si, sig) = sign(&t.env, &tok(nonce_for(&t, &k)));
    let r = t.c.try_login(&String::from_str(&t.env, "not-registered"), &si, &sig, &pubkey(&t.env, &k));
    assert_eq!(r, Err(Ok(Error::UnknownKey)));
}

// ------------------------------------------------------------------ attack lab (actions)

#[test]
fn attack_claim_someone_elses_gift() {
    let t = setup();
    let gift = send(&t, "victim@gmail.com", 5_0000000);
    let k = session_key(9);
    let id = login(&t, &k, &tok(nonce_for(&t, &k))).unwrap(); // logs in as friend@gmail.com
    let sig = act_sig(&t, &k, &id, ACT_CLAIM, &gift.to_be_bytes());
    assert_eq!(t.c.try_claim(&id, &gift, &sig), Err(Ok(Error::NotYourGift)));
}

#[test]
fn attack_double_claim() {
    let t = setup();
    let gift = send(&t, "friend@gmail.com", 5_0000000);
    let k = session_key(10);
    let id = login(&t, &k, &tok(nonce_for(&t, &k))).unwrap();
    let sig = act_sig(&t, &k, &id, ACT_CLAIM, &gift.to_be_bytes());
    t.c.claim(&id, &gift, &sig);
    let sig = act_sig(&t, &k, &id, ACT_CLAIM, &gift.to_be_bytes());
    assert_eq!(t.c.try_claim(&id, &gift, &sig), Err(Ok(Error::GiftClosed)));
}

#[test]
fn attack_relayer_forges_action() {
    // The relayer has no session key, so it can't claim or redirect money.
    let t = setup();
    let gift = send(&t, "friend@gmail.com", 5_0000000);
    let k = session_key(11);
    let id = login(&t, &k, &tok(nonce_for(&t, &k))).unwrap();
    let relayer = session_key(99);
    let sig = act_sig(&t, &relayer, &id, ACT_CLAIM, &gift.to_be_bytes());
    assert!(t.c.try_claim(&id, &gift, &sig).is_err());
}

#[test]
fn attack_replayed_action_signature() {
    let t = setup();
    let g1 = send(&t, "friend@gmail.com", 5_0000000);
    let k = session_key(12);
    let id = login(&t, &k, &tok(nonce_for(&t, &k))).unwrap();
    let sig = act_sig(&t, &k, &id, ACT_CLAIM, &g1.to_be_bytes());
    t.c.claim(&id, &g1, &sig);
    let g2 = send(&t, "friend@gmail.com", 5_0000000);
    // Same signature again (old sequence number) must not work for anything.
    assert!(t.c.try_claim(&id, &g2, &sig).is_err());
}

#[test]
fn attack_withdraw_redirected_by_relayer() {
    // User signs "send 10 to A"; relayer submits "send 10 to B".
    let t = setup();
    let gift = send(&t, "friend@gmail.com", 50_0000000);
    let k = session_key(13);
    let id = login(&t, &k, &tok(nonce_for(&t, &k))).unwrap();
    t.c.claim(&id, &gift, &act_sig(&t, &k, &id, ACT_CLAIM, &gift.to_be_bytes()));
    let a = Address::generate(&t.env);
    let b = Address::generate(&t.env);
    let x = a.clone().to_xdr(&t.env);
    let mut payload = std::vec![0u8; x.len() as usize];
    x.copy_into_slice(&mut payload);
    payload.extend_from_slice(&10_0000000i128.to_be_bytes());
    let sig = act_sig(&t, &k, &id, ACT_WITHDRAW, &payload);
    assert!(t.c.try_withdraw(&id, &b, &10_0000000, &sig, &None).is_err());
    assert_eq!(t.token.balance(&b), 0);
}

#[test]
fn attack_over_daily_limit() {
    let t = setup();
    let gift = send(&t, "friend@gmail.com", 300_0000000);
    let k = session_key(14);
    let id = login(&t, &k, &tok(nonce_for(&t, &k))).unwrap();
    t.c.claim(&id, &gift, &act_sig(&t, &k, &id, ACT_CLAIM, &gift.to_be_bytes()));
    let to = Address::generate(&t.env);
    let x = to.clone().to_xdr(&t.env);
    let mut payload = std::vec![0u8; x.len() as usize];
    x.copy_into_slice(&mut payload);
    payload.extend_from_slice(&150_0000000i128.to_be_bytes());
    let sig = act_sig(&t, &k, &id, ACT_WITHDRAW, &payload);
    assert_eq!(t.c.try_withdraw(&id, &to, &150_0000000, &sig, &None), Err(Ok(Error::DailyLimitExceeded)));
}

#[test]
fn attack_session_used_after_expiry() {
    let t = setup();
    let gift = send(&t, "friend@gmail.com", 5_0000000);
    let k = session_key(15);
    let id = login(&t, &k, &tok(nonce_for(&t, &k))).unwrap();
    t.env.ledger().with_mut(|l| l.timestamp = NOW + 2 * SESSION_MAX);
    let sig = act_sig(&t, &k, &id, ACT_CLAIM, &gift.to_be_bytes());
    assert_eq!(t.c.try_claim(&id, &gift, &sig), Err(Ok(Error::SessionExpired)));
}

// ------------------------------------------------------------------ refunds and limits

#[test]
fn refund_only_after_expiry_and_only_once() {
    let t = setup();
    let before = t.token.balance(&t.sender);
    let gift = send(&t, "friend@gmail.com", 5_0000000);
    assert_eq!(t.c.try_refund(&gift), Err(Ok(Error::NotExpiredYet)));
    t.env.ledger().with_mut(|l| l.timestamp = NOW + 8 * DAY);
    t.c.refund(&gift);
    assert_eq!(t.token.balance(&t.sender), before);
    assert_eq!(t.c.try_refund(&gift), Err(Ok(Error::GiftClosed)));
}

#[test]
fn gift_amount_and_expiry_limits() {
    let t = setup();
    let h = email_hash(&t.env, "x@gmail.com");
    assert_eq!(t.c.try_send(&t.sender, &h, &0, &(NOW + DAY)), Err(Ok(Error::InvalidAmount)));
    assert_eq!(t.c.try_send(&t.sender, &h, &600_0000000, &(NOW + DAY)), Err(Ok(Error::InvalidAmount)));
    assert_eq!(t.c.try_send(&t.sender, &h, &1, &(NOW - 1)), Err(Ok(Error::BadExpiry)));
    assert_eq!(t.c.try_send(&t.sender, &h, &1, &(NOW + 100 * DAY)), Err(Ok(Error::BadExpiry)));
}

// ------------------------------------------------------------------ keys

#[test]
fn on_chain_r_squared_matches_python() {
    assert_eq!(
        rsa::r_squared(&<[u8; 256]>::try_from(N).unwrap()),
        <[u8; 256]>::try_from(crate::vectors::RR).unwrap()
    );
}

#[test]
fn only_admin_can_set_keys() {
    let env = Env::default();
    let admin = Address::generate(&env);
    let tokn = Address::generate(&env);
    let id = env.register(GmailPay, (admin, String::from_str(&env, CLIENT_ID), tokn, 1i128, 1i128));
    let c = GmailPayClient::new(&env, &id);
    assert!(c.try_set_key(&String::from_str(&env, "k"), &BytesN::from_array(&env, &<[u8; 256]>::try_from(N).unwrap())).is_err());
}

#[test]
fn contract_nonce_matches_browser_nonce() {
    let t = setup();
    let k = session_key(20);
    let n = t.c.nonce_for(&pubkey(&t.env, &k));
    assert_eq!(n, String::from_str(&t.env, &nonce_for(&t, &k)));
}

// ------------------------------------------------------------------ Google -> Gmail

fn pay_payload(env: &Env, to_email: &str, amount: i128, expires: u64) -> StdVec<u8> {
    let mut p = email_hash(env, to_email).to_array().to_vec();
    p.extend_from_slice(&amount.to_be_bytes());
    p.extend_from_slice(&expires.to_be_bytes());
    p
}

#[test]
fn google_account_pays_another_gmail_without_any_wallet() {
    let t = setup();
    let gift = send(&t, "friend@gmail.com", 25_0000000);
    let k1 = session_key(30);
    let a = login(&t, &k1, &tok(nonce_for(&t, &k1))).unwrap();
    t.c.claim(&a, &gift, &act_sig(&t, &k1, &a, ACT_CLAIM, &gift.to_be_bytes()));

    // friend pays second@gmail.com from their Gmail Pay balance
    let exp = NOW + DAY;
    let sig = act_sig(&t, &k1, &a, ACT_PAY_EMAIL, &pay_payload(&t.env, "second@gmail.com", 5_0000000, exp));
    let g2 = t.c.pay_email(&a, &email_hash(&t.env, "second@gmail.com"), &5_0000000, &exp, &sig, &None);
    assert_eq!(t.c.balance(&a), 20_0000000);

    // second@gmail.com signs in (different Google account) and claims
    let k2 = session_key(31);
    let mut tk = tok(nonce_for(&t, &k2));
    tk.email = "second@gmail.com";
    tk.sub = "200000000000000000002";
    let b = login(&t, &k2, &tk).unwrap();
    assert_ne!(a, b);
    t.c.claim(&b, &g2, &act_sig(&t, &k2, &b, ACT_CLAIM, &g2.to_be_bytes()));
    assert_eq!(t.c.balance(&b), 5_0000000);
}

#[test]
fn google_gift_refund_returns_to_sender_balance() {
    let t = setup();
    let gift = send(&t, "friend@gmail.com", 10_0000000);
    let k = session_key(32);
    let a = login(&t, &k, &tok(nonce_for(&t, &k))).unwrap();
    t.c.claim(&a, &gift, &act_sig(&t, &k, &a, ACT_CLAIM, &gift.to_be_bytes()));
    let exp = NOW + DAY;
    let sig = act_sig(&t, &k, &a, ACT_PAY_EMAIL, &pay_payload(&t.env, "nobody@gmail.com", 4_0000000, exp));
    let g = t.c.pay_email(&a, &email_hash(&t.env, "nobody@gmail.com"), &4_0000000, &exp, &sig, &None);
    assert_eq!(t.c.balance(&a), 6_0000000);
    t.env.ledger().with_mut(|l| l.timestamp = NOW + 2 * DAY);
    t.c.refund(&g);
    assert_eq!(t.c.balance(&a), 10_0000000);
}

#[test]
fn attack_pay_more_than_balance() {
    let t = setup();
    let gift = send(&t, "friend@gmail.com", 2_0000000);
    let k = session_key(33);
    let a = login(&t, &k, &tok(nonce_for(&t, &k))).unwrap();
    t.c.claim(&a, &gift, &act_sig(&t, &k, &a, ACT_CLAIM, &gift.to_be_bytes()));
    let exp = NOW + DAY;
    let sig = act_sig(&t, &k, &a, ACT_PAY_EMAIL, &pay_payload(&t.env, "x@gmail.com", 3_0000000, exp));
    assert_eq!(t.c.try_pay_email(&a, &email_hash(&t.env, "x@gmail.com"), &3_0000000, &exp, &sig, &None), Err(Ok(Error::InsufficientBalance)));
}

#[test]
fn attack_relayer_changes_pay_recipient() {
    let t = setup();
    let gift = send(&t, "friend@gmail.com", 5_0000000);
    let k = session_key(34);
    let a = login(&t, &k, &tok(nonce_for(&t, &k))).unwrap();
    t.c.claim(&a, &gift, &act_sig(&t, &k, &a, ACT_CLAIM, &gift.to_be_bytes()));
    let exp = NOW + DAY;
    let sig = act_sig(&t, &k, &a, ACT_PAY_EMAIL, &pay_payload(&t.env, "mum@gmail.com", 1_0000000, exp));
    assert!(t.c.try_pay_email(&a, &email_hash(&t.env, "attacker@gmail.com"), &1_0000000, &exp, &sig, &None).is_err());
}

// ------------------------------------------------------------------ byte formats the browser must match

#[test]
fn address_xdr_formats_for_browser() {
    let t = setup();
    // Contract address as ScVal: SCV_ADDRESS(18) || SC_ADDRESS_TYPE_CONTRACT(1) || 32-byte id
    let x = t.c.address.clone().to_xdr(&t.env);
    let mut v = std::vec![0u8; x.len() as usize];
    x.copy_into_slice(&mut v);
    assert_eq!(v.len(), 40);
    assert_eq!(&v[..8], &[0, 0, 0, 18, 0, 0, 0, 1]);
    // Account address as ScVal: SCV_ADDRESS(18) || SC_ADDRESS_TYPE_ACCOUNT(0) || PUBLIC_KEY_TYPE_ED25519(0) || 32 bytes
    let acct = Address::from_str(&t.env, "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF");
    let x = acct.to_xdr(&t.env);
    let mut v = std::vec![0u8; x.len() as usize];
    x.copy_into_slice(&mut v);
    assert_eq!(v.len(), 44);
    assert_eq!(&v[..12], &[0, 0, 0, 18, 0, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn print_cross_language_vectors() {
    // Values the browser (web/core.js) and relayer (relayer/core.py) tests check against.
    let t = setup();
    let k = session_key(20);
    let identity = BytesN::from_array(&t.env, &[7u8; 32]);
    let seq: u64 = 0;
    let mut m = t.env.ledger().network_id().to_array().to_vec();
    let addr = t.c.address.clone().to_xdr(&t.env);
    let mut ab = std::vec![0u8; addr.len() as usize];
    addr.copy_into_slice(&mut ab);
    m.extend_from_slice(&ab);
    m.extend_from_slice(&identity.to_array());
    m.extend_from_slice(&ACT_CLAIM.to_be_bytes());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(&42u64.to_be_bytes());
    std::println!("VEC contract={}", t.c.address.to_string());
    std::println!("VEC network_id={}", hex::encode(t.env.ledger().network_id().to_array()));
    std::println!("VEC session_pub={}", hex::encode(k.verifying_key().to_bytes()));
    std::println!("VEC nonce={}", nonce_for(&t, &k));
    std::println!("VEC claim42_digest={}", hex::encode(Sha256::digest(&m)));
    std::println!("VEC email_hash={}", hex::encode(email_hash(&t.env, "Friend@Gmail.com").to_array()));
}

#[test]
fn attack_lab_tokens_are_refused_for_the_right_reason() {
    // The tokens relayer/attack_lab.py sends to testnet, checked here against the same contract code.
    use crate::attack_vectors::{LAB_CASES, LAB_CONTRACT, LAB_NOW};
    let t = setup();
    assert_eq!(t.c.address.to_string(), String::from_str(&t.env, LAB_CONTRACT));
    assert_eq!(LAB_NOW, NOW);
    let call = |kid: &str, si: &[u8], sig: &[u8], pk: &[u8; 32]| {
        t.c.try_login(
            &String::from_str(&t.env, kid),
            &Bytes::from_slice(&t.env, si),
            &BytesN::from_array(&t.env, &<[u8; 256]>::try_from(sig).unwrap()),
            &BytesN::from_array(&t.env, pk),
        )
    };
    let mut honest = None;
    for (id, kid, si, sig, pk, code) in LAB_CASES.iter() {
        let r = call(kid, si, sig, pk);
        if *code == 0 {
            assert!(matches!(r, Ok(Ok(_))), "{id} should sign in");
            honest = Some((kid, si, sig, pk));
        } else {
            match r {
                Err(Ok(e)) => assert_eq!(e as u32, *code, "{id} refused for the wrong reason"),
                _ => panic!("{id} was not refused"),
            }
        }
    }
    let (kid, si, sig, pk) = honest.unwrap();
    match call(kid, si, sig, pk) {
        Err(Ok(e)) => assert_eq!(e, Error::TokenReplayed),
        _ => panic!("replay was not refused"),
    }
}

// ------------------------------------------------------------------ v2: passkeys, bulk pay, providers

mod v2 {
    use super::*;
    use p256::ecdsa::{signature::Signer as _, Signature as P256Sig, SigningKey as P256Key};

    fn digest(t: &T, identity: &BytesN<32>, action: u32, payload: &[u8]) -> [u8; 32] {
        let seq = t.c.seq(identity);
        let mut m = t.env.ledger().network_id().to_array().to_vec();
        let addr = t.c.address.clone().to_xdr(&t.env);
        let mut ab = std::vec![0u8; addr.len() as usize];
        addr.copy_into_slice(&mut ab);
        m.extend_from_slice(&ab);
        m.extend_from_slice(&identity.to_array());
        m.extend_from_slice(&action.to_be_bytes());
        m.extend_from_slice(&seq.to_be_bytes());
        m.extend_from_slice(payload);
        Sha256::digest(&m).into()
    }

    fn passkey(seed: u8) -> P256Key {
        P256Key::from_bytes(&[seed; 32].into()).unwrap()
    }

    fn pk_pub(env: &Env, k: &P256Key) -> BytesN<65> {
        let p = k.verifying_key().to_encoded_point(false);
        BytesN::from_array(env, &<[u8; 65]>::try_from(p.as_bytes()).unwrap())
    }

    /// What the browser's passkey produces for `navigator.credentials.get({challenge: digest})`.
    fn assertion(env: &Env, k: &P256Key, challenge: &[u8; 32], typ: &str) -> WebAuthn {
        let mut ad = Sha256::digest(b"localhost").to_vec();
        ad.push(0x05); // user present + user verified
        ad.extend_from_slice(&[0, 0, 0, 1]);
        let cd = format!(
            r#"{{"type":"{}","challenge":"{}","origin":"http://localhost:3000","crossOrigin":false}}"#,
            typ,
            URL_SAFE_NO_PAD.encode(challenge)
        );
        let mut msg = ad.clone();
        msg.extend_from_slice(&Sha256::digest(cd.as_bytes()));
        let sig: P256Sig = k.sign(&msg);
        let sig = sig.normalize_s().unwrap_or(sig);
        WebAuthn {
            authenticator_data: Bytes::from_slice(env, &ad),
            client_data_json: Bytes::from_slice(env, cd.as_bytes()),
            signature: BytesN::from_array(env, &<[u8; 64]>::try_from(sig.to_bytes().as_slice()).unwrap()),
        }
    }

    /// Alice signs in, claims a 300 XLM gift (daily cap in setup is 100 XLM) and returns her identity.
    fn rich_alice(t: &T, k: &SigningKey) -> BytesN<32> {
        let id = login(t, k, &tok(nonce_for(t, k))).unwrap();
        let g = send(t, "friend@gmail.com", 300_0000000);
        let sig = act_sig(t, k, &id, ACT_CLAIM, &g.to_be_bytes());
        t.c.claim(&id, &g, &sig);
        id
    }

    fn add_passkey(t: &T, k: &SigningKey, id: &BytesN<32>, pk: &P256Key, old: Option<&P256Key>) -> Result<(), Error> {
        let pubk = pk_pub(&t.env, pk);
        let cred = Bytes::from_slice(&t.env, b"credential-1");
        let mut payload = pubk.to_array().to_vec();
        payload.extend_from_slice(&Sha256::digest(b"credential-1"));
        let d = digest(t, id, ACT_SET_PASSKEY, &payload);
        let sig = act_sig(t, k, id, ACT_SET_PASSKEY, &payload);
        let wa = old.map(|o| assertion(&t.env, o, &d, "webauthn.get"));
        match t.c.try_set_passkey(id, &pubk, &cred, &sig, &wa) {
            Ok(Ok(())) => Ok(()),
            Err(Ok(e)) => Err(e),
            _ => Err(Error::BadPasskeyAssertion),
        }
    }

    fn withdraw_payload(to: &Address, env: &Env, amount: i128) -> StdVec<u8> {
        let x = to.clone().to_xdr(env);
        let mut p = std::vec![0u8; x.len() as usize];
        x.copy_into_slice(&mut p);
        p.extend_from_slice(&amount.to_be_bytes());
        p
    }

    #[test]
    fn passkey_unlocks_spending_above_the_daily_cap() {
        let t = setup();
        let k = session_key(40);
        let id = rich_alice(&t, &k);
        let pk = passkey(7);
        add_passkey(&t, &k, &id, &pk, None).unwrap();
        assert_eq!(t.c.passkey(&id).unwrap().pubkey, pk_pub(&t.env, &pk));

        let to = Address::generate(&t.env);
        let p = withdraw_payload(&to, &t.env, 150_0000000);
        // Google alone: refused above the 100 XLM cap.
        let sig = act_sig(&t, &k, &id, ACT_WITHDRAW, &p);
        assert_eq!(t.c.try_withdraw(&id, &to, &150_0000000, &sig, &None), Err(Ok(Error::DailyLimitExceeded)));
        // Google + passkey over the same action: allowed.
        let d = digest(&t, &id, ACT_WITHDRAW, &p);
        let wa = assertion(&t.env, &pk, &d, "webauthn.get");
        t.c.withdraw(&id, &to, &150_0000000, &sig, &Some(wa));
        assert_eq!(t.token.balance(&to), 150_0000000);
        assert_eq!(t.c.balance(&id), 150_0000000);
    }

    #[test]
    fn attack_passkey_assertion_for_a_different_action() {
        let t = setup();
        let k = session_key(41);
        let id = rich_alice(&t, &k);
        let pk = passkey(8);
        add_passkey(&t, &k, &id, &pk, None).unwrap();
        let to = Address::from_str(&t.env, "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF");
        let p = withdraw_payload(&to, &t.env, 150_0000000);
        let sig = act_sig(&t, &k, &id, ACT_WITHDRAW, &p);
        // Assertion over some other challenge (e.g. phished for a smaller payment).
        let wa = assertion(&t.env, &pk, &[1u8; 32], "webauthn.get");
        assert_eq!(t.c.try_withdraw(&id, &to, &150_0000000, &sig, &Some(wa)), Err(Ok(Error::BadPasskeyAssertion)));
        // A registration ceremony's client data is not an assertion.
        let d = digest(&t, &id, ACT_WITHDRAW, &p);
        let wa = assertion(&t.env, &pk, &d, "webauthn.create");
        assert_eq!(t.c.try_withdraw(&id, &to, &150_0000000, &sig, &Some(wa)), Err(Ok(Error::BadPasskeyAssertion)));
    }

    #[test]
    fn attack_passkey_signed_by_another_device() {
        let t = setup();
        let k = session_key(42);
        let id = rich_alice(&t, &k);
        add_passkey(&t, &k, &id, &passkey(9), None).unwrap();
        let to = Address::from_str(&t.env, "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF");
        let p = withdraw_payload(&to, &t.env, 150_0000000);
        let sig = act_sig(&t, &k, &id, ACT_WITHDRAW, &p);
        let d = digest(&t, &id, ACT_WITHDRAW, &p);
        let wa = assertion(&t.env, &passkey(99), &d, "webauthn.get");
        assert!(t.c.try_withdraw(&id, &to, &150_0000000, &sig, &Some(wa)).is_err());
        assert_eq!(t.c.balance(&id), 300_0000000);
    }

    #[test]
    fn attack_stolen_google_login_cannot_swap_the_passkey() {
        let t = setup();
        let k = session_key(43);
        let id = rich_alice(&t, &k);
        let pk = passkey(10);
        add_passkey(&t, &k, &id, &pk, None).unwrap();
        let attacker = passkey(66);
        // With only the Google session: refused.
        assert_eq!(add_passkey(&t, &k, &id, &attacker, None), Err(Error::PasskeyRequired));
        // With the attacker's own passkey: refused.
        assert!(add_passkey(&t, &k, &id, &attacker, Some(&attacker)).is_err());
        assert_eq!(t.c.passkey(&id).unwrap().pubkey, pk_pub(&t.env, &pk));
        // The owner, with the old passkey, can rotate.
        let new = passkey(11);
        add_passkey(&t, &k, &id, &new, Some(&pk)).unwrap();
        assert_eq!(t.c.passkey(&id).unwrap().pubkey, pk_pub(&t.env, &new));
    }

    #[test]
    fn remove_passkey_needs_the_passkey() {
        let t = setup();
        let k = session_key(44);
        let id = rich_alice(&t, &k);
        let pk = passkey(12);
        add_passkey(&t, &k, &id, &pk, None).unwrap();
        let sig = act_sig(&t, &k, &id, ACT_REMOVE_PASSKEY, &[]);
        let bad = assertion(&t.env, &passkey(67), &digest(&t, &id, ACT_REMOVE_PASSKEY, &[]), "webauthn.get");
        assert!(t.c.try_remove_passkey(&id, &sig, &bad).is_err());
        let good = assertion(&t.env, &pk, &digest(&t, &id, ACT_REMOVE_PASSKEY, &[]), "webauthn.get");
        t.c.remove_passkey(&id, &sig, &good);
        assert!(t.c.passkey(&id).is_none());
    }

    fn pay_many_payload(env: &Env, gifts: &[(&str, i128)], exp: u64) -> (soroban_sdk::Vec<(BytesN<32>, i128)>, StdVec<u8>) {
        let mut v = soroban_sdk::Vec::new(env);
        let mut p = StdVec::new();
        for (e, a) in gifts {
            let h = email_hash(env, e);
            p.extend_from_slice(&h.to_array());
            p.extend_from_slice(&a.to_be_bytes());
            v.push_back((h, *a));
        }
        p.extend_from_slice(&exp.to_be_bytes());
        (v, p)
    }

    #[test]
    fn bulk_pay_from_balance() {
        let t = setup();
        let k = session_key(45);
        let id = rich_alice(&t, &k);
        let exp = NOW + 7 * DAY;
        let (v, p) = pay_many_payload(&t.env, &[("a@gmail.com", 10_0000000), ("b@gmail.com", 20_0000000), ("c@gmail.com", 30_0000000)], exp);
        let sig = act_sig(&t, &k, &id, ACT_PAY_MANY, &p);
        let ids = t.c.pay_many(&id, &v, &exp, &sig, &None);
        assert_eq!(ids.len(), 3);
        assert_eq!(t.c.balance(&id), 240_0000000);
        assert_eq!(t.c.gift(&ids.get(1).unwrap()).unwrap().amount, 20_0000000);
        assert_eq!(t.c.gift(&ids.get(2).unwrap()).unwrap().email_hash, email_hash(&t.env, "c@gmail.com"));
    }

    #[test]
    fn attack_relayer_edits_a_bulk_payout() {
        let t = setup();
        let k = session_key(46);
        let id = rich_alice(&t, &k);
        let exp = NOW + 7 * DAY;
        let (_, p) = pay_many_payload(&t.env, &[("a@gmail.com", 10_0000000), ("b@gmail.com", 20_0000000)], exp);
        let sig = act_sig(&t, &k, &id, ACT_PAY_MANY, &p);
        let (swapped, _) = pay_many_payload(&t.env, &[("a@gmail.com", 10_0000000), ("mallory@gmail.com", 20_0000000)], exp);
        assert!(t.c.try_pay_many(&id, &swapped, &exp, &sig, &None).is_err());
        assert_eq!(t.c.balance(&id), 300_0000000);
    }

    #[test]
    fn bulk_pay_over_the_cap_needs_the_passkey() {
        let t = setup();
        let k = session_key(47);
        let id = rich_alice(&t, &k);
        let pk = passkey(13);
        add_passkey(&t, &k, &id, &pk, None).unwrap();
        let exp = NOW + 7 * DAY;
        let (v, p) = pay_many_payload(&t.env, &[("a@gmail.com", 80_0000000), ("b@gmail.com", 80_0000000)], exp);
        let sig = act_sig(&t, &k, &id, ACT_PAY_MANY, &p);
        assert_eq!(t.c.try_pay_many(&id, &v, &exp, &sig, &None), Err(Ok(Error::DailyLimitExceeded)));
        let wa = assertion(&t.env, &pk, &digest(&t, &id, ACT_PAY_MANY, &p), "webauthn.get");
        assert_eq!(t.c.pay_many(&id, &v, &exp, &sig, &Some(wa)).len(), 2);
        assert_eq!(t.c.balance(&id), 140_0000000);
    }

    // ---- Microsoft personal accounts as a second provider

    const MS_ISS: &str = "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0";
    const MS_CLIENT: &str = "11111111-2222-3333-4444-555555555555";
    const MS_KID: &str = "ms-test-kid";

    fn with_microsoft(t: &T) {
        t.c.set_provider(
            &1,
            &Provider {
                name: String::from_str(&t.env, "microsoft"),
                issuer: String::from_str(&t.env, MS_ISS),
                client_id: String::from_str(&t.env, MS_CLIENT),
                require_verified: false,
            },
        );
        t.c.set_provider_key(&String::from_str(&t.env, MS_KID), &BytesN::from_array(&t.env, &<[u8; 256]>::try_from(N).unwrap()), &1);
    }

    fn sign_json(env: &Env, kid: &str, payload: &str) -> (Bytes, BytesN<256>) {
        let header = format!(r#"{{"typ":"JWT","alg":"RS256","kid":"{}"}}"#, kid);
        let si = format!("{}.{}", URL_SAFE_NO_PAD.encode(header), URL_SAFE_NO_PAD.encode(payload));
        let key = RsaPrivateKey::from_pkcs8_pem(PEM).unwrap();
        let sig: StdVec<u8> = RsaSigner::<Sha256>::new(key).sign(si.as_bytes()).to_vec();
        (Bytes::from_slice(env, si.as_bytes()), BytesN::from_array(env, &<[u8; 256]>::try_from(sig.as_slice()).unwrap()))
    }

    /// Shaped like a Microsoft v2.0 ID token for a personal account.
    fn ms_payload(iss: &str, aud: &str, email_field: &str, nonce: &str) -> StdString {
        format!(
            r#"{{"ver":"2.0","iss":"{iss}","sub":"AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ","aud":"{aud}","exp":{},"iat":{},"nbf":{},"name":"Ada","{email_field}":"Ada@Outlook.com","oid":"00000000-0000-0000-66f3-3332eca7ea81","tid":"9188040d-6c67-4c5b-b112-36a304b66dad","nonce":"{nonce}","aio":"x"}}"#,
            NOW + 3600,
            NOW - 10,
            NOW - 10
        )
    }

    fn ms_login(t: &T, k: &SigningKey, kid: &str, payload: &str) -> Result<BytesN<32>, Error> {
        let (si, sig) = sign_json(&t.env, kid, payload);
        match t.c.try_login(&String::from_str(&t.env, kid), &si, &sig, &pubkey(&t.env, k)) {
            Ok(Ok(id)) => Ok(id),
            Err(Ok(e)) => Err(e),
            _ => panic!("unexpected"),
        }
    }

    #[test]
    fn microsoft_account_signs_in_and_claims_an_outlook_gift() {
        let t = setup();
        with_microsoft(&t);
        let k = session_key(50);
        let id = ms_login(&t, &k, MS_KID, &ms_payload(MS_ISS, MS_CLIENT, "email", &nonce_for(&t, &k))).unwrap();
        let mut pre = b"microsoft:".to_vec();
        pre.extend_from_slice(b"AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ");
        assert_eq!(id.to_array(), <[u8; 32]>::from(Sha256::digest(&pre)));
        assert_eq!(t.c.session(&id).unwrap().email_hash, email_hash(&t.env, "ada@outlook.com"));
        let g = send(&t, "ada@outlook.com", 5_0000000);
        let sig = act_sig(&t, &k, &id, ACT_CLAIM, &g.to_be_bytes());
        assert_eq!(t.c.claim(&id, &g, &sig), 5_0000000);
    }

    #[test]
    fn microsoft_token_with_only_preferred_username() {
        let t = setup();
        with_microsoft(&t);
        let k = session_key(51);
        let id = ms_login(&t, &k, MS_KID, &ms_payload(MS_ISS, MS_CLIENT, "preferred_username", &nonce_for(&t, &k))).unwrap();
        assert_eq!(t.c.session(&id).unwrap().email_hash, email_hash(&t.env, "ada@outlook.com"));
    }

    #[test]
    fn attack_microsoft_cross_provider_confusion() {
        let t = setup();
        with_microsoft(&t);
        let k = session_key(52);
        let n = nonce_for(&t, &k);
        // A Microsoft-signed token claiming to be Google: refused (the key belongs to Microsoft).
        assert_eq!(ms_login(&t, &k, MS_KID, &ms_payload("https://accounts.google.com", MS_CLIENT, "email", &n)), Err(Error::WrongIssuer));
        // A work/school tenant, not personal accounts: refused.
        assert_eq!(
            ms_login(&t, &k, MS_KID, &ms_payload("https://login.microsoftonline.com/72f988bf-0000-0000-0000-2d7cd011db47/v2.0", MS_CLIENT, "email", &n)),
            Err(Error::WrongIssuer)
        );
        // Microsoft token for Gmail Pay's Google client ID: refused.
        assert_eq!(ms_login(&t, &k, MS_KID, &ms_payload(MS_ISS, CLIENT_ID, "email", &n)), Err(Error::WrongAudience));
        // A Google-signed token with Microsoft's issuer: refused.
        assert_eq!(ms_login(&t, &k, KID, &ms_payload(MS_ISS, CLIENT_ID, "email", &n)), Err(Error::WrongIssuer));
        // Microsoft explicitly saying the email is unverified: refused.
        let p = ms_payload(MS_ISS, MS_CLIENT, "email", &n).replace(r#""aio":"x""#, r#""email_verified":false"#);
        assert_eq!(ms_login(&t, &k, MS_KID, &p), Err(Error::EmailNotVerified));
    }

    #[test]
    fn google_and_microsoft_identities_never_collide() {
        let t = setup();
        with_microsoft(&t);
        let k = session_key(53);
        let ms = ms_login(&t, &k, MS_KID, &ms_payload(MS_ISS, MS_CLIENT, "email", &nonce_for(&t, &k))).unwrap();
        let mut g = tok(nonce_for(&t, &session_key(54)));
        g.sub = "AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ";
        let gid = login(&t, &session_key(54), &g).unwrap();
        assert_ne!(ms, gid);
    }

    #[test]
    fn provider_keys_need_a_known_provider() {
        let t = setup();
        let r = t.c.try_set_provider_key(&String::from_str(&t.env, "x"), &BytesN::from_array(&t.env, &<[u8; 256]>::try_from(N).unwrap()), &7);
        assert_eq!(r, Err(Ok(Error::UnknownProvider)));
    }
}

// ------------------------------------------------------------------ v2: CCTP (USDC from another chain)

mod cctp_test {
    use super::*;
    use soroban_sdk::{contract, contractimpl, token::StellarAssetClient, Symbol};

    /// Stand-in for Circle's CctpForwarder: checks the attestation, "mints" the message amount
    /// (6-decimals x 10) and forwards it to the hook's forwardRecipient, like the real one.
    #[contract]
    pub struct MockForwarder;

    #[contractimpl]
    impl MockForwarder {
        pub fn __constructor(env: Env, token: Address) {
            env.storage().instance().set(&Symbol::new(&env, "t"), &token);
        }
        pub fn mint_and_forward(env: Env, message: Bytes, attestation: Bytes) {
            if attestation != Bytes::from_slice(&env, b"circle-attested") {
                panic!("bad attestation");
            }
            let used = (Symbol::new(&env, "used"), env.crypto().sha256(&message).to_bytes());
            if env.storage().instance().has(&used) {
                panic!("nonce used");
            }
            env.storage().instance().set(&used, &true);
            let mut m = [0u8; 1024];
            let len = message.len() as usize;
            message.copy_into_slice(&mut m[..len]);
            let amount = u128::from_be_bytes(m[148 + 68 + 16..148 + 100].try_into().unwrap()) as i128 * 10;
            let rlen = u32::from_be_bytes(m[376 + 28..376 + 32].try_into().unwrap()) as usize;
            let to = Address::from_str(&env, core::str::from_utf8(&m[376 + 32..376 + 32 + rlen]).unwrap());
            let token: Address = env.storage().instance().get(&Symbol::new(&env, "t")).unwrap();
            StellarAssetClient::new(&env, &token).mint(&to, &amount);
        }
    }

    /// A CCTP v2 message as Circle would deliver it (header 148 bytes + BurnMessageV2 + hook).
    fn message(recipient: &str, usdc_6dp: u64, email: &str, expires_at: u64) -> StdVec<u8> {
        let mut m = StdVec::new();
        m.extend_from_slice(&1u32.to_be_bytes()); // version
        m.extend_from_slice(&26u32.to_be_bytes()); // source domain: Arc testnet
        m.extend_from_slice(&27u32.to_be_bytes()); // destination domain: Stellar
        m.extend_from_slice(&[0x11; 32]); // nonce
        m.extend_from_slice(&[0x22; 32]); // sender (TokenMessenger)
        m.extend_from_slice(&[0x33; 32]); // recipient
        m.extend_from_slice(&[0x44; 32]); // destinationCaller
        m.extend_from_slice(&2000u32.to_be_bytes());
        m.extend_from_slice(&2000u32.to_be_bytes());
        assert_eq!(m.len(), 148);
        m.extend_from_slice(&1u32.to_be_bytes()); // body version
        m.extend_from_slice(&[0x55; 32]); // burnToken
        m.extend_from_slice(&[0x66; 32]); // mintRecipient
        let mut amt = [0u8; 32];
        amt[24..].copy_from_slice(&usdc_6dp.to_be_bytes());
        m.extend_from_slice(&amt);
        m.extend_from_slice(&[0xAB; 32]); // messageSender (the person paying on Arc)
        m.extend_from_slice(&[0u8; 32 * 3]); // maxFee, feeExecuted, expirationBlock
        assert_eq!(m.len(), 376);
        m.extend_from_slice(&[0u8; 24]);
        m.extend_from_slice(&0u32.to_be_bytes());
        m.extend_from_slice(&(recipient.len() as u32).to_be_bytes());
        m.extend_from_slice(recipient.as_bytes());
        m.extend_from_slice(&Sha256::digest(email.to_lowercase().as_bytes()));
        m.extend_from_slice(&expires_at.to_be_bytes());
        m
    }

    fn with_bridge(t: &T) -> Address {
        t.env.mock_all_auths_allowing_non_root_auth(); // the stand-in mints from inside a nested call
        let fwd = t.env.register(MockForwarder, (t.token.address.clone(),));
        t.c.set_cctp(&fwd);
        fwd
    }

    fn me(t: &T) -> StdString {
        let s = t.c.address.to_string();
        let mut b = std::vec![0u8; s.len() as usize];
        s.copy_into_slice(&mut b);
        StdString::from_utf8(b).unwrap()
    }

    #[test]
    fn usdc_from_another_chain_becomes_a_gift_for_an_email() {
        let t = setup();
        with_bridge(&t);
        let m = message(&me(&t), 2_500_000, "friend@gmail.com", NOW + 7 * DAY); // 2.5 USDC
        let id = t.c.receive_cctp(&Bytes::from_slice(&t.env, &m), &Bytes::from_slice(&t.env, b"circle-attested"));
        let g = t.c.gift(&id).unwrap();
        assert_eq!(g.amount, 2_5000000);
        assert_eq!(g.from, Sender::Bridge(26, BytesN::from_array(&t.env, &[0xAB; 32])));
        // The recipient claims it with Google, like any gift.
        let k = session_key(60);
        let who = login(&t, &k, &tok(nonce_for(&t, &k))).unwrap();
        let sig = act_sig(&t, &k, &who, ACT_CLAIM, &id.to_be_bytes());
        assert_eq!(t.c.claim(&who, &id, &sig), 2_5000000);
    }

    #[test]
    fn attack_bridge_message_for_another_recipient() {
        let t = setup();
        with_bridge(&t);
        let other = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAJLK";
        let m = message(other, 1_000_000, "friend@gmail.com", NOW + 7 * DAY);
        assert_eq!(
            t.c.try_receive_cctp(&Bytes::from_slice(&t.env, &m), &Bytes::from_slice(&t.env, b"circle-attested")),
            Err(Ok(Error::BadBridgeMessage))
        );
    }

    #[test]
    fn attack_forged_attestation() {
        let t = setup();
        with_bridge(&t);
        let m = message(&me(&t), 1_000_000, "attacker@gmail.com", NOW + 7 * DAY);
        assert!(t.c.try_receive_cctp(&Bytes::from_slice(&t.env, &m), &Bytes::from_slice(&t.env, b"forged")).is_err());
    }

    #[test]
    fn attack_replayed_bridge_message() {
        let t = setup();
        with_bridge(&t);
        let m = Bytes::from_slice(&t.env, &message(&me(&t), 1_000_000, "friend@gmail.com", NOW + 7 * DAY));
        let a = Bytes::from_slice(&t.env, b"circle-attested");
        t.c.receive_cctp(&m, &a);
        assert!(t.c.try_receive_cctp(&m, &a).is_err());
        assert_eq!(t.c.gift_count(), 1);
    }

    #[test]
    fn bridge_needs_configuring() {
        let t = setup();
        let m = message(&me(&t), 1_000_000, "friend@gmail.com", NOW + 7 * DAY);
        assert_eq!(
            t.c.try_receive_cctp(&Bytes::from_slice(&t.env, &m), &Bytes::from_slice(&t.env, b"circle-attested")),
            Err(Ok(Error::BridgeNotConfigured))
        );
    }

    #[test]
    fn zero_amount_bridge_is_refused() {
        let t = setup();
        with_bridge(&t);
        let m = message(&me(&t), 0, "friend@gmail.com", NOW + 7 * DAY);
        assert_eq!(
            t.c.try_receive_cctp(&Bytes::from_slice(&t.env, &m), &Bytes::from_slice(&t.env, b"circle-attested")),
            Err(Ok(Error::NothingBridged))
        );
    }
}

#[test]
fn attack_lab_microsoft_tokens_and_passkey_format_match_the_contract() {
    use crate::attack_vectors::*;
    let t = setup();
    t.c.set_provider(
        &1,
        &Provider {
            name: String::from_str(&t.env, "microsoft"),
            issuer: String::from_str(&t.env, "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"),
            client_id: String::from_str(&t.env, "11111111-2222-3333-4444-555555555555"),
            require_verified: false,
        },
    );
    t.c.set_provider_key(&String::from_str(&t.env, "ms-test-kid"), &BytesN::from_array(&t.env, &<[u8; 256]>::try_from(N).unwrap()), &1);
    for (id, si, sig, pk, code) in LAB_MS_CASES.iter() {
        let r = t.c.try_login(
            &String::from_str(&t.env, "ms-test-kid"),
            &Bytes::from_slice(&t.env, si),
            &BytesN::from_array(&t.env, &<[u8; 256]>::try_from(*sig).unwrap()),
            &BytesN::from_array(&t.env, pk),
        );
        match (code, r) {
            (0, Ok(Ok(_))) => {}
            (c, Err(Ok(e))) => assert_eq!(e as u32, *c, "{id}"),
            _ => panic!("{id} unexpected"),
        }
    }
    let wa = WebAuthn {
        authenticator_data: Bytes::from_slice(&t.env, LAB_PK_AUTHENTICATOR_DATA),
        client_data_json: Bytes::from_slice(&t.env, LAB_PK_CLIENT_DATA_JSON),
        signature: BytesN::from_array(&t.env, &<[u8; 64]>::try_from(LAB_PK_SIGNATURE).unwrap()),
    };
    let pubk = BytesN::from_array(&t.env, &LAB_PK_PUB);
    t.env.as_contract(&t.c.address, || {
        GmailPay::check_assertion(&t.env, &pubk, &BytesN::from_array(&t.env, &[9u8; 32]), &wa).unwrap();
        assert_eq!(
            GmailPay::check_assertion(&t.env, &pubk, &BytesN::from_array(&t.env, &[8u8; 32]), &wa),
            Err(Error::BadPasskeyAssertion)
        );
    });
}

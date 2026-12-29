//! A real OpenZeppelin smart account (stellar-accounts 0.8) with a Google account as its
//! signer, via `Signer::External(google_signer, sub)`.
extern crate std;

use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ::rsa::{pkcs1v15::SigningKey as RsaSigner, pkcs8::DecodePrivateKey, signature::SignatureEncoding, signature::Signer as _, RsaPrivateKey};
use sha2::Sha256;
use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contractimpl,
    crypto::Hash,
    map,
    testutils::{Address as _, Ledger},
    vec,
    xdr::{
        Hash as XdrHash, HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs, Limits, ScVal,
        SorobanAddressCredentials, SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
        SorobanCredentials, ToXdr, VecM, WriteXdr,
    },
    Address, Bytes, BytesN, Env, IntoVal, Map, String, TryFromVal, Val,
};
use std::{format, string::String as StdString, vec::Vec as StdVec};
use stellar_accounts::smart_account::{
    add_context_rule, do_check_auth, AuthDigestPreimage, AuthPayload, ContextRule, ContextRuleType, Signer, SmartAccount,
    SmartAccountError,
};

#[path = "../../gmailpay/src/vectors.rs"]
mod vectors;

const PEM: &str = include_str!("../../gmailpay/src/testdata/test_key.pem");
const CLIENT_ID: &str = "wallet.apps.googleusercontent.com";
const KID: &str = "test-kid";
const SUB: &str = "110169484474386276334";
const NOW: u64 = 1_767_000_000;
const NONCE: i64 = 1;
const EXPIRATION_LEDGER: u32 = 100;

#[contract]
struct SmartAccountContract;

#[contractimpl]
impl CustomAccountInterface for SmartAccountContract {
    type Error = SmartAccountError;
    type Signature = AuthPayload;

    fn __check_auth(e: Env, signature_payload: Hash<32>, signatures: AuthPayload, auth_contexts: soroban_sdk::Vec<Context>) -> Result<(), Self::Error> {
        do_check_auth(&e, &signature_payload, &signatures, &auth_contexts)
    }
}

#[contractimpl(contracttrait)]
impl SmartAccount for SmartAccountContract {}

/// Stands in for any dapp call the account authorises (a payment, a swap, ...).
#[contract]
struct Probe;

#[contractimpl]
impl Probe {
    pub fn ping(_e: &Env, caller: Address) {
        caller.require_auth();
    }
}

struct T {
    e: Env,
    account: Address,
    probe: Address,
    signer: Signer,
    rule: u32,
}

fn setup(sub: &str) -> T {
    let e = Env::default();
    e.ledger().with_mut(|l| l.timestamp = NOW);
    let admin = Address::generate(&e);
    let verifier = e.register(GoogleSigner, (admin, String::from_str(&e, CLIENT_ID)));
    e.mock_all_auths();
    GoogleSignerClient::new(&e, &verifier).set_key(&String::from_str(&e, KID), &BytesN::from_array(&e, &<[u8; 256]>::try_from(vectors::N).unwrap()));
    e.set_auths(&[]);
    let account = e.register(SmartAccountContract, ());
    let probe = e.register(Probe, ());
    let signer = Signer::External(verifier, Bytes::from_slice(&e, sub.as_bytes()));
    let rule = e.as_contract(&account, || {
        add_context_rule(
            &e,
            &ContextRuleType::CallContract(probe.clone()),
            &String::from_str(&e, "google"),
            None,
            &vec![&e, signer.clone()],
            &Map::new(&e),
        )
        .id
    });
    T { e, account, probe, signer, rule }
}

fn to_scval<V: IntoVal<Env, Val>>(e: &Env, v: V) -> ScVal {
    ScVal::try_from_val(e, &v.into_val(e)).unwrap()
}

fn ping(t: &T) -> SorobanAuthorizedInvocation {
    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: (&t.probe).into(),
            function_name: "ping".try_into().unwrap(),
            args: std::vec![to_scval(&t.e, t.account.clone())].try_into().unwrap(),
        }),
        sub_invocations: VecM::default(),
    }
}

/// The digest the wallet asks Google to sign over (as the token's nonce).
fn auth_digest(t: &T, inv: &SorobanAuthorizedInvocation) -> BytesN<32> {
    let pre = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
        network_id: XdrHash(t.e.ledger().get().network_id),
        nonce: NONCE,
        signature_expiration_ledger: EXPIRATION_LEDGER,
        invocation: inv.clone(),
    });
    let payload = t.e.crypto().sha256(&Bytes::from_slice(&t.e, &pre.to_xdr(Limits::none()).unwrap())).to_bytes();
    AuthDigestPreimage { account: t.account.clone(), signature_payload: payload, context_rule_ids: vec![&t.e, t.rule] }.digest(&t.e)
}

struct Claims<'a> {
    iss: &'a str,
    aud: &'a str,
    sub: &'a str,
    exp: u64,
    nonce: StdString,
}

fn google_token(e: &Env, c: &Claims) -> GoogleSigData {
    let header = format!(r#"{{"alg":"RS256","kid":"{KID}","typ":"JWT"}}"#);
    let payload = format!(
        r#"{{"iss":"{}","azp":"{}","aud":"{}","sub":"{}","email":"x@gmail.com","email_verified":true,"nonce":"{}","iat":{},"exp":{}}}"#,
        c.iss, c.aud, c.aud, c.sub, c.nonce, NOW - 10, c.exp
    );
    let si = format!("{}.{}", URL_SAFE_NO_PAD.encode(header), URL_SAFE_NO_PAD.encode(payload));
    let key = RsaPrivateKey::from_pkcs8_pem(PEM).unwrap();
    let sig: StdVec<u8> = RsaSigner::<Sha256>::new(key).sign(si.as_bytes()).to_vec();
    GoogleSigData {
        kid: String::from_str(e, KID),
        signing_input: Bytes::from_slice(e, si.as_bytes()),
        signature: BytesN::from_array(e, &<[u8; 256]>::try_from(sig.as_slice()).unwrap()),
    }
}

fn good(t: &T, inv: &SorobanAuthorizedInvocation) -> Claims<'static> {
    Claims { iss: "https://accounts.google.com", aud: CLIENT_ID, sub: SUB, exp: NOW + 3600, nonce: hex::encode(auth_digest(t, inv).to_array()) }
}

fn authorize_and_ping(t: &T, inv: SorobanAuthorizedInvocation, c: &Claims) -> bool {
    let sig_data = google_token(&t.e, c).to_xdr(&t.e);
    let payload = AuthPayload { signers: map![&t.e, (t.signer.clone(), sig_data)], context_rule_ids: vec![&t.e, t.rule] };
    t.e.set_auths(&[SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: (&t.account).into(),
            nonce: NONCE,
            signature_expiration_ledger: EXPIRATION_LEDGER,
            signature: to_scval(&t.e, payload),
        }),
        root_invocation: inv,
    }]);
    ProbeClient::new(&t.e, &t.probe).try_ping(&t.account).is_ok()
}

#[test]
fn google_account_authorises_a_smart_account_call() {
    let t = setup(SUB);
    let inv = ping(&t);
    let c = good(&t, &inv);
    assert!(authorize_and_ping(&t, inv, &c));
}

#[test]
fn attack_token_signed_for_another_transaction() {
    let t = setup(SUB);
    let inv = ping(&t);
    let mut c = good(&t, &inv);
    c.nonce = hex::encode([7u8; 32]);
    assert!(!authorize_and_ping(&t, inv, &c));
}

#[test]
fn attack_someone_elses_google_account() {
    let t = setup(SUB);
    let inv = ping(&t);
    let mut c = good(&t, &inv);
    c.sub = "999999999999999999999";
    assert!(!authorize_and_ping(&t, inv, &c));
}

#[test]
fn attack_token_for_another_app() {
    let t = setup(SUB);
    let inv = ping(&t);
    let mut c = good(&t, &inv);
    c.aud = "evil.apps.googleusercontent.com";
    assert!(!authorize_and_ping(&t, inv, &c));
}

#[test]
fn attack_expired_token() {
    let t = setup(SUB);
    let inv = ping(&t);
    let mut c = good(&t, &inv);
    c.exp = NOW - 1;
    assert!(!authorize_and_ping(&t, inv, &c));
}

#[test]
fn attack_wrong_issuer() {
    let t = setup(SUB);
    let inv = ping(&t);
    let mut c = good(&t, &inv);
    c.iss = "https://evil.example.com";
    assert!(!authorize_and_ping(&t, inv, &c));
}

#[test]
fn attack_tampered_signature() {
    let t = setup(SUB);
    let inv = ping(&t);
    let c = good(&t, &inv);
    let mut s = google_token(&t.e, &c);
    let mut raw = s.signature.to_array();
    raw[10] ^= 1;
    s.signature = BytesN::from_array(&t.e, &raw);
    assert!(!GoogleSignerClient::new(&t.e, &match &t.signer { Signer::External(v, _) => v.clone(), _ => unreachable!() }).verify(
        &auth_digest(&t, &ping(&t)).into(),
        &Bytes::from_slice(&t.e, SUB.as_bytes()),
        &s.to_xdr(&t.e)
    ));
}

#[test]
fn verifier_rejects_garbage_sig_data() {
    let t = setup(SUB);
    let v = match &t.signer {
        Signer::External(v, _) => v.clone(),
        _ => unreachable!(),
    };
    // Undecodable sig_data aborts the call (the host refuses the XDR): never a "true".
    let r = GoogleSignerClient::new(&t.e, &v).try_verify(&Bytes::from_array(&t.e, &[1; 32]), &Bytes::from_slice(&t.e, SUB.as_bytes()), &Bytes::from_array(&t.e, &[0; 9]));
    assert!(!matches!(r, Ok(Ok(true))));
}

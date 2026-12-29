//! A Google account moves tokens out of its smart account, and nothing else can.
extern crate std;

use super::*;
use ::rsa::{pkcs1v15::SigningKey as RsaSigner, pkcs8::DecodePrivateKey, signature::SignatureEncoding, signature::Signer as _, RsaPrivateKey};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use google_signer::{GoogleSigData, GoogleSigner, GoogleSignerClient};
use sha2::Sha256;
use soroban_sdk::{
    map,
    testutils::{Address as _, Ledger},
    token::{StellarAssetClient, TokenClient},
    xdr::{
        Hash as XdrHash, HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs, Limits, ScVal,
        SorobanAddressCredentials, SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
        SorobanCredentials, ToXdr, VecM, WriteXdr,
    },
    BytesN, IntoVal, TryFromVal, Val,
};
use std::{format, string::String as StdString, vec::Vec as StdVec};


#[path = "../../gmailpay/src/vectors.rs"]
mod vectors;

const PEM: &str = include_str!("../../gmailpay/src/testdata/test_key.pem");
const CLIENT_ID: &str = "wallet.apps.googleusercontent.com";
const SUB: &str = "110169484474386276334";
const NOW: u64 = 1_767_000_000;
const NONCE: i64 = 5;
const EXP_LEDGER: u32 = 100;

struct T {
    e: Env,
    account: Address,
    token: TokenClient<'static>,
}

fn setup() -> T {
    let e = Env::default();
    e.ledger().with_mut(|l| l.timestamp = NOW);
    e.mock_all_auths();
    let verifier = e.register(GoogleSigner, (Address::generate(&e), String::from_str(&e, CLIENT_ID)));
    GoogleSignerClient::new(&e, &verifier).set_key(&String::from_str(&e, "k1"), &BytesN::from_array(&e, &<[u8; 256]>::try_from(vectors::N).unwrap()));
    let account = e.register(GoogleAccount, (verifier, Bytes::from_slice(&e, SUB.as_bytes())));
    let sac = e.register_stellar_asset_contract_v2(Address::generate(&e));
    StellarAssetClient::new(&e, &sac.address()).mint(&account, &100);
    e.set_auths(&[]);
    T { token: TokenClient::new(&e, &sac.address()), e, account }
}

fn scv<V: IntoVal<Env, Val>>(e: &Env, v: V) -> ScVal {
    ScVal::try_from_val(e, &v.into_val(e)).unwrap()
}

fn transfer_inv(t: &T, to: &Address, amount: i128) -> SorobanAuthorizedInvocation {
    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: (&t.token.address).into(),
            function_name: "transfer".try_into().unwrap(),
            args: std::vec![scv(&t.e, t.account.clone()), scv(&t.e, to.clone()), scv(&t.e, amount)].try_into().unwrap(),
        }),
        sub_invocations: VecM::default(),
    }
}

/// What the wallet computes before asking Google to sign in with nonce = hex(digest).
fn digest(t: &T, inv: &SorobanAuthorizedInvocation) -> [u8; 32] {
    let pre = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
        network_id: XdrHash(t.e.ledger().get().network_id),
        nonce: NONCE,
        signature_expiration_ledger: EXP_LEDGER,
        invocation: inv.clone(),
    });
    let payload = t.e.crypto().sha256(&Bytes::from_slice(&t.e, &pre.to_xdr(Limits::none()).unwrap())).to_bytes();
    AuthDigestPreimage { account: t.account.clone(), signature_payload: payload, context_rule_ids: vec![&t.e, 0u32] }.digest(&t.e).to_array()
}

fn token(e: &Env, sub: &str, nonce: &str) -> Bytes {
    let header = r#"{"alg":"RS256","kid":"k1","typ":"JWT"}"#;
    let payload = format!(
        r#"{{"iss":"https://accounts.google.com","aud":"{CLIENT_ID}","sub":"{sub}","email":"a@gmail.com","email_verified":true,"nonce":"{nonce}","iat":{},"exp":{}}}"#,
        NOW - 5,
        NOW + 3600
    );
    let si = format!("{}.{}", URL_SAFE_NO_PAD.encode(header), URL_SAFE_NO_PAD.encode(payload));
    let sig: StdVec<u8> = RsaSigner::<Sha256>::new(RsaPrivateKey::from_pkcs8_pem(PEM).unwrap()).sign(si.as_bytes()).to_vec();
    GoogleSigData {
        kid: String::from_str(e, "k1"),
        signing_input: Bytes::from_slice(e, si.as_bytes()),
        signature: BytesN::from_array(e, &<[u8; 256]>::try_from(sig.as_slice()).unwrap()),
    }
    .to_xdr(e)
}

fn try_transfer(t: &T, inv: SorobanAuthorizedInvocation, to: &Address, amount: i128, sig_data: Bytes) -> bool {
    let rule: ContextRule = GoogleAccountClient::new(&t.e, &t.account).get_context_rule(&0);
    let signer = rule.signers.get(0).unwrap();
    let payload = AuthPayload { signers: map![&t.e, (signer, sig_data)], context_rule_ids: vec![&t.e, 0u32] };
    t.e.set_auths(&[SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: (&t.account).into(),
            nonce: NONCE,
            signature_expiration_ledger: EXP_LEDGER,
            signature: scv(&t.e, payload),
        }),
        root_invocation: inv,
    }]);
    t.token.try_transfer(&t.account, to, &amount).is_ok()
}

#[test]
fn google_login_moves_tokens_out_of_the_smart_account() {
    let t = setup();
    let to = Address::generate(&t.e);
    let inv = transfer_inv(&t, &to, 40);
    let tok = token(&t.e, SUB, &hex::encode(digest(&t, &inv)));
    assert!(try_transfer(&t, inv, &to, 40, tok));
    assert_eq!(t.token.balance(&to), 40);
    assert_eq!(t.token.balance(&t.account), 60);
}

#[test]
fn attack_token_for_a_smaller_payment_cannot_authorise_a_bigger_one() {
    let t = setup();
    let to = Address::generate(&t.e);
    let small = transfer_inv(&t, &to, 1);
    let tok = token(&t.e, SUB, &hex::encode(digest(&t, &small)));
    assert!(!try_transfer(&t, transfer_inv(&t, &to, 99), &to, 99, tok));
    assert_eq!(t.token.balance(&t.account), 100);
}

#[test]
fn attack_another_google_user() {
    let t = setup();
    let to = Address::generate(&t.e);
    let inv = transfer_inv(&t, &to, 40);
    let tok = token(&t.e, "999", &hex::encode(digest(&t, &inv)));
    assert!(!try_transfer(&t, inv, &to, 40, tok));
}

#[test]
fn attack_no_signature() {
    let t = setup();
    let to = Address::generate(&t.e);
    assert!(t.token.try_transfer(&t.account, &to, &1).is_err());
    let _ = StdString::new();
}

#[test]
fn print_digest_vector_for_python() {
    let t = setup();
    let d = AuthDigestPreimage { account: t.account.clone(), signature_payload: BytesN::from_array(&t.e, &[7u8; 32]), context_rule_ids: vec![&t.e, 0u32] }.digest(&t.e);
    let rule: ContextRule = GoogleAccountClient::new(&t.e, &t.account).get_context_rule(&0);
    std::println!("VEC account={}", t.account.to_string());
    std::println!("VEC digest={}", hex::encode(d.to_array()));
    let x = rule.signers.get(0).unwrap().to_xdr(&t.e);
    let mut b = std::vec![0u8; x.len() as usize];
    x.copy_into_slice(&mut b);
    std::println!("VEC signer_xdr={}", hex::encode(b));
}

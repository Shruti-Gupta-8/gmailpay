#![no_std]
//! A Stellar smart account (OpenZeppelin stellar-accounts 0.8) that a Google account controls.
//!
//! At creation it gets one "default" context rule whose signer is
//! `Signer::External(google_signer, sub)`: any call this account authorises (a token transfer,
//! a swap...) must carry a Google ID token for that `sub` whose nonce is the auth digest.
//! More signers (a passkey verifier, a G-account) and policies (spending limits) can be added
//! later through the standard SmartAccount interface, authorised by the account itself.

use soroban_sdk::{auth::Context, auth::CustomAccountInterface, contract, contractimpl, crypto::Hash, vec, Address, Bytes, BytesN, Env, Map, String, Val, Vec};
use stellar_accounts::smart_account::{
    add_context_rule, do_check_auth, AuthDigestPreimage, AuthPayload, ContextRule, ContextRuleType, Signer, SmartAccount, SmartAccountError,
};

#[contract]
pub struct GoogleAccount;

#[contractimpl]
impl GoogleAccount {
    /// `verifier` is the google-signer contract, `sub` the Google user id that controls this account.
    pub fn __constructor(e: Env, verifier: Address, sub: Bytes) {
        add_context_rule(
            &e,
            &ContextRuleType::Default,
            &String::from_str(&e, "google"),
            None,
            &vec![&e, Signer::External(verifier, sub)],
            &Map::new(&e),
        );
    }
}

#[contractimpl]
impl CustomAccountInterface for GoogleAccount {
    type Error = SmartAccountError;
    type Signature = AuthPayload;

    fn __check_auth(e: Env, signature_payload: Hash<32>, signatures: AuthPayload, auth_contexts: Vec<Context>) -> Result<(), Self::Error> {
        do_check_auth(&e, &signature_payload, &signatures, &auth_contexts)
    }
}

#[contractimpl(contracttrait)]
impl SmartAccount for GoogleAccount {}

#[cfg(test)]
mod test;

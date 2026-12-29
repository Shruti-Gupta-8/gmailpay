//! Runs the compiled gmailpay.wasm inside Soroban's metered VM and prints what
//! each step of the real flow costs. Run via scripts/day1_cost_check.sh.

#[cfg(test)]
mod vectors;

#[cfg(test)]
mod test {
    use crate::vectors::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use ed25519_dalek::{Signer, SigningKey};
    use rsa::{pkcs1v15::SigningKey as RsaSigner, pkcs8::DecodePrivateKey, signature::SignatureEncoding, RsaPrivateKey};
    use sha2::{Digest, Sha256};
    use soroban_sdk::{
        testutils::{Address as _, Ledger},
        token::StellarAssetClient,
        xdr::ToXdr,
        Address, Bytes, BytesN, Env, String,
    };

    mod gmailpay {
        soroban_sdk::contractimport!(file = "../../target/wasm32v1-none/release/gmailpay.wasm");
    }

    const PEM: &str = include_str!("../../gmailpay/src/testdata/test_key.pem");
    const CLIENT_ID: &str = "test-client.apps.googleusercontent.com";
    const NOW: u64 = 1_767_000_000;
    // Per-transaction CPU limit on Stellar (check https://lab.stellar.org/network-limits).
    const TX_CPU_LIMIT: u64 = 100_000_000;

    fn xdr_bytes(env: &Env, a: &Address) -> Vec<u8> {
        let x = a.clone().to_xdr(env);
        let mut v = vec![0u8; x.len() as usize];
        x.copy_into_slice(&mut v);
        v
    }

    fn line(name: &str, cpu: u64) {
        println!("   {:<22}: {:>11} CPU  ({:>5.2}% of a tx)", name, cpu, cpu as f64 * 100.0 / TX_CPU_LIMIT as f64);
    }

    #[test]
    fn full_flow_cost_in_wasm() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|l| l.timestamp = NOW);
        env.cost_estimate().budget().reset_unlimited();

        let admin = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(admin.clone());
        let sender = Address::generate(&env);
        StellarAssetClient::new(&env, &sac.address()).mint(&sender, &1_000_0000000);
        let id = env.register(
            gmailpay::WASM,
            (admin, String::from_str(&env, CLIENT_ID), sac.address(), 500_0000000i128, 100_0000000i128),
        );
        let c = gmailpay::Client::new(&env, &id);
        let kid = String::from_str(&env, "test-kid");
        let budget = || env.cost_estimate().budget();

        // 1. Register Google's key (once per key)
        budget().reset_unlimited();
        c.set_key(&kid, &BytesN::from_array(&env, &<[u8; 256]>::try_from(N).unwrap()));
        let set_key = budget().cpu_instruction_cost();

        // 2. Send a gift to an email
        let eh: [u8; 32] = Sha256::digest(b"friend@gmail.com").into();
        budget().reset_unlimited();
        let gift = c.send(&sender, &BytesN::from_array(&env, &eh), &25_0000000, &(NOW + 86_400));
        let send = budget().cpu_instruction_cost();

        // 3. Login with a Google-shaped token bound to a session key
        let sk = SigningKey::from_bytes(&[1u8; 32]);
        let mut pre = env.ledger().network_id().to_array().to_vec();
        pre.extend_from_slice(&xdr_bytes(&env, &id));
        pre.extend_from_slice(&sk.verifying_key().to_bytes());
        let nonce = hex::encode(Sha256::digest(&pre));
        let header = r#"{"alg":"RS256","kid":"test-kid","typ":"JWT"}"#;
        let payload = format!(
            r#"{{"iss":"https://accounts.google.com","azp":"{CLIENT_ID}","aud":"{CLIENT_ID}","sub":"110169484474386276334","email":"friend@gmail.com","email_verified":true,"nonce":"{nonce}","nbf":{},"iat":{},"exp":{},"jti":"abc"}}"#,
            NOW - 10, NOW - 10, NOW + 3600
        );
        let si = format!("{}.{}", URL_SAFE_NO_PAD.encode(header), URL_SAFE_NO_PAD.encode(payload));
        let sig = RsaSigner::<Sha256>::new(RsaPrivateKey::from_pkcs8_pem(PEM).unwrap()).sign(si.as_bytes()).to_vec();
        budget().reset_unlimited();
        let identity = c.login(
            &kid,
            &Bytes::from_slice(&env, si.as_bytes()),
            &BytesN::from_array(&env, &<[u8; 256]>::try_from(sig.as_slice()).unwrap()),
            &BytesN::from_array(&env, &sk.verifying_key().to_bytes()),
        );
        let login = budget().cpu_instruction_cost();

        // 4. Claim with a session-key signature
        let act = |action: u32, payload: &[u8]| {
            let seq = c.seq(&identity);
            let mut m = env.ledger().network_id().to_array().to_vec();
            m.extend_from_slice(&xdr_bytes(&env, &id));
            m.extend_from_slice(&identity.to_array());
            m.extend_from_slice(&action.to_be_bytes());
            m.extend_from_slice(&seq.to_be_bytes());
            m.extend_from_slice(payload);
            BytesN::from_array(&env, &sk.sign(&Sha256::digest(&m)).to_bytes())
        };
        let s = act(1, &gift.to_be_bytes());
        budget().reset_unlimited();
        c.claim(&identity, &gift, &s);
        let claim = budget().cpu_instruction_cost();

        // 5. Withdraw to a Stellar address
        let to = Address::generate(&env);
        let mut p = xdr_bytes(&env, &to);
        p.extend_from_slice(&10_0000000i128.to_be_bytes());
        let s = act(2, &p);
        budget().reset_unlimited();
        c.withdraw(&identity, &to, &10_0000000, &s, &None);
        let withdraw = budget().cpu_instruction_cost();

        println!();
        println!("====================================================");
        println!(" Gmail Pay cost inside Soroban (real Wasm VM)");
        line("set_key (once/key)", set_key);
        line("send gift", send);
        line("login (Google check)", login);
        line("claim", claim);
        line("withdraw", withdraw);
        println!(
            "   verdict               : {}",
            if login < TX_CPU_LIMIT * 6 / 10 { "PASS, every step fits in one transaction" } else if login < TX_CPU_LIMIT { "TIGHT" } else { "FAIL" }
        );
        println!("====================================================");
        for v in [set_key, send, login, claim, withdraw] {
            assert!(v < TX_CPU_LIMIT, "a step does not fit in one transaction");
        }
    }
}

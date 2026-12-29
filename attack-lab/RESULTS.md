# Attack Lab results

Attack contract: [`CCEPKIKOLIYSBA42GQ3NBSRVEABE56M7S56QHJH277KFEALVAORFXS5R`](https://stellar.expert/explorer/testnet/contract/CCEPKIKOLIYSBA42GQ3NBSRVEABE56M7S56QHJH277KFEALVAORFXS5R) on Stellar testnet. It trusts a **test** signing key in place of Google's, so the lab can mint and break sign-in tokens for made-up people.

**32 of 32 attacks refused.** Each one was simulated first (the refusal reason below comes from the contract), then sent to the network anyway, so the failed transaction is on the ledger.

## Honest steps (these succeed)

| Step | Transaction |
|---|---|
| Wallet sends 5 XLM to alice@example.com | [`72af38cdf4…`](https://stellar.expert/explorer/testnet/tx/72af38cdf40c464cdad071a10a42002859cae705e40d1375d62cac0e1a939a3c) |
| Wallet sends 3 XLM to bob@example.com | [`127c71ef68…`](https://stellar.expert/explorer/testnet/tx/127c71ef681781d00303da297ad623e1efaed60cecb71c97b969ff97d3611743) |
| Alice signs in (contract verifies the RS256 token) | [`ec37bbd85d…`](https://stellar.expert/explorer/testnet/tx/ec37bbd85df0a913bdc1b99c7d413aaa8bcce3ca9c3f8f1d1215474b2bad98c9) |
| Alice claims her 5 XLM gift (signed with her session key) | [`0d366a3a3a…`](https://stellar.expert/explorer/testnet/tx/0d366a3a3af79be97f63f2fd6daaad8dc858889213d232604098a3557a3cc27c) |
| Alice withdraws 1 XLM to a Stellar wallet (within the limit) | [`70b04cba3d…`](https://stellar.expert/explorer/testnet/tx/70b04cba3da40adef9b325b9f244087a873817fcde764fa3a07c539da281f911) |
| Alice adds a passkey (registered on-chain) | [`ebca7e701a…`](https://stellar.expert/explorer/testnet/tx/ebca7e701aa345b0469d46860a93f9f69984d56ce7c791817deda2d8386f36e5) |
| Alice withdraws 3 XLM, above the 2 XLM Google-only limit, with Google + passkey | [`8ad157354c…`](https://stellar.expert/explorer/testnet/tx/8ad157354c249f460b0ec7879c839c7b72e8972e96a4bcc146a7768a6672cd60) |
| Ada signs in with a Microsoft personal account (ada@outlook.com) | [`775e231304…`](https://stellar.expert/explorer/testnet/tx/775e231304cfd93300d7ebd1ff242e67605742f806b208d949902a5c1cd57ebd) |

## Attacks (all must fail)

| # | Attack | What the attacker tried | Contract's answer | On-chain |
|---|---|---|---|---|
| L1 | ✅ Forged signature | Attacker signs a token with their own RSA key | Google's signature did not verify (#10) | [`4f280d3d97…`](https://stellar.expert/explorer/testnet/tx/4f280d3d97aa9ff46922194caa06e522c22eee9fa8c70eef52b5f4fb176ccec7) |
| L2 | ✅ Edited token | Takes Alice's real token and changes the email inside it | Google's signature did not verify (#10) | [`7431ac61d7…`](https://stellar.expert/explorer/testnet/tx/7431ac61d77a63e376d306b13f8ce8dd3bbd0f16544d119ce156f53fe75a15b6) |
| L3 | ✅ alg:none token | Header says alg none and the signature is blank | Google's signature did not verify (#10) | [`07a0f0713c…`](https://stellar.expert/explorer/testnet/tx/07a0f0713c6ad8ef309f5efb09ea09deb72c04db8c26a9022e8a424a90711b04) |
| L4 | ✅ Unknown signing key | Points at a key id the contract never registered | Unknown Google signing key (kid). Run the key sync. (#4) | [`59d3bde66c…`](https://stellar.expert/explorer/testnet/tx/59d3bde66c349510224a4f1c27f39b77c9eca6c0fc952eda4d4bbba1f94dfd74) |
| L5 | ✅ Key id swap | Verified with one key but the header names another | Token key id does not match (#20) | [`380663c859…`](https://stellar.expert/explorer/testnet/tx/380663c859efcd4fa860544ef6e0b2bf6c71f6883e0489c45c4a47d7e33bb564) |
| L6 | ✅ Token for another app | Real signature, but issued to a different client ID | Token was issued for a different app (#13) | [`e316ba0c4d…`](https://stellar.expert/explorer/testnet/tx/e316ba0c4ddfd8db705d9a16b894b0de2f676b963d4b63fd099ed24c162a131a) |
| L7 | ✅ Wrong issuer | Token claims to come from someone other than Google | Token was not issued by Google (#12) | [`17b1afa802…`](https://stellar.expert/explorer/testnet/tx/17b1afa80214b810a6479bfcb82b590cccbbdc51c3384180cb9de004953306e7) |
| L8 | ✅ Expired token | A sign-in that expired 10 minutes ago | Sign-in token expired, sign in again (#14) | [`ae62a47544…`](https://stellar.expert/explorer/testnet/tx/ae62a47544a2fe32993506c069a1534d101d0886b7e2e0563c5220d1f22f2922) |
| L9 | ✅ Token from the future | Issued an hour from now | Token is not valid yet (#15) | [`0aade82442…`](https://stellar.expert/explorer/testnet/tx/0aade8244223b0bca93aa2fd86b14a0e90258a5065dc28a7fc5b546808c0d38d) |
| L10 | ✅ Unverified email | Google says the email is not verified | Google says this email is not verified (#16) | [`9273c8001d…`](https://stellar.expert/explorer/testnet/tx/9273c8001d9e80886a4d29ce7b08dcec1fb12a7ead47472a1e7f9a77214dac7a) |
| L11 | ✅ Stolen token | Alice's real token, used with the attacker's session key | Token is not bound to this session key (#17) | [`fdcba24436…`](https://stellar.expert/explorer/testnet/tx/fdcba24436cf896de4d767f29e85c41bdf4bbbe71bc41451e5b3f9d02319bcf6) |
| L12 | ✅ Replayed sign-in | Sends Alice's already-used token again | This sign-in was already used (#18) | [`7ba159157b…`](https://stellar.expert/explorer/testnet/tx/7ba159157bb33c964a80e969d8d6f6234118d1eade6ecaef75cb19865b58087b) |
| A1 | ✅ Relayer forges a claim | Relayer signs Alice's claim with its own key | Session signature did not verify | [`c524362fe7…`](https://stellar.expert/explorer/testnet/tx/c524362fe780cf8b7eeb8bd88a8071d37e31e585f0f2ab4485bec6acfec7c9ce) |
| A2 | ✅ Claim someone else's gift | Alice, signed in, claims the gift sent to Bob | This gift was sent to a different email (#24) | [`96b7fe0100…`](https://stellar.expert/explorer/testnet/tx/96b7fe0100e0ee705b3320ac34fa9cd05e649db71c5578d39775ee75ee0fba1e) |
| A3 | ✅ Act without signing in | Claims with an identity that has no session | No session, sign in first (#21) | [`49ff6cd5e0…`](https://stellar.expert/explorer/testnet/tx/49ff6cd5e030c1f6fc9197df0900bd7e9bdb8062c9c6a352a001754926ea660d) |
| A4 | ✅ Replayed action signature | Resends Alice's used claim signature | Session signature did not verify | [`9798f2185e…`](https://stellar.expert/explorer/testnet/tx/9798f2185ec6da1dc352d18dc0f6cd60b7fdf1be4a3547ce7b372c11d636f5b8) |
| A5 | ✅ Double claim | Alice signs a fresh claim for a gift she already took | Gift already claimed or refunded (#25) | [`2d97394dd1…`](https://stellar.expert/explorer/testnet/tx/2d97394dd1730fd929797705326b99e27089b24fc5b88637665f08a3f33c3437) |
| A6 | ✅ Relayer redirects a withdrawal | Alice signs 1 XLM to her wallet; relayer swaps in its own address | Session signature did not verify | [`463c1503cb…`](https://stellar.expert/explorer/testnet/tx/463c1503cb4bb781d9a0d59425dfe9c137b406146f4aa3ec35741840928fef12) |
| A7 | ✅ Drain past the daily limit | Withdraws 3 XLM when Google-only spending is capped at 2 XLM a day | Daily limit reached (#30) | [`c566e680c9…`](https://stellar.expert/explorer/testnet/tx/c566e680c94d8419c211aa4a9407067142412ccbf2146268e374889229a01031) |
| A8 | ✅ Relayer changes who gets paid | Alice pays Bob; relayer swaps Bob's email for Mallory's | Session signature did not verify | [`83ad259e7d…`](https://stellar.expert/explorer/testnet/tx/83ad259e7d0404995ff7787ce4c6db41628b347d54f316445688be20ee17f6bc) |
| A9 | ✅ Spend more than the balance | Pays 6 XLM from a 5 XLM balance | Not enough balance (#28) | [`4be0268f3c…`](https://stellar.expert/explorer/testnet/tx/4be0268f3c7b0b475b4b9424237832729b1b7d0ca162353b4e59eed860a2922e) |
| A10 | ✅ Attacker registers their own 'Google' key | Calls set_key without the admin's signature | Missing the admin's signature | [`d5a3b68703…`](https://stellar.expert/explorer/testnet/tx/d5a3b68703db989f92ae99a6186614f9e6aedb631e86ddd92653cf84a40d5da1) |
| A11 | ✅ Gift above the beta cap | A wallet tries to send 11 XLM when the cap is 10 XLM | Invalid amount (#29) | [`4765e4faef…`](https://stellar.expert/explorer/testnet/tx/4765e4faef1c5084b45c3f485010bd50f7e2f273a34dd6e7b7aa237a50cdbb1d) |
| B1 | ✅ Relayer edits a bulk payout | Alice signs a 2-person payout; relayer swaps Carol for Mallory | Session signature did not verify | [`eaf8207826…`](https://stellar.expert/explorer/testnet/tx/eaf82078266a334cd1e6c7f471e02fb7a62f0062544654f7c4eb03bb0f62ccfc) |
| P1 | ✅ Stolen Google login swaps the passkey | With only Alice's Google session, registers the attacker's passkey | Contract error (#34) | [`a4fa7c1231…`](https://stellar.expert/explorer/testnet/tx/a4fa7c1231966741c7d3695014f0fda5e8ddfa8d698604626abe10c3ff650a23) |
| P2 | ✅ Attacker's own passkey | Tries to replace Alice's passkey, confirming with the attacker's passkey | Session signature did not verify | [`32a2fb3d06…`](https://stellar.expert/explorer/testnet/tx/32a2fb3d06b32b320e31aa439eafaa8e18ee3a7f8b2eadc3896da2fde0d8e98a) |
| P3 | ✅ Phished passkey approval | A passkey approval for a different action, reused for a 3 XLM withdrawal | Contract error (#35) | [`3078250e19…`](https://stellar.expert/explorer/testnet/tx/3078250e19e6c2b5b96534f0afe49f7af10eddc10c746179079b9e952fc1b02c) |
| M1 | ✅ Microsoft key, Google issuer | A token signed with the Microsoft key that claims to come from Google | Token was not issued by Google (#12) | [`345f2e779d…`](https://stellar.expert/explorer/testnet/tx/345f2e779d02ac18c14cad701fce64cb0b1c7d2696ae897be9f39b677d3c057e) |
| M2 | ✅ Work or school tenant | A Microsoft token from an organisation tenant, not personal accounts | Token was not issued by Google (#12) | [`5d94c651c7…`](https://stellar.expert/explorer/testnet/tx/5d94c651c7edd0f689a94b15850298cb6eb3bd3d672c4af0872fdf8a09cc1842) |
| M3 | ✅ Microsoft says unverified | A Microsoft token that explicitly says email_verified: false | Google says this email is not verified (#16) | [`95041cfa0c…`](https://stellar.expert/explorer/testnet/tx/95041cfa0c681ee3b7ec170263a1fc19bc747d6c97ca6b9587d2d58bb9626522) |
| C1 | ✅ Bridge message for someone else | A CCTP message whose hook names another contract | Contract error (#38) | [`c4b18005f0…`](https://stellar.expert/explorer/testnet/tx/c4b18005f09d7c4015fb4c9019c17439a3ed53cb976c5d4074e64ee128b3533c) |
| C2 | ✅ Forged Circle attestation | A CCTP message naming Gmail Pay, with a made-up attestation | Contract error (#7302) | [`a3c9ca7788…`](https://stellar.expert/explorer/testnet/tx/a3c9ca77880f19e7bf9c42352c3dc2a1f3129320d740e062e97436c689e3eb52) |

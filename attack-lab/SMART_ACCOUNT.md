# Google Signer on a real OpenZeppelin smart account (testnet)

Smart account [`CDYHPYBWEI6XFBXI3SUA7QIJJ7O5FCCDNYF47W2G3KPJPH7IIAH7PZGL`](https://stellar.expert/explorer/testnet/contract/CDYHPYBWEI6XFBXI3SUA7QIJJ7O5FCCDNYF47W2G3KPJPH7IIAH7PZGL) (OpenZeppelin stellar-accounts 0.8) has one signer: `Signer::External(google-signer, sub)`, verifier [`CDLZJJIZ5JMJQNRKAFKOQV3E6CGIBOYVCAZZZFURB6IRRVGXRUAZ7VQB`](https://stellar.expert/explorer/testnet/contract/CDLZJJIZ5JMJQNRKAFKOQV3E6CGIBOYVCAZZZFURB6IRRVGXRUAZ7VQB). This lab verifier trusts the test key, so tokens can be minted; the production verifier registers Google's keys.

| Step | Transaction | Result |
|---|---|---|
| Wallet funds the Google smart account with 5 XLM | [`1627e8e3da…`](https://stellar.expert/explorer/testnet/tx/1627e8e3da0b028cedd2c4e27e0892d6d5b1d29c3cb6f40ab9aa2d4e3f8b66a7) | SUCCESS |
| ✅ Google sign-in authorises a 2 XLM transfer out of the smart account | [`415aaac7e8…`](https://stellar.expert/explorer/testnet/tx/415aaac7e8d2134e5b65fc66ee18266fdc4d651ee65bd1fda0a1d60f7f93f1fe) | SUCCESS |
| ✅ Attack: token for a 0.1 XLM payment reused for 3 XLM | [`2f521352af…`](https://stellar.expert/explorer/testnet/tx/2f521352afab8d702a04ac23506dc47ce63ff83eea335d37e168584131af9535) | refused (HostError: Error(Auth, InvalidAction)) · on-chain FAILED |
| ✅ Attack: another Google user's token | [`edbcb97112…`](https://stellar.expert/explorer/testnet/tx/edbcb97112e5e10873c55be40d455d3f5c3b4fe4fc319564ff0f1b84c985f0c7) | refused (HostError: Error(Auth, InvalidAction)) · on-chain FAILED |
| ✅ Attack: no signature at all | [`7a2294d3b9…`](https://stellar.expert/explorer/testnet/tx/7a2294d3b9d0231d065a58e727c407a9c8c630eaf02f6e4386ac7bd049af8f76) | refused (HostError: Error(Auth, InvalidAction)) · on-chain FAILED |

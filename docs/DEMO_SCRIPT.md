# Demo video script (about 3 minutes)

Record the screen at 1080p. Use the two **demo** Gmail accounts, never a personal one. Keep the on-chain log visible.

**0:00–0:20 · The problem**
"Sending someone their first dollars on Stellar takes a wallet, 12 secret words, XLM and a trustline. Gmail Pay: send USDC to any email; they claim it by signing in with Google. A Soroban contract checks Google's own RSA signature, so no login server sits in the middle."

**0:20–0:50 · Send**
Open `send.html`. Paste a 3-line CSV (two demo Gmails + one Outlook address), connect Freighter, sign. "One transaction, three gifts." Click the tx link on stellar.expert.

**0:50–1:30 · Claim with Google**
Open the app in a private window, sign in with demo Gmail 1. Point at the log line: "Contract verified Google's RS256 signature". Claim the gift and show the balance.

**1:30–2:00 · Passkey for big payments**
Add a passkey (Touch ID). Withdraw above the 5 USDC daily cap and approve with the passkey. "Google alone can only move small amounts. A stolen Google login can't drain this or swap the passkey."

**2:00–2:25 · From another chain, and out to a bank**
Show the CCTP section of `send.html` (burn on Arc with MetaMask → gift appears for an email). Then cash out: the test anchor form opens, and the payment completes.

**2:25–2:50 · Attack Lab**
Scroll `attack-lab/RESULTS.md`: "32 real attacks on testnet: forged tokens, replays, stolen sessions, a relayer trying to redirect money, phished passkey approvals. Every one is a failed transaction you can open." Show one FAILED tx on stellar.expert.

**2:50–3:00 · Building block**
"The same verifier is a Google signer for any OpenZeppelin smart account on Stellar. Gmail Pay is the first app on it." Show `attack-lab/SMART_ACCOUNT.md`.

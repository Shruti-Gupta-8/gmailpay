//! Reading what Gmail Pay needs from a CCTP v2 message (Circle's Cross-Chain Transfer Protocol).
//!
//! Message = header (148 bytes: version, sourceDomain, destinationDomain, nonce, sender, recipient,
//! destinationCaller, minFinality, finalityExecuted) || BurnMessageV2 body (version, burnToken,
//! mintRecipient, amount, messageSender, maxFee, feeExecuted, expirationBlock, hookData).
//!
//! The forwarder hook inside hookData is: 24 zero bytes | version u32 (0) | len u32 | strkey,
//! and Gmail Pay appends email_hash (32) || expires_at (8). We locate the hook by its exact
//! bytes (zeros, version, length, *this contract's* strkey), so a message meant for another
//! recipient never parses. The amount is never read from the message: the contract uses the
//! balance it actually received.

use soroban_sdk::{Address, Bytes, BytesN, Env};

pub const MAX_MESSAGE: usize = 1024;
const STRKEY_LEN: usize = 56;
const HOOK_PREFIX: usize = 32; // 24 zero bytes + version + length
const EXTRA: usize = 32 + 8;
const MESSAGE_SENDER_AT: usize = 148 + 4 + 32 + 32 + 32;

/// Returns (email_hash, expires_at, source_domain, message_sender).
pub fn parse(env: &Env, message: &Bytes, me: &Address) -> Option<(BytesN<32>, u64, u32, BytesN<32>)> {
    let len = message.len() as usize;
    if len < 148 || len > MAX_MESSAGE {
        return None;
    }
    let mut m = [0u8; MAX_MESSAGE];
    message.copy_into_slice(&mut m[..len]);
    let m = &m[..len];

    let s = me.to_string();
    if s.len() as usize != STRKEY_LEN {
        return None;
    }
    let mut key = [0u8; STRKEY_LEN];
    s.copy_into_slice(&mut key);

    let mut want = [0u8; HOOK_PREFIX + STRKEY_LEN];
    want[28..32].copy_from_slice(&(STRKEY_LEN as u32).to_be_bytes());
    want[HOOK_PREFIX..].copy_from_slice(&key);
    let at = m.windows(want.len()).position(|w| w == want)?;
    let extra = at + want.len();
    if extra + EXTRA > len {
        return None;
    }
    let mut eh = [0u8; 32];
    eh.copy_from_slice(&m[extra..extra + 32]);
    let mut ex = [0u8; 8];
    ex.copy_from_slice(&m[extra + 32..extra + 40]);
    let domain = u32::from_be_bytes([m[4], m[5], m[6], m[7]]);
    let mut sender = [0u8; 32];
    if len >= MESSAGE_SENDER_AT + 32 {
        sender.copy_from_slice(&m[MESSAGE_SENDER_AT..MESSAGE_SENDER_AT + 32]);
    }
    Some((BytesN::from_array(env, &eh), u64::from_be_bytes(ex), domain, BytesN::from_array(env, &sender)))
}

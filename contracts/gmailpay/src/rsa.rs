//! RSA-2048 PKCS#1 v1.5 signature verification with SHA-256 (JWT "RS256").
//!
//! Pure Rust, no_std, no allocation. Public exponent is fixed to 65537, which is
//! what Google (and almost every OpenID provider) uses.
//!
//! Performance notes (Soroban meters every Wasm instruction):
//! - 32-bit limbs with u64 products: Wasm has native 64-bit multiply, while
//!   u128 arithmetic is emulated and costs several times more.
//! - R^2 mod n is computed once per key (`r_squared`) and stored next to the key,
//!   so a signature check only does 18 Montgomery multiplications.

pub const BYTES: usize = 256;
const LIMBS: usize = 64;

type Limbs = [u32; LIMBS];

/// DER prefix of DigestInfo for SHA-256 (RFC 8017, section 9.2, note 1).
const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

fn from_be(bytes: &[u8; BYTES]) -> Limbs {
    let mut out = [0u32; LIMBS];
    for i in 0..LIMBS {
        let o = BYTES - 4 * (i + 1);
        out[i] = u32::from_be_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
    }
    out
}

fn to_be(limbs: &Limbs) -> [u8; BYTES] {
    let mut out = [0u8; BYTES];
    for i in 0..LIMBS {
        let o = BYTES - 4 * (i + 1);
        out[o..o + 4].copy_from_slice(&limbs[i].to_be_bytes());
    }
    out
}

/// a >= b
fn geq(a: &Limbs, b: &Limbs) -> bool {
    for i in (0..LIMBS).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

/// a -= b (mod 2^2048)
fn sub_in_place(a: &mut Limbs, b: &Limbs) {
    let mut borrow = 0i64;
    for i in 0..LIMBS {
        let d = a[i] as i64 - b[i] as i64 + borrow;
        a[i] = d as u32;
        borrow = d >> 32;
    }
}

/// -n^{-1} mod 2^32 (n odd)
fn neg_inv(n0: u32) -> u32 {
    let mut x: u32 = 1;
    for _ in 0..5 {
        x = x.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(x)));
    }
    x.wrapping_neg()
}

/// Montgomery product a*b*R^-1 mod n (CIOS), inputs < n, output < n.
fn mont_mul(a: &Limbs, b: &Limbs, n: &Limbs, ninv: u32) -> Limbs {
    let mut t = [0u32; LIMBS + 2];
    for i in 0..LIMBS {
        let bi = b[i] as u64;
        let mut c: u64 = 0;
        for j in 0..LIMBS {
            // cannot overflow: (2^32-1) + (2^32-1)^2 + (2^32-1) = 2^64-1
            let s = (t[j] as u64).wrapping_add((a[j] as u64).wrapping_mul(bi)).wrapping_add(c);
            t[j] = s as u32;
            c = s >> 32;
        }
        let s = (t[LIMBS] as u64).wrapping_add(c);
        t[LIMBS] = s as u32;
        t[LIMBS + 1] = (s >> 32) as u32;

        let m = t[0].wrapping_mul(ninv) as u64;
        let s = (t[0] as u64).wrapping_add(m.wrapping_mul(n[0] as u64));
        let mut c = s >> 32;
        for j in 1..LIMBS {
            let s = (t[j] as u64).wrapping_add(m.wrapping_mul(n[j] as u64)).wrapping_add(c);
            t[j - 1] = s as u32;
            c = s >> 32;
        }
        let s = (t[LIMBS] as u64).wrapping_add(c);
        t[LIMBS - 1] = s as u32;
        t[LIMBS] = t[LIMBS + 1].wrapping_add((s >> 32) as u32);
        t[LIMBS + 1] = 0;
    }
    let mut out = [0u32; LIMBS];
    out.copy_from_slice(&t[..LIMBS]);
    if t[LIMBS] != 0 || geq(&out, n) {
        sub_in_place(&mut out, n);
    }
    out
}

/// Checks the key is a 2048-bit odd modulus.
pub fn valid_modulus(modulus: &[u8; BYTES]) -> bool {
    modulus[0] & 0x80 != 0 && modulus[BYTES - 1] & 1 == 1
}

/// R^2 mod n with R = 2^2048. Expensive: call once per key, at registration.
pub fn r_squared(modulus: &[u8; BYTES]) -> [u8; BYTES] {
    let n = from_be(modulus);
    // R mod n = 2^2048 - n, valid because n > 2^2047.
    let mut x = [0u32; LIMBS];
    sub_in_place(&mut x, &n);
    for _ in 0..(BYTES * 8) {
        let carry = x[LIMBS - 1] >> 31;
        for i in (1..LIMBS).rev() {
            x[i] = (x[i] << 1) | (x[i - 1] >> 31);
        }
        x[0] <<= 1;
        if carry == 1 || geq(&x, &n) {
            sub_in_place(&mut x, &n);
        }
    }
    to_be(&x)
}

/// s^65537 mod n, given R^2 mod n.
fn modexp_65537(s: &Limbs, n: &Limbs, rr: &Limbs) -> Limbs {
    let ninv = neg_inv(n[0]);
    let s_m = mont_mul(s, rr, n, ninv);
    let mut acc = s_m;
    for _ in 0..16 {
        acc = mont_mul(&acc, &acc, n, ninv);
    }
    acc = mont_mul(&acc, &s_m, n, ninv);
    let mut one = [0u32; LIMBS];
    one[0] = 1;
    mont_mul(&acc, &one, n, ninv)
}

/// Verify an RS256 signature given the SHA-256 digest of the signed data and the
/// key's precomputed R^2 mod n. Returns false (never panics) for malformed input.
pub fn verify_pkcs1_sha256(
    modulus: &[u8; BYTES],
    rr: &[u8; BYTES],
    digest: &[u8; 32],
    signature: &[u8; BYTES],
) -> bool {
    if !valid_modulus(modulus) {
        return false;
    }
    let n = from_be(modulus);
    let r2 = from_be(rr);
    if geq(&r2, &n) {
        return false;
    }
    let s = from_be(signature);
    if geq(&s, &n) {
        return false; // RFC 8017: signature representative must be < n
    }
    let m = to_be(&modexp_65537(&s, &n, &r2));

    // Expected encoding: 00 01 FF..FF 00 || DigestInfo || digest
    let ps_len = BYTES - 3 - SHA256_DIGEST_INFO.len() - 32;
    let mut ok = m[0] == 0x00 && m[1] == 0x01;
    for b in &m[2..2 + ps_len] {
        ok &= *b == 0xff;
    }
    ok &= m[2 + ps_len] == 0x00;
    let di = 3 + ps_len;
    ok &= m[di..di + SHA256_DIGEST_INFO.len()] == SHA256_DIGEST_INFO;
    ok &= m[di + SHA256_DIGEST_INFO.len()..] == digest[..];
    ok
}

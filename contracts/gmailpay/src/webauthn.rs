//! WebAuthn (passkey) client data checks. The P-256 signature itself is checked with the
//! host's `secp256r1_verify`; here we only check that the browser signed *this* action.
//!
//! Browsers serialise clientDataJSON as {"type":"webauthn.get","challenge":"<b64url>",...},
//! so exact substring checks are enough and avoid a JSON parser.

pub const MAX_CLIENT_DATA: usize = 512;

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url without padding of 32 bytes (43 characters).
pub fn b64url32(d: &[u8; 32]) -> [u8; 43] {
    let mut out = [0u8; 43];
    let mut o = 0;
    let mut i = 0;
    while i + 3 <= 32 {
        let n = (d[i] as u32) << 16 | (d[i + 1] as u32) << 8 | d[i + 2] as u32;
        out[o] = B64URL[(n >> 18 & 63) as usize];
        out[o + 1] = B64URL[(n >> 12 & 63) as usize];
        out[o + 2] = B64URL[(n >> 6 & 63) as usize];
        out[o + 3] = B64URL[(n & 63) as usize];
        o += 4;
        i += 3;
    }
    // 2 bytes left -> 3 characters
    let n = (d[30] as u32) << 16 | (d[31] as u32) << 8;
    out[o] = B64URL[(n >> 18 & 63) as usize];
    out[o + 1] = B64URL[(n >> 12 & 63) as usize];
    out[o + 2] = B64URL[(n >> 6 & 63) as usize];
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.len() <= hay.len() && hay.windows(needle.len()).any(|w| w == needle)
}

/// True when clientDataJSON is a `webauthn.get` whose challenge is exactly `digest`.
pub fn client_data_ok(cd: &[u8], digest: &[u8; 32]) -> bool {
    if !contains(cd, b"\"type\":\"webauthn.get\"") {
        return false;
    }
    let mut want = [0u8; 13 + 43 + 1];
    want[..13].copy_from_slice(b"\"challenge\":\"");
    want[13..56].copy_from_slice(&b64url32(digest));
    want[56] = b'"';
    contains(cd, &want)
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;

    #[test]
    fn b64url_matches_standard_encoder() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        for seed in 0u8..20 {
            let d: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(seed.wrapping_mul(91)));
            assert_eq!(&b64url32(&d)[..], URL_SAFE_NO_PAD.encode(d).as_bytes());
        }
    }

    #[test]
    fn client_data_checks() {
        let d = [9u8; 32];
        let c = std::format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"http://localhost:3000","crossOrigin":false}}"#,
            std::str::from_utf8(&b64url32(&d)).unwrap()
        );
        assert!(client_data_ok(c.as_bytes(), &d));
        assert!(!client_data_ok(c.as_bytes(), &[8u8; 32]));
        assert!(!client_data_ok(c.replace("webauthn.get", "webauthn.create").as_bytes(), &d));
    }
}

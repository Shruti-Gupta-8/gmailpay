//! Minimal, strict JWT parsing for Google ID tokens (no_std, no allocation).
//!
//! The signature is checked *before* any of this runs, so the bytes come from
//! Google. We still parse defensively: duplicate claims, escapes in the claims
//! we use, and malformed JSON are all rejected.

pub const MAX_TOKEN: usize = 2048; // "header.payload" (base64url)
pub const MAX_HEADER: usize = 256; // decoded header JSON
pub const MAX_PAYLOAD: usize = 1536; // decoded payload JSON

#[derive(Debug, PartialEq)]
pub enum ParseError {
    TooLong,
    BadBase64,
    BadJson,
    Duplicate,
    Escaped,
}

/// Decodes unpadded base64url into `out`, returning the decoded length.
pub fn b64url_decode(input: &[u8], out: &mut [u8]) -> Result<usize, ParseError> {
    fn val(c: u8) -> Result<u32, ParseError> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'-' => Ok(62),
            b'_' => Ok(63),
            _ => Err(ParseError::BadBase64),
        }
    }
    if input.len() % 4 == 1 {
        return Err(ParseError::BadBase64);
    }
    let out_len = input.len() / 4 * 3 + match input.len() % 4 { 2 => 1, 3 => 2, _ => 0 };
    if out_len > out.len() {
        return Err(ParseError::TooLong);
    }
    let mut o = 0;
    for chunk in input.chunks(4) {
        let mut acc: u32 = 0;
        for (k, c) in chunk.iter().enumerate() {
            acc |= val(*c)? << (18 - 6 * k as u32);
        }
        let bytes = [(acc >> 16) as u8, (acc >> 8) as u8, acc as u8];
        let take = chunk.len() - 1;
        out[o..o + take].copy_from_slice(&bytes[..take]);
        o += take;
    }
    Ok(o)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value<'a> {
    /// Raw string contents (between the quotes) and whether it contained escapes.
    Str(&'a [u8], bool),
    Num(u64),
    Bool(bool),
    Other,
}

fn skip_ws(j: &[u8], i: &mut usize) {
    while *i < j.len() && matches!(j[*i], b' ' | b'\n' | b'\r' | b'\t') {
        *i += 1;
    }
}

fn parse_string<'a>(j: &'a [u8], i: &mut usize) -> Result<(&'a [u8], bool), ParseError> {
    if j.get(*i) != Some(&b'"') {
        return Err(ParseError::BadJson);
    }
    *i += 1;
    let start = *i;
    let mut escaped = false;
    while *i < j.len() {
        match j[*i] {
            b'"' => {
                let s = &j[start..*i];
                *i += 1;
                return Ok((s, escaped));
            }
            b'\\' => {
                escaped = true;
                *i += 2;
            }
            c if c < 0x20 => return Err(ParseError::BadJson),
            _ => *i += 1,
        }
    }
    Err(ParseError::BadJson)
}

/// Skips a nested object or array, honouring strings.
fn skip_nested(j: &[u8], i: &mut usize) -> Result<(), ParseError> {
    let mut depth = 0usize;
    while *i < j.len() {
        match j[*i] {
            b'"' => {
                parse_string(j, i)?;
                continue;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    *i += 1;
                    return Ok(());
                }
            }
            _ => {}
        }
        *i += 1;
    }
    Err(ParseError::BadJson)
}

fn parse_value<'a>(j: &'a [u8], i: &mut usize) -> Result<Value<'a>, ParseError> {
    match j.get(*i) {
        Some(b'"') => {
            let (s, e) = parse_string(j, i)?;
            Ok(Value::Str(s, e))
        }
        Some(b't') if j[*i..].starts_with(b"true") => {
            *i += 4;
            Ok(Value::Bool(true))
        }
        Some(b'f') if j[*i..].starts_with(b"false") => {
            *i += 5;
            Ok(Value::Bool(false))
        }
        Some(b'n') if j[*i..].starts_with(b"null") => {
            *i += 4;
            Ok(Value::Other)
        }
        Some(b'{') | Some(b'[') => {
            skip_nested(j, i)?;
            Ok(Value::Other)
        }
        Some(c) if c.is_ascii_digit() || *c == b'-' => {
            let start = *i;
            while *i < j.len() && matches!(j[*i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
                *i += 1;
            }
            let raw = &j[start..*i];
            if raw.iter().all(|c| c.is_ascii_digit()) && raw.len() <= 19 {
                let mut v: u64 = 0;
                for c in raw {
                    v = v * 10 + (c - b'0') as u64;
                }
                Ok(Value::Num(v))
            } else {
                Ok(Value::Other)
            }
        }
        _ => Err(ParseError::BadJson),
    }
}

/// Walks a flat JSON object, calling `f(key, value)` for each member.
/// Rejects anything that isn't exactly one object.
pub fn for_each_member<'a, F>(j: &'a [u8], mut f: F) -> Result<(), ParseError>
where
    F: FnMut(&'a [u8], Value<'a>) -> Result<(), ParseError>,
{
    let mut i = 0;
    skip_ws(j, &mut i);
    if j.get(i) != Some(&b'{') {
        return Err(ParseError::BadJson);
    }
    i += 1;
    skip_ws(j, &mut i);
    if j.get(i) == Some(&b'}') {
        i += 1;
    } else {
        loop {
            skip_ws(j, &mut i);
            let (key, key_escaped) = parse_string(j, &mut i)?;
            if key_escaped {
                return Err(ParseError::Escaped);
            }
            skip_ws(j, &mut i);
            if j.get(i) != Some(&b':') {
                return Err(ParseError::BadJson);
            }
            i += 1;
            skip_ws(j, &mut i);
            let v = parse_value(j, &mut i)?;
            f(key, v)?;
            skip_ws(j, &mut i);
            match j.get(i) {
                Some(b',') => i += 1,
                Some(b'}') => {
                    i += 1;
                    break;
                }
                _ => return Err(ParseError::BadJson),
            }
        }
    }
    skip_ws(j, &mut i);
    if i != j.len() {
        return Err(ParseError::BadJson);
    }
    Ok(())
}

/// Stores the first value of a claim, rejecting duplicates.
fn put<'a>(slot: &mut Option<Value<'a>>, v: Value<'a>) -> Result<(), ParseError> {
    if slot.is_some() {
        return Err(ParseError::Duplicate);
    }
    *slot = Some(v);
    Ok(())
}

/// Raw string claim (escapes are refused for every claim we rely on).
pub fn as_str<'a>(v: Option<Value<'a>>) -> Result<Option<&'a [u8]>, ParseError> {
    match v {
        None => Ok(None),
        Some(Value::Str(s, false)) => Ok(Some(s)),
        Some(Value::Str(_, true)) => Err(ParseError::Escaped),
        Some(_) => Err(ParseError::BadJson),
    }
}

#[derive(Default)]
pub struct Header<'a> {
    pub alg: Option<Value<'a>>,
    pub kid: Option<Value<'a>>,
}

pub fn parse_header(j: &[u8]) -> Result<Header<'_>, ParseError> {
    let mut h = Header::default();
    for_each_member(j, |k, v| match k {
        b"alg" => put(&mut h.alg, v),
        b"kid" => put(&mut h.kid, v),
        _ => Ok(()),
    })?;
    Ok(h)
}

#[derive(Default)]
pub struct Claims<'a> {
    pub iss: Option<Value<'a>>,
    pub aud: Option<Value<'a>>,
    pub sub: Option<Value<'a>>,
    pub email: Option<Value<'a>>,
    pub email_verified: Option<Value<'a>>,
    pub preferred_username: Option<Value<'a>>,
    pub nonce: Option<Value<'a>>,
    pub exp: Option<Value<'a>>,
    pub iat: Option<Value<'a>>,
    pub nbf: Option<Value<'a>>,
}

pub fn parse_claims(j: &[u8]) -> Result<Claims<'_>, ParseError> {
    let mut c = Claims::default();
    for_each_member(j, |k, v| match k {
        b"iss" => put(&mut c.iss, v),
        b"aud" => put(&mut c.aud, v),
        b"sub" => put(&mut c.sub, v),
        b"email" => put(&mut c.email, v),
        b"email_verified" => put(&mut c.email_verified, v),
        b"preferred_username" => put(&mut c.preferred_username, v),
        b"nonce" => put(&mut c.nonce, v),
        b"exp" => put(&mut c.exp, v),
        b"iat" => put(&mut c.iat, v),
        b"nbf" => put(&mut c.nbf, v),
        _ => Ok(()),
    })?;
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_base64url() {
        let mut out = [0u8; 16];
        let n = b64url_decode(b"aGVsbG8", &mut out).unwrap();
        assert_eq!(&out[..n], b"hello");
        assert!(b64url_decode(b"aGVsb+8", &mut out).is_err()); // '+' is not base64url
    }

    #[test]
    fn parses_google_like_claims() {
        let j = br#"{"iss":"https://accounts.google.com","aud":"x","sub":"123","email":"a@gmail.com","email_verified":true,"nonce":"n","iat":10,"exp":20,"name":"A \"Q\" B","amr":["pwd"]}"#;
        let c = parse_claims(j).unwrap();
        assert_eq!(as_str(c.iss).unwrap(), Some(&b"https://accounts.google.com"[..]));
        assert_eq!(c.email_verified, Some(Value::Bool(true)));
        assert_eq!(c.exp, Some(Value::Num(20)));
    }

    #[test]
    fn rejects_duplicates_and_trailing_garbage() {
        assert_eq!(parse_claims(br#"{"sub":"1","sub":"2"}"#).err(), Some(ParseError::Duplicate));
        assert!(parse_claims(br#"{"sub":"1"} x"#).is_err());
        assert!(parse_claims(br#"{"sub":"1""#).is_err());
    }

    #[test]
    fn refuses_escapes_in_used_claims() {
        let c = parse_claims(br#"{"email":"a\u0040gmail.com"}"#).unwrap();
        assert_eq!(as_str(c.email).err(), Some(ParseError::Escaped));
    }
}

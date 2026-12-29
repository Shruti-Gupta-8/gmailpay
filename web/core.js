// Gmail Pay browser core: everything the user's browser computes itself.
// The relayer never sees the session key, and the browser builds every digest it
// signs, so a dishonest relayer can't trick it into signing something else.
// Works in browsers and in Node 20+ (tests: web/core.test.mjs).

const enc = new TextEncoder();

export const ACT = { CLAIM: 1, WITHDRAW: 2, LOGOUT: 3, PAY_EMAIL: 4, SET_PASSKEY: 5, REMOVE_PASSKEY: 6, PAY_MANY: 7 };

export function concat(...parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export function unhex(s) {
  if (s.length % 2) throw new Error("bad hex");
  return Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));
}

export async function sha256(bytes) {
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes));
}

export function u32be(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n);
  return b;
}
export function u64be(n) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}
export function i128be(n) {
  let v = BigInt(n);
  if (v < 0n) v += 1n << 128n;
  const b = new Uint8Array(16);
  for (let i = 15; i >= 0; i--) { b[i] = Number(v & 0xffn); v >>= 8n; }
  return b;
}

// --- Stellar strkey (G... accounts, C... contracts) ---------------------------

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function crc16xmodem(bytes) {
  let crc = 0;
  for (const b of bytes) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc;
}

/** Decodes a G... or C... strkey into { kind, key } and checks its checksum. */
export function decodeStrkey(s) {
  let bits = 0, val = 0;
  const out = [];
  for (const c of s) {
    const i = B32.indexOf(c);
    if (i < 0) throw new Error("invalid address");
    val = (val << 5) | i; bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  const raw = Uint8Array.from(out);
  if (raw.length !== 35) throw new Error("invalid address length");
  const body = raw.slice(0, 33);
  const crc = raw[33] | (raw[34] << 8);
  if (crc16xmodem(body) !== crc) throw new Error("invalid address checksum");
  const kind = { [6 << 3]: "account", [2 << 3]: "contract" }[body[0]];
  if (!kind) throw new Error("unsupported address type");
  return { kind, key: body.slice(1) };
}

/** Address as ScVal XDR, exactly what the contract's `to_xdr` produces. */
export function addressXdr(strkey) {
  const { kind, key } = decodeStrkey(strkey);
  // SCV_ADDRESS = 18; ScAddress ACCOUNT = 0 (+ PUBLIC_KEY_TYPE_ED25519 = 0) or CONTRACT = 1
  return kind === "account"
    ? concat(u32be(18), u32be(0), u32be(0), key)
    : concat(u32be(18), u32be(1), key);
}

/** Encodes a 32-byte key as a G... (account) or C... (contract) strkey. */
export function encodeStrkey(kind, key) {
  const body = concat(Uint8Array.of(kind === "contract" ? 2 << 3 : 6 << 3), key);
  const crc = crc16xmodem(body);
  const raw = concat(body, Uint8Array.of(crc & 0xff, crc >> 8));
  let bits = 0, val = 0, out = "";
  for (const b of raw) {
    val = (val << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}

export const networkId = (passphrase) => sha256(enc.encode(passphrase));

// --- Gmail Pay formats ---------------------------------------------------------

/** The `nonce` to put in Google's sign-in request: binds it to this key, network and contract. */
export async function nonceFor(networkIdBytes, contractId, sessionPub) {
  return hex(await sha256(concat(networkIdBytes, addressXdr(contractId), sessionPub)));
}

export const emailHash = (email) => sha256(enc.encode(email.trim().toLowerCase()));

/** Digest the session key signs for one action. */
export async function actionDigest(networkIdBytes, contractId, identity, action, seq, payload) {
  return sha256(concat(networkIdBytes, addressXdr(contractId), identity, u32be(action), u64be(seq), payload));
}

export const payloads = {
  claim: (giftId) => u64be(giftId),
  /** entries: [{ emailHash: Uint8Array(32), amount: bigint }] */
  payMany: (entries, expiresAt) => concat(...entries.flatMap((e) => [e.emailHash, i128be(e.amount)]), u64be(expiresAt)),
  setPasskey: async (pubkey65, credId) => concat(pubkey65, await sha256(credId)),
  removePasskey: () => new Uint8Array(0),
  withdraw: (toStrkey, amount) => concat(addressXdr(toStrkey), i128be(amount)),
  payEmail: (emailHashBytes, amount, expiresAt) => concat(emailHashBytes, i128be(amount), u64be(expiresAt)),
  logout: () => new Uint8Array(0),
};

// --- base64url ----------------------------------------------------------------

export function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function unb64url(s) {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}

// --- passkeys (WebAuthn, P-256) ---------------------------------------------------

const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const toBig = (b) => BigInt("0x" + (hex(b) || "0"));
function toBytes32(n) {
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) { out[i] = Number(n & 0xffn); n >>= 8n; }
  return out;
}

/** WebAuthn returns DER signatures; Soroban wants raw r||s with s in the low half. */
export function derToRawLowS(der) {
  let i = 2;
  if (der[0] !== 0x30) throw new Error("bad DER signature");
  if (der[1] & 0x80) i += der[1] & 0x7f;
  const readInt = () => {
    if (der[i] !== 0x02) throw new Error("bad DER integer");
    const len = der[i + 1];
    const v = der.slice(i + 2, i + 2 + len);
    i += 2 + len;
    return toBig(v);
  };
  const r = readInt();
  let s = readInt();
  if (s > P256_N / 2n) s = P256_N - s;
  return concat(toBytes32(r), toBytes32(s));
}

/** Uncompressed P-256 point (65 bytes, 0x04 || X || Y) from a SubjectPublicKeyInfo (getPublicKey()). */
export function spkiToRaw65(spki) {
  const raw = spki.slice(spki.length - 65);
  if (raw[0] !== 4) throw new Error("not an uncompressed P-256 key");
  return raw;
}

/** Creates a passkey for this site. Returns { pubkey: Uint8Array(65), credId: Uint8Array }. */
export async function createPasskey(userId, name) {
  const cred = await navigator.credentials.create({
    publicKey: {
      challenge: globalThis.crypto.getRandomValues(new Uint8Array(32)),
      rp: { name: "Gmail Pay" },
      user: { id: userId, name, displayName: name },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }], // ES256 (P-256)
      authenticatorSelection: { residentKey: "preferred", userVerification: "preferred" },
      timeout: 120000,
    },
  });
  return { pubkey: spkiToRaw65(new Uint8Array(cred.response.getPublicKey())), credId: new Uint8Array(cred.rawId) };
}

/** Asks the passkey to sign `digest` (the action digest). Returns the hex fields the relayer forwards. */
export async function passkeyAssert(credId, digest) {
  const a = await navigator.credentials.get({
    publicKey: { challenge: digest, allowCredentials: [{ type: "public-key", id: credId }], userVerification: "preferred", timeout: 120000 },
  });
  return {
    authenticator_data: hex(new Uint8Array(a.response.authenticatorData)),
    client_data_json: hex(new Uint8Array(a.response.clientDataJSON)),
    signature: hex(derToRawLowS(new Uint8Array(a.response.signature))),
  };
}

// --- bulk payouts -------------------------------------------------------------------

/** Parses "email,amount" lines (a header line is fine). Returns [{ email, amount }]. */
export function parseCsv(text) {
  const out = [];
  for (const line of text.split(/\r?\n/)) {
    const [email, amount] = line.split(",").map((x) => (x || "").trim());
    if (!email || !amount || !email.includes("@") || isNaN(parseFloat(amount))) continue;
    out.push({ email: email.toLowerCase(), amount });
  }
  return out;
}

// --- CCTP (USDC from another chain) ----------------------------------------------

/** Circle forwarder hook naming Gmail Pay, followed by the gift: email_hash (32) || expires_at (8). */
export function cctpHook(gmailPayStrkey, emailHash, expiresAt) {
  const r = enc.encode(gmailPayStrkey);
  return concat(new Uint8Array(24), u32be(0), u32be(r.length), r, emailHash, u64be(expiresAt));
}

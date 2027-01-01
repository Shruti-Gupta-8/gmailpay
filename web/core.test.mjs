// Checks the browser core against values exported from the contract's own tests
// (contracts/gmailpay/src/test.rs, print_cross_language_vectors). Run: node web/core.test.mjs
import assert from "node:assert/strict";
import { ACT, actionDigest, addressXdr, emailHash, hex, nonceFor, payloads, unhex, decodeStrkey, encodeStrkey, derToRawLowS, b64url, unb64url, parseCsv, cctpHook, i128be, u64be } from "./core.js";

const V = {
  contract: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAITA4",
  networkId: "0000000000000000000000000000000000000000000000000000000000000000",
  sessionPub: "20828bf5c5bdcacb684863336c202fb5599da48be5596615742170705beca9f7",
  nonce: "156b37fd53313d1d48e1bb51f0c823c158bbc15808f056ca91c5824ba75c5f9c",
  claim42: "541b4b6621581917dcd396510f5041661a9f03c18d43dbde8a2e326be586999c",
  emailHash: "d85b358da3a9d85cce2bc7bd6c76aaece0bbcb6f6ed4c337f69a91b571723d26",
};

const nid = unhex(V.networkId);
assert.equal(await nonceFor(nid, V.contract, unhex(V.sessionPub)), V.nonce, "nonce");
assert.equal(hex(await actionDigest(nid, V.contract, new Uint8Array(32).fill(7), ACT.CLAIM, 0, payloads.claim(42))), V.claim42, "claim digest");
assert.equal(hex(await emailHash("Friend@Gmail.com")), V.emailHash, "email hash");
assert.equal(addressXdr(V.contract).length, 40);
assert.equal(addressXdr("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF").length, 44);
assert.throws(() => decodeStrkey("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHG"), /checksum/);

// strkeys round-trip
assert.equal(encodeStrkey("contract", decodeStrkey(V.contract).key), V.contract);
assert.equal(encodeStrkey("account", new Uint8Array(32)), "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF");

// passkey signatures: DER -> raw r||s with low s, still valid for WebCrypto
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const big = (b) => BigInt("0x" + hex(b));
const derInt = (b) => { let i = 0; while (i < b.length - 1 && b[i] === 0) i++; let v = b.slice(i); if (v[0] & 0x80) v = Uint8Array.of(0, ...v); return Uint8Array.of(2, v.length, ...v); };
const toDer = (raw) => { const r = derInt(raw.slice(0, 32)), s = derInt(raw.slice(32)); return Uint8Array.of(0x30, r.length + s.length, ...r, ...s); };
const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
for (let i = 0; i < 20; i++) {
  const msg = crypto.getRandomValues(new Uint8Array(40));
  const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, msg));
  const low = derToRawLowS(toDer(raw));
  assert.ok(big(low.slice(32)) <= N / 2n, "s is low");
  assert.equal(hex(low.slice(0, 32)), hex(raw.slice(0, 32)), "r unchanged");
  assert.ok(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, kp.publicKey, low, msg), "still verifies");
}

// base64url, CSV, bulk payload, CCTP hook layout
assert.deepEqual(unb64url(b64url(Uint8Array.of(251, 255, 0, 1))), Uint8Array.of(251, 255, 0, 1));
assert.deepEqual(parseCsv("email,amount\nA@Gmail.com, 5\nbad line\nb@x.com,0.5\n"), [{ email: "a@gmail.com", amount: "5" }, { email: "b@x.com", amount: "0.5" }]);
const e1 = new Uint8Array(32).fill(1);
assert.equal(hex(payloads.payMany([{ emailHash: e1, amount: 7n }], 9n)), hex(e1) + hex(i128be(7n)) + hex(u64be(9n)));
const hook = cctpHook(V.contract, e1, 123n);
assert.equal(hook.length, 32 + 56 + 40);
assert.equal(hex(hook.slice(24, 32)), "0000000000000038");
console.log("core.js: all checks match the contract");

// claim links
import { claimUrl, shareText, claimLinksCsv } from "./core.js";
assert.equal(claimUrl("https://gmailpay.onrender.com/", 7), "https://gmailpay.onrender.com/?gift=7");
assert.ok(shareText("4", "USDC", "https://x/?gift=7").endsWith("https://x/?gift=7"));
assert.equal(claimLinksCsv([{ email: 'a"b@x.com', amount: "1", id: 3, url: "u" }]), 'email,amount,gift,claim_link\n"a""b@x.com",1,3,"u"\n');
console.log("core.js: claim link helpers ok");

// payment requests
import { requestUrl, requestText, parseRequest } from "./core.js";
{
  const u = requestUrl("https://gmailpay.onrender.com", " Ana@Gmail.com ", "5", "logo design");
  assert.equal(u, "https://gmailpay.onrender.com/?pay=ana%40gmail.com&amount=5&note=logo+design");
  assert.deepEqual(parseRequest(new URL(u).search), { email: "ana@gmail.com", amount: "5", note: "logo design" });
  assert.equal(parseRequest("?pay=ana@gmail.com&amount=-1"), null);
  assert.equal(parseRequest("?pay=<script>@x.com&amount=1"), null);
  assert.equal(parseRequest("?pay=ana@gmail.com&amount=1.12345678"), null);
  assert.ok(requestText("5", "USDC", u, "logo design").includes("for logo design"));
  console.log("core.js: payment request helpers ok");
}

// independent sign-in re-check (verify.html)
import { checkLogin, nonceFor as nf2, networkId as nid2, b64url as b64u, hex as hx, maskEmail } from "./core.js";
{
  const PASS = "Test SDF Network ; September 2015";
  const C = "CCHNR5E6EMH5AQK3Q7WK73EMAUZ65U6Z2BUUUQVTCTILRIIEWIIQX2QL";
  const kp = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
  const sessionPub = crypto.getRandomValues(new Uint8Array(32));
  const nonce = await nf2(await nid2(PASS), C, sessionPub);
  const t = 1798500000;
  const mk = async (over = {}, signer = kp.privateKey) => {
    const h = b64u(new TextEncoder().encode(JSON.stringify({ alg: "RS256", kid: "k1", typ: "JWT" })));
    const p = b64u(new TextEncoder().encode(JSON.stringify({ iss: "https://accounts.google.com", aud: "app.apps.googleusercontent.com", email: "ana@gmail.com", email_verified: true, iat: t - 30, exp: t + 3000, nonce, ...over })));
    const si = new TextEncoder().encode(`${h}.${p}`);
    const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", signer, si));
    return { kid: "k1", signingInput: si, signature: sig, sessionPub, networkPassphrase: PASS, contractId: C, clientIds: ["app.apps.googleusercontent.com"], txTime: t };
  };
  const modulusHex = hx(Uint8Array.from(atob(jwk.n.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (jwk.n.length % 4)) % 4)), (c) => c.charCodeAt(0)));
  const ok = await checkLogin({ ...(await mk()), jwk, modulusHex });
  assert.ok(ok.every((c) => c.ok), JSON.stringify(ok.filter((c) => !c.ok)));
  assert.deepEqual(ok.map((c) => c.id), ["alg", "sig", "keymatch", "iss", "aud", "time", "email", "nonce"]);
  const only = async (over, extra = {}) => (await checkLogin({ ...(await mk(over)), jwk, ...extra })).filter((c) => !c.ok).map((c) => c.id);
  assert.deepEqual(await only({ aud: "other" }), ["aud"]);
  assert.deepEqual(await only({ nonce: "00" }), ["nonce"]);
  assert.deepEqual(await only({ exp: t - 1 }), ["time"]);
  assert.deepEqual(await only({ email_verified: false }), ["email"]);
  assert.deepEqual(await only({ iss: "https://evil.example" }), ["iss"]);
  const other = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  const forged = await checkLogin({ ...(await mk({}, other.privateKey)), jwk });
  assert.deepEqual(forged.filter((c) => !c.ok).map((c) => c.id), ["sig"]);
  const tampered = await mk();
  tampered.signingInput = (await mk({ email: "eve@gmail.com" })).signingInput; // same signature, edited claims
  assert.ok((await checkLogin({ ...tampered, jwk })).find((c) => c.id === "sig").ok === false);
  const onchainOnly = await checkLogin({ ...(await mk()), modulusHex });
  assert.ok(onchainOnly.find((c) => c.id === "sig").ok && onchainOnly.find((c) => c.id === "sig").detail.includes("contract"));
  assert.equal(maskEmail("gmailpay.demo2@gmail.com"), "gm••••••••••••@gmail.com");
  console.log("core.js: sign-in re-check ok (good token, 6 bad ones, forged and tampered signatures, on-chain key)");
}

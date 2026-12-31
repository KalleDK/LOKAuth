// Implements docs/PROTOCOL.md using WebCrypto (X25519 needs Firefox >= 130 / Node >= 20).
const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = globalThis.crypto.subtle;

export const EMOJIS = [
  "🐶","🐱","🦊","🐻","🐼","🐨","🐯","🦁","🐸","🐵","🐔","🐧","🐦","🦉","🦄","🐝",
  "🦋","🐢","🐙","🐬","🐳","🦈","🐘","🦒","🌵","🌲","🍀","🌻","🍎","🍌","🍇","🍓",
  "🍋","🥕","🌽","🍕","🍔","🍩","🍪","🎂","⚽","🏀","🎸","🎲","🚗","🚲","✈️","🚀",
  "⛵","🏠","⏰","🔑","🔔","📷","💡","🎁","📚","✏️","🧲","🎈","⭐","🌙","☀️","❄️",
];

export const b64u = {
  enc(bytes) {
    let s = "";
    for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
  dec(str) {
    const p = str.replace(/-/g, "+").replace(/_/g, "/");
    const s = atob(p + "=".repeat((4 - (p.length % 4)) % 4));
    return Uint8Array.from(s, (c) => c.charCodeAt(0));
  },
};

export function randomB64u(n) {
  return b64u.enc(crypto.getRandomValues(new Uint8Array(n)));
}

export async function generateKeyPair() {
  const kp = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  return {
    pub: b64u.enc(await subtle.exportKey("raw", kp.publicKey)),
    priv: b64u.enc(await subtle.exportKey("pkcs8", kp.privateKey)),
  };
}

const importPub = (b) => subtle.importKey("raw", b64u.dec(b), { name: "X25519" }, true, []);
const importPriv = (b) => subtle.importKey("pkcs8", b64u.dec(b), { name: "X25519" }, false, ["deriveBits"]);

async function dh(priv, pub) {
  return new Uint8Array(await subtle.deriveBits({ name: "X25519", public: pub }, priv, 256));
}

async function deriveKey(dh1, dh2, t) {
  const ikm = new Uint8Array(64);
  ikm.set(dh1, 0);
  ikm.set(dh2, 32);
  const base = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode("totpchain-v1|" + t) },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

const aad = (t, id, ts, epk) => enc.encode(`v1|${t}|${id}|${ts}|${epk}`);

export async function seal({ myPriv, theirPub, t, id, plaintext, ts = Math.floor(Date.now() / 1000) }) {
  const eph = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const epk = b64u.enc(await subtle.exportKey("raw", eph.publicKey));
  const their = await importPub(theirPub);
  const key = await deriveKey(await dh(await importPriv(myPriv), their), await dh(eph.privateKey, their), t);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aad(t, id, ts, epk) },
    key,
    enc.encode(JSON.stringify(plaintext)),
  );
  return { id, t, ts, epk, n: b64u.enc(nonce), ct: b64u.enc(ct) };
}

export async function open({ myPriv, theirPub, envelope, expectT, expectId, now = Math.floor(Date.now() / 1000) }) {
  const { id, t, ts, epk, n, ct } = envelope;
  if (t !== expectT || (expectId && id !== expectId)) throw new Error("unexpected envelope");
  if (Math.abs(now - ts) > 120) throw new Error("envelope expired");
  const their = await importPub(theirPub);
  const key = await deriveKey(await dh(await importPriv(myPriv), their), await dh(await importPriv(myPriv), await importPub(epk)), t);
  const pt = await subtle.decrypt(
    { name: "AES-GCM", iv: b64u.dec(n), additionalData: aad(t, id, ts, epk) },
    key,
    b64u.dec(ct),
  );
  return JSON.parse(dec.decode(pt));
}

export async function fingerprint(addonPub, appPub) {
  const a = b64u.dec(addonPub), b = b64u.dec(appPub);
  const buf = new Uint8Array(a.length + b.length);
  buf.set(a, 0);
  buf.set(b, a.length);
  const h = new Uint8Array(await subtle.digest("SHA-256", buf));
  const n = ((h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3]) >>> 0;
  return String(n % 1000000).padStart(6, "0");
}

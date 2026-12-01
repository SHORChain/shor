// hybrid.js: the second key of a SHOR wallet.
// An ML-DSA key rests on structured lattices. This module derives an SLH-DSA-SHA2-128s key (FIPS 205, hash-based)
// from the same wallet seed. Once an account is hybrid-locked, the node refuses anything from it that does not
// carry a valid signature from BOTH keys, so a break of either family alone cannot move its funds.
const SLH = 'https://cdn.jsdelivr.net/npm/@noble/post-quantum@0.4.1/slh-dsa.js/+esm', SHA3 = 'https://cdn.jsdelivr.net/npm/@noble/hashes@1.5.0/sha3.js/+esm';
const hex = (u) => [...u].map((b) => b.toString(16).padStart(2, '0')).join(''), enc = (s) => new TextEncoder().encode(s);
export const HASH_ALG = 'SLH-DSA-SHA2-128s', lockBody = (from, pub2) => JSON.stringify({ chain: 'shor-l3-1', from, kind: 'hybrid-lock', pub2 }, ['chain', 'from', 'kind', 'pub2']);
let lib; const load = () => lib || (lib = Promise.all([import(SLH), import(SHA3)]).then(([a, b]) => ({ slh: a.slh_dsa_sha2_128s, shake256: b.shake256 })));

/** Derive the hash-based key for a wallet seed. Returns { pub2, sign2(msg) -> hex }. */
export async function hybridKey(seedHex) {
  const { slh, shake256 } = await load(), k = slh.keygen(shake256(enc('shor-hybrid-v1:' + seedHex), { dkLen: 48 }));
  return { pub2: hex(k.publicKey), sign2: (msg) => hex(slh.sign(k.secretKey, enc(msg))) };
}
/** The hash-based key an account is locked to, or null. */
export const lockOf = async (addr) => (await (await fetch('/api/account/' + addr)).json()).hybrid || null;
/** For pages that only sign: resolves to the wallet's hybrid key when its account is locked, else null. */
export async function hybridFor(addr) { try { const seed = localStorage.getItem('shor_seed'), lk = seed && (await lockOf(addr)); if (!lk) return null; const h = await hybridKey(seed); return h.pub2 === lk ? h : null; } catch { return null; } }

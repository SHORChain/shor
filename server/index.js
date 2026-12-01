// SHOR Chain: a quantum-resistant layer 3 that settles to Elysium, Hyperliquid's layer 2.
// Every block, attestation and transaction is signed with ML-DSA (FIPS 204, lattice-based). Hashing is SHA3-256.
// Blocks are hybrid: each one also carries an SLH-DSA signature (FIPS 205, hash-based) and is final only when both families verify.
// Batches of blocks are committed to the ShorSettlement contract on Elysium (see settle.js). Node 24+.
'use strict';
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const PORT = +process.env.PORT || 8348;
const DATA = process.env.DATA_PATH || path.join(__dirname, '..', 'data.json');
const CLIENT = path.join(__dirname, '..', 'client');
const SLOT_MS = 4000, FAUCET_AMT = 1000, FAUCET_COOLDOWN = 3600e3, FEE = 0.001, KEEP_BLOCKS = +process.env.KEEP_BLOCKS || 300;
const SHOR_MINT = process.env.SHOR_MINT || '', absUrl = (u) => { u = (u || '').trim(); return u && !/^https?:\/\//i.test(u) ? 'https://' + u.replace(/^\/+/, '') : u; }, SITE_URL = absUrl(process.env.SITE_URL).replace(/\/$/, ''), X_URL = absUrl(process.env.X_URL) || 'https://x.com/SHORChain', GH_URL = absUrl(process.env.GH_URL) || 'https://github.com/SHORChain/shor'; // no accounts yet: the buttons appear once these are set

const sha3 = (b) => crypto.createHash('sha3-256').update(b).digest('hex');
const canon = (o) => JSON.stringify(o, Object.keys(o).sort());
const addrOf = (pubHex) => 'shor1' + sha3(Buffer.from(pubHex, 'hex')).slice(0, 40);
const pubKey = (hex, alg) => crypto.createPublicKey({ key: { kty: 'AKP', alg, pub: Buffer.from(hex, 'hex').toString('base64url') }, format: 'jwk' });
const verify = (msg, pubHex, sigHex, alg) => { try { return crypto.verify(null, Buffer.from(msg), pubKey(pubHex, alg), Buffer.from(sigHex, 'hex')); } catch { return false; } };

// ---------- state ----------
let S;
function fresh() {
  const vals = ['Kyber', 'Dilithium', 'Falcon', 'Sphincs'].map((name) => {
    const k = crypto.generateKeyPairSync('ml-dsa-65');
    const pub = Buffer.from(k.publicKey.export({ format: 'jwk' }).pub, 'base64url').toString('hex');
    return { name, pub, addr: addrOf(pub), sk: k.privateKey.export({ format: 'pem', type: 'pkcs8' }), produced: 0 };
  });
  return { genesis: Date.now(), height: 0, blocks: [], accounts: {}, faucet: {}, txIndex: {}, validators: vals, totalTx: 0, sigsVerified: 0 };
}
// load the newest state file that parses: the live one, else the previous generation. A half-written file must never restart the chain.
// every block carries four ML-DSA signatures (about 27 KB), so a long history is the whole memory bill. A state file written with a longer
// history is cut down to the newest KEEP_BLOCKS blocks at the byte level before it is parsed, so loading it never needs more memory than running does.
const trimBlocks = (b) => { const key = Buffer.from('"blocks":['), i = b.indexOf(key); if (i < 0) return b; const starts = []; let depth = 0, str = false, end = -1;
  for (let p = i + key.length; p < b.length; p++) { const c = b[p]; if (str) { if (c === 92) p++; else if (c === 34) str = false; continue; } if (c === 34) { str = true; continue; }
    if (c === 123 || c === 91) { if (!depth) starts.push(p); depth++; } else if (c === 125 || c === 93) { if (!depth) { end = p; break; } depth--; } }
  if (end < 0 || starts.length <= KEEP_BLOCKS) return b; console.log('state: keeping the newest', KEEP_BLOCKS, 'of', starts.length, 'blocks');
  return Buffer.concat([b.subarray(0, i + key.length), b.subarray(starts[starts.length - KEEP_BLOCKS], end), b.subarray(end)]); };
const readState = (p) => { try { const o = JSON.parse(trimBlocks(fs.readFileSync(p)).toString('utf8')); return o && o.blocks && o.accounts ? o : null; } catch { return null; } };
S = readState(DATA) || readState(DATA + '.bak');
if (S) console.log('state loaded · height', S.height); else { if (fs.existsSync(DATA)) { try { fs.renameSync(DATA, DATA + '.unreadable-' + Date.now()); } catch {} console.error('state file unreadable: kept aside, starting a new chain'); } S = fresh(); }
const skCache = new Map(); const skOf = (v) => skCache.get(v.addr) || (skCache.set(v.addr, crypto.createPrivateKey(v.sk)), skCache.get(v.addr));
// saves are atomic: write a temp file, keep the previous generation as .bak, then rename into place. One save at a time.
let dirty = false, saving = false; const TMP = DATA + '.tmp', BAK = DATA + '.bak';
const swap = () => { try { if (fs.existsSync(DATA)) fs.renameSync(DATA, BAK); } catch {} fs.renameSync(TMP, DATA); };
const save = () => { if (!dirty || saving) return; dirty = false; saving = true; fs.writeFile(TMP, JSON.stringify(S), (e) => { try { if (e) throw e; swap(); } catch (x) { dirty = true; console.error('save failed', x.message); } saving = false; }); };
setInterval(save, 15000);
// ---------- hybrid blocks: a second signature from a different family ----------
// ML-DSA rests on structured lattices. SLH-DSA (FIPS 205) rests only on hash functions. Each genesis validator holds one key of each kind,
// and a block is accepted only when its lattice signatures and its hash-based signature all verify, so a break of either family alone forges nothing.
// A chain started before this existed gets its hash-based keys here, once.
const HASH_ALG = 'SLH-DSA-SHA2-128s', HASH_SIG_BYTES = 7856, SLH_SPKI = Buffer.from('3030300b0609608648016503040314032100', 'hex');
for (const v of S.validators) if (!v.pub2) { const k = crypto.generateKeyPairSync('slh-dsa-sha2-128s'); v.pub2 = k.publicKey.export({ format: 'der', type: 'spki' }).subarray(SLH_SPKI.length).toString('hex'); v.sk2 = k.privateKey.export({ format: 'pem', type: 'pkcs8' }); dirty = true; }
const sk2Cache = new Map(); const sk2Of = (v) => sk2Cache.get(v.addr) || (sk2Cache.set(v.addr, crypto.createPrivateKey(v.sk2)), sk2Cache.get(v.addr));
const verify2 = (msg, pub2Hex, sigHex) => { try { return crypto.verify(null, Buffer.from(msg), crypto.createPublicKey({ key: Buffer.concat([SLH_SPKI, Buffer.from(pub2Hex, 'hex')]), format: 'der', type: 'spki' }), Buffer.from(sigHex, 'hex')); } catch { return false; } };
// signing runs on the thread pool: an SLH-DSA-128s signature takes about half a second and must not hold up requests
const sign2 = (msg, v) => new Promise((res, rej) => crypto.sign(null, Buffer.from(msg), sk2Of(v), (e, sig) => e ? rej(e) : res(sig.toString('hex'))));
// ---------- hybrid wallets: an account can bind a second, hash-based key ----------
// POST /api/lock binds an SLH-DSA-SHA2-128s key to an account, signed by both keys. The binding is permanent. From then on every
// transfer, swap, launchpad order and vault action from that account must also carry a valid SLH-DSA signature over the same body.
S.locks = S.locks || {};
const lockBody = (from, pub2) => JSON.stringify({ chain: CHAIN_ID, from, kind: 'hybrid-lock', pub2 }, ['chain', 'from', 'kind', 'pub2']);
const lockErr = (from, msg, pub2, sig2) => { const lk = S.locks[from]; if (!lk) return null;
  if (pub2 !== lk) return 'this account is hybrid-locked: it also needs a signature from its SLH-DSA key';
  if (!/^[0-9a-f]{15712}$/.test(sig2 || '') || !verify2(msg, lk, sig2)) return 'invalid SLH-DSA signature'; S.sigsVerified++; return null; };
// a deploy or restart sends SIGTERM: write the state once more, synchronously, before leaving
let leaving = false; for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => { if (leaving) return; leaving = true; try { fs.writeFileSync(TMP, JSON.stringify(S)); swap(); console.log('state saved on', sig, '· height', S.height); } catch (x) { console.error('final save failed', x.message); } process.exit(0); });
// one bad request or a failed timer must never stop the chain: log it and keep producing blocks
process.on('uncaughtException', (e) => { console.error('uncaught', e && e.stack || e); if (e && (e.code === 'EADDRINUSE' || e.code === 'EACCES')) process.exit(1); });
process.on('unhandledRejection', (e) => console.error('unhandled', e && e.stack || e));
const acct = (a) => S.accounts[a] || (S.accounts[a] = { bal: 0, nonce: 0, pub: null, txs: 0 });
let mempool = [];
// settlement to Elysium: batches of blocks sealed here, posted by settle.js when a contract and sequencer key are configured
const settle = require('./settle').createSettlement(S, { batchBlocks: process.env.BATCH_BLOCKS, rpc: process.env.ELYSIUM_RPC || 'https://rpc.elysium.kinetiq.xyz', chainId: process.env.ELYSIUM_CHAIN_ID || 99901,
  explorer: process.env.ELYSIUM_EXPLORER || 'https://elysium.kinetiq.xyz/explorer', contract: process.env.SETTLEMENT_ADDR, key: process.env.SETTLE_KEY, dirty: () => { dirty = true; } });

// ---------- transactions ----------
// tx = { from, to, amount, nonce, fee, pub, sig } ; signed message = canon({from,to,amount,nonce,fee,chain})
const CHAIN_ID = 'shor-l3-1';
function txBody(t) { return canon({ amount: t.amount, chain: CHAIN_ID, fee: t.fee, from: t.from, nonce: t.nonce, to: t.to }); }
function checkTx(t) {
  if (!t || typeof t !== 'object') return 'bad tx';
  if (!/^shor1[0-9a-f]{40}$/.test(t.from || '') || !/^shor1[0-9a-f]{40}$/.test(t.to || '')) return 'bad address';
  if (!(t.amount > 0) || !isFinite(t.amount) || t.amount > 1e12) return 'bad amount';
  if (t.fee !== FEE) return 'fee must be ' + FEE;
  if (!/^[0-9a-f]{2624}$/.test(t.pub || '')) return 'pubkey must be an ML-DSA-44 key (1312 bytes)';
  if (addrOf(t.pub) !== t.from) return 'pubkey does not match from address';
  if (!/^[0-9a-f]{4840}$/.test(t.sig || '')) return 'signature must be ML-DSA-44 (2420 bytes)';
  if (!verify(txBody(t), t.pub, t.sig, 'ML-DSA-44')) return 'invalid ML-DSA signature';
  S.sigsVerified++;
  { const le = lockErr(t.from, txBody(t), t.pub2, t.sig2); if (le) return le; }
  const a = acct(t.from), pend = queued().filter((m) => m.from === t.from);
  if (t.nonce !== a.nonce + pend.length) return 'bad nonce (expected ' + (a.nonce + pend.length) + ')';
  const spent = pend.reduce((s, m) => s + m.amount + m.fee, 0);
  if (a.bal - spent < t.amount + t.fee - 1e-9) return 'insufficient balance';
  return null;
}
const txHash = (t) => sha3(txBody(t) + t.sig);

// ---------- block production: rotating ML-DSA-65 proposer + attestations ----------
// Open validator set: anyone can register an ML-DSA-65 key (staking STAKE tSHOR), run shor-node.js and sign blocks
// from their own machine. Each 4s slot the header is published at /api/pending; online community validators sign it
// within SIGN_WINDOW_MS. A community proposer that fails to sign is skipped (missed++) and a core validator takes the slot.
const STAKE = 500, BLOCK_REWARD = 2, ATT_REWARD = 0.25, SIGN_WINDOW_MS = 2600, ONLINE_MS = 20000, MAX_COMMUNITY = 64;
S.community = S.community || [];
const online = (c) => Date.now() - (c.lastSeen || 0) < ONLINE_MS;
// transfers taken out of the mempool for the block being signed. They still count toward an account's next nonce and its spendable balance,
// otherwise a transfer sent during the signing window reuses a nonce, is accepted, and is then dropped when the block applies.
let pending = null, flight = [];
const queued = () => flight.concat(mempool);
function simulate(txs) { // pick the txs that will apply, without mutating state
  const tmp = {}, get = (k) => tmp[k] || (tmp[k] = { bal: (S.accounts[k] || {}).bal || 0, nonce: (S.accounts[k] || {}).nonce || 0 }), out = [];
  for (const t of txs) { const a = get(t.from), b = get(t.to); if (a.bal < t.amount + t.fee - 1e-9 || t.nonce !== a.nonce) continue; a.bal -= t.amount + t.fee; a.nonce++; b.bal += t.amount; out.push(t); }
  return out;
}
function makeHeader(prop, applied) {
  const prev = S.blocks.length ? S.blocks[S.blocks.length - 1].hash : '0'.repeat(64);
  const txRoot = sha3(applied.map((t) => t.hash || txHash(t)).join('') || 'empty');
  const header = { height: S.height + 1, prev, time: Date.now(), txRoot, proposer: prop.addr, txCount: applied.length };
  return { header, hash: sha3(canon(header)) };
}
let finalizing = false;
function startSlot() {
  if (pending || finalizing) return;
  const set = S.validators.concat(S.community.filter(online));
  const prop = set[S.height % set.length];
  const txs = mempool.splice(0, 200), applied = simulate(txs); flight = txs; const dx = dexPending.splice(0);
  const { header, hash } = makeHeader(prop, applied.concat(dx));
  pending = { header, hash, prop, txs, applied, dx, sigs: new Map(), core: S.validators.includes(prop) };
  setTimeout(finalize, SIGN_WINDOW_MS);
}
async function finalize() {
  const P = pending; if (!P) return; pending = null; finalizing = true;
  try { await finalizeBlock(P); } catch (e) { console.error('finalize failed', e && e.message); mempool = P.txs.concat(mempool); dexPending = P.dx.concat(dexPending); } finally { finalizing = false; flight = []; }
}
async function finalizeBlock(P) {
  let { prop, header, hash } = P, comm = [...P.sigs.values()];
  const propSig = P.core ? null : P.sigs.get(prop.addr);
  if (!P.core && !propSig) { // community proposer offline: skip it, a core validator takes the slot
    prop.missed = (prop.missed || 0) + 1; prop = S.validators[S.height % S.validators.length];
    ({ header, hash } = makeHeader(prop, P.applied.concat(P.dx))); comm = [];
  }
  const sign = (val) => crypto.sign(null, Buffer.from(hash), skOf(val)).toString('hex');
  const pSig = S.validators.includes(prop) ? sign(prop) : propSig.sig;
  const atts = S.validators.filter((x) => x !== prop).map((x) => ({ validator: x.addr, name: x.name, sig: sign(x) }))
    .concat(comm.filter((c) => c.addr !== prop.addr).map((c) => ({ validator: c.addr, name: c.name, sig: c.sig, community: true })));
  const valOf = (addr) => S.validators.find((x) => x.addr === addr) || S.community.find((x) => x.addr === addr);
  // the hash-based signature comes from the block's genesis validator: the proposer itself, or the one whose turn it is when a community node proposes
  const anchor = S.validators.includes(prop) ? prop : S.validators[header.height % S.validators.length];
  const sig2 = await sign2(hash, anchor);
  const ok = verify(hash, prop.pub, pSig, 'ML-DSA-65') && atts.filter((x) => verify(hash, valOf(x.validator).pub, x.sig, 'ML-DSA-65')).length >= 2 && verify2(hash, anchor.pub2, sig2);
  if (!ok) { mempool = P.txs.concat(mempool); dexPending = P.dx.concat(dexPending); return; }
  const applied = [];
  for (const t of P.applied) { const a = acct(t.from), b = acct(t.to); if (a.bal < t.amount + t.fee - 1e-9 || t.nonce !== a.nonce) continue;
    a.bal -= t.amount + t.fee; a.nonce++; a.pub = t.pub; a.txs++; b.bal += t.amount; b.txs++;
    applied.push({ hash: txHash(t), from: t.from, to: t.to, amount: t.amount, fee: t.fee, nonce: t.nonce, kind: t.kind || 'transfer', sigBytes: 2420 }); if (t.to !== t.from) ptTx(t.from); }
  applied.push(...P.dx);
  const fees = applied.reduce((x, t) => x + t.fee, 0);
  acct(prop.addr).bal += fees + BLOCK_REWARD; prop.rewards = (prop.rewards || 0) + fees + BLOCK_REWARD;
  for (const x of atts) { acct(x.validator).bal += ATT_REWARD; const v = valOf(x.validator); v.rewards = (v.rewards || 0) + ATT_REWARD; v.attested = (v.attested || 0) + 1; }
  const block = { ...header, hash, proposerName: prop.name, sig: pSig, attestations: atts, alg: 'ML-DSA-65', sig2, alg2: HASH_ALG, signer2: anchor.addr, signer2Name: anchor.name, hashAlg: 'SHA3-256', fees, reward: BLOCK_REWARD, txList: applied };
  S.sigsVerified += 2 + atts.length;
  for (const t of applied) S.txIndex[t.hash] = block.height;
  S.height = block.height; S.totalTx += applied.length; prop.produced = (prop.produced || 0) + 1;
  S.blocks.push(block); if (S.blocks.length > KEEP_BLOCKS) S.blocks.splice(0, S.blocks.length - KEEP_BLOCKS);
  settle.onBlock(block, S.accounts);
  dirty = true; broadcast(block);
}
// block production starts once settlement has read the contract, so a node that lost its state resumes above the settled height
settle.boot().finally(() => setInterval(startSlot, SLOT_MS));
const regBody = (o) => canon({ chain: CHAIN_ID, kind: o.kind, name: o.name || '', pub: o.pub });
const pubVal = (c) => ({ browser: !!c.browser, name: c.name, addr: c.addr, stake: c.stake, produced: c.produced || 0, attested: c.attested || 0, missed: c.missed || 0, rewards: +(c.rewards || 0).toFixed(3), joined: c.joined, online: online(c), lastSeen: c.lastSeen || 0 });
const coreVal = (v) => ({ name: v.name, addr: v.addr, produced: v.produced, attested: v.attested || 0, rewards: +(v.rewards || 0).toFixed(3), pubBytes: v.pub.length / 2, pub2: v.pub2, alg2: HASH_ALG });

// ---------- live feed (SSE) ----------
const subs = new Set();
function broadcast(b) { const m = 'data: ' + JSON.stringify(slim(b)) + '\n\n'; for (const r of subs) r.write(m); }
const slim = (b) => ({ height: b.height, hash: b.hash, time: b.time, proposerName: b.proposerName, txCount: b.txCount, sigs: 1 + b.attestations.length + (b.sig2 ? 1 : 0), hybrid: !!b.sig2 });

// ---------- testnet points: Season 0 ----------
// users: PT_TX per applied transfer sent (max TX_CAP/day), PT_FAUCET per faucet claim; validators: attestations + proposals - misses;
// bonus: admin grants for confirmed bug reports (ADMIN_KEY env). Points are a public record of testnet participation.
const PT_TX = 2, TX_CAP = 25, PT_FAUCET = 5, PT_ATT = 1, PT_PROP = 4, PT_MISS = 4, ADMIN_KEY = process.env.ADMIN_KEY || '';
S.pts = S.pts || {};
const ptOf = (a) => S.pts[a] || (S.pts[a] = { tx: 0, faucet: 0, bonus: 0, day: '', today: 0, notes: [] });
const today = () => new Date().toISOString().slice(0, 10);
function ptTx(addr) { const p = ptOf(addr), d = today(); if (p.day !== d) { p.day = d; p.today = 0; } if (p.today >= TX_CAP) return; p.today++; p.tx++; }
function pointsOf(addr) { const p = S.pts[addr] || { tx: 0, faucet: 0, bonus: 0 }, v = S.community.find((x) => x.addr === addr);
  const val = v ? Math.max(0, (v.attested || 0) * PT_ATT + (v.produced || 0) * PT_PROP - (v.missed || 0) * PT_MISS) : 0;
  return { addr, name: v ? v.name : null, validator: !!v, txPts: p.tx * PT_TX, faucetPts: p.faucet * PT_FAUCET, validatorPts: val, bonus: p.bonus, total: p.tx * PT_TX + p.faucet * PT_FAUCET + val + p.bonus }; }
function board() { const addrs = new Set(Object.keys(S.pts).concat(S.community.map((c) => c.addr))); return [...addrs].map(pointsOf).filter((x) => x.total > 0).sort((a, b) => b.total - a.total); }

// ---------- quantum exposure scanner (BTC / ETH / SOL, public chain data) ----------
// A wallet is "exposed" once its public key is visible on-chain: always for Solana (address = Ed25519 pubkey) and Bitcoin
// Taproot (bc1p), and for Bitcoin/Ethereum addresses that have ever signed a spend/tx. Shor's algorithm recovers the
// private key from an exposed public key.
// addresses whose coins are known to sit in raw pay-to-pubkey outputs too old to page to (e.g. the genesis coinbase)
const KNOWN_P2PK = new Set(['1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa']);
const SCAN_CACHE = new Map(); let PX = { t: 0, v: {} };
async function prices() { if (Date.now() - PX.t < 60e3) return PX.v;
  try { const r = await (await fetch('https://api.coingecko.com/api/v3/simple/price?ids=bitcoin,ethereum,solana&vs_currencies=usd')).json(); PX = { t: Date.now(), v: { BTC: r.bitcoin.usd, ETH: r.ethereum.usd, SOL: r.solana.usd } }; } catch {}
  return PX.v; }
const rpc = async (url, method, params) => (await (await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) })).json()).result;
function chainOf(a) { if (/^0x[0-9a-fA-F]{40}$/.test(a)) return 'ETH'; if (/^(bc1[02-9ac-hj-np-z]{11,87}|[13][1-9A-HJ-NP-Za-km-z]{25,34})$/.test(a)) return 'BTC'; if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a)) return 'SOL'; return null; }
async function scan(a) {
  const chain = chainOf(a); if (!chain) throw new Error('not a Bitcoin, Ethereum or Solana address');
  const c = SCAN_CACHE.get(a); if (c && Date.now() - c.t < 60e3) return c.v;
  const px = await prices(); let bal = 0, exposed = false, reason = '', scheme = '', txs = null;
  if (chain === 'SOL') { const r = await rpc('https://api.mainnet-beta.solana.com', 'getBalance', [a]); bal = (r && r.value || 0) / 1e9; exposed = true; scheme = 'Ed25519';
    reason = 'A Solana address IS its Ed25519 public key. Every Solana wallet is exposed from the moment it exists.'; }
  if (chain === 'ETH') { const R = 'https://ethereum-rpc.publicnode.com'; const [b, n] = await Promise.all([rpc(R, 'eth_getBalance', [a, 'latest']), rpc(R, 'eth_getTransactionCount', [a, 'latest'])]);
    bal = Number(BigInt(b || '0x0')) / 1e18; txs = Number(BigInt(n || '0x0')); scheme = 'ECDSA secp256k1'; exposed = txs > 0;
    reason = exposed ? 'This wallet has signed ' + txs.toLocaleString() + ' transaction' + (txs === 1 ? '' : 's') + '. Each one published its secp256k1 public key on-chain.' : 'This wallet has never sent a transaction, so its public key is still hidden behind a hash. The first send exposes it.'; }
  if (chain === 'BTC') { const r = await (await fetch('https://mempool.space/api/address/' + a)).json(); const cs = r.chain_stats || {};
    bal = ((cs.funded_txo_sum || 0) - (cs.spent_txo_sum || 0)) / 1e8; txs = cs.tx_count || 0; const tap = /^bc1p/.test(a); scheme = tap ? 'Schnorr secp256k1 (Taproot)' : 'ECDSA secp256k1';
    let p2pk = KNOWN_P2PK.has(a); if (!p2pk && !tap && !(cs.spent_txo_count > 0) && /^1/.test(a)) { try { const tx = await (await fetch('https://mempool.space/api/address/' + a + '/txs')).json(); p2pk = tx.some((t) => t.vout.some((o) => o.scriptpubkey_type === 'p2pk')); } catch {} }
    exposed = tap || p2pk || (cs.spent_txo_count || 0) > 0;
    reason = p2pk ? 'Coins here were paid to a raw public key (P2PK, the format of the earliest Bitcoin blocks, including Satoshi’s). The key is in plain sight on-chain.' : tap ? 'Taproot (bc1p) addresses contain the public key directly. Exposed from the first deposit.' : exposed ? 'This address has spent coins, which publishes its public key on-chain. Any coins still sitting here are exposed.' : 'This address has never spent, so its public key is still hidden behind a hash. The first spend exposes it.'; }
  const usd = px[chain] ? bal * px[chain] : null;
  const v = { address: a, chain, scheme, exposed, reason, balance: bal, usd, txs, price: px[chain] || null, at: Date.now() };
  SCAN_CACHE.set(a, { t: Date.now(), v }); return v;
}

// ---------- the Forge Challenge ----------
// An ML-DSA-65 keypair is generated once; only the public key is kept. The secret key is never written anywhere, so
// nobody (including the SHOR team) can sign for it. Produce a valid signature over the claim message and the
// bounty is yours. Breaking it means breaking ML-DSA.
if (!S.forge) { const k = crypto.generateKeyPairSync('ml-dsa-65');
  S.forge = { pub: Buffer.from(k.publicKey.export({ format: 'jwk' }).pub, 'base64url').toString('hex'), created: Date.now(), attempts: 0, winner: null }; dirty = true; }
const FORGE_TSHOR = 100000, FORGE_SHOR = process.env.FORGE_SHOR || '';
const forgeMsg = (addr) => 'shor-forge-v1:' + addr;
const forgeAddr = addrOf(S.forge.pub);
const lastTry = new Map();

// ---------- QuantumDEX: constant-product AMM (tSHOR / tUSD) ----------
// Every op is signed ML-DSA-44 by the wallet and verified with FIPS 204 before it touches the pool. Ops execute
// immediately (own nonce, "dnonce") and are written into the next block's tx list, so every swap is in the explorer.
const POOL_ADDR = 'shor1' + '0'.repeat(32) + 'de000001', DEX_FEE_BPS = 30, USD_FAUCET = 50;
S.pool = S.pool || { q: 10000000, u: 100000, shares: { [POOL_ADDR]: 1000000 }, total: 1000000, hist: [], swaps: [], vol: [] };
let dexPending = [];
const dexBody = (o) => canon({ amount: o.amount, chain: CHAIN_ID, dnonce: o.dnonce, fee: FEE, from: o.from, kind: o.kind, minOut: o.minOut, side: o.side || '' });
const price = () => S.pool.u / S.pool.q;
const outAmt = (inAmt, rin, rout) => { const x = inAmt * (1 - DEX_FEE_BPS / 1e4); return (x * rout) / (rin + x); };
function dexOp(o) {
  if (!o || !['swap', 'add', 'remove'].includes(o.kind)) return 'bad kind';
  if (!/^shor1[0-9a-f]{40}$/.test(o.from || '')) return 'bad address';
  if (!(o.amount > 0) || !isFinite(o.amount) || o.amount > 1e12) return 'bad amount';
  if (!(o.minOut >= 0) || !isFinite(o.minOut)) return 'bad minOut';
  if (!/^[0-9a-f]{2624}$/.test(o.pub || '') || addrOf(o.pub) !== o.from) return 'pubkey must be the ML-DSA-44 key for from';
  if (!/^[0-9a-f]{4840}$/.test(o.sig || '') || !verify(dexBody(o), o.pub, o.sig, 'ML-DSA-44')) return 'invalid ML-DSA signature';
  S.sigsVerified++;
  { const le = lockErr(o.from, dexBody(o), o.pub2, o.sig2); if (le) return le; }
  const a = acct(o.from); a.usd = a.usd || 0; a.dn = a.dn || 0;
  if (o.dnonce !== a.dn) return 'bad dnonce (expected ' + a.dn + ')';
  const P = S.pool; let rec;
  if (o.kind === 'swap') {
    if (o.side === 'sell') { if (a.bal < o.amount + FEE - 1e-9) return 'insufficient tSHOR'; const out = outAmt(o.amount, P.q, P.u); if (out < o.minOut) return 'slippage: would receive ' + out.toFixed(4) + ' tUSD';
      a.bal -= o.amount + FEE; a.usd += out; P.q += o.amount; P.u -= out; rec = { side: 'sell', inAmt: o.amount, out, inSym: 'tSHOR', outSym: 'tUSD', usd: out }; }
    else if (o.side === 'buy') { if (a.usd < o.amount - 1e-9) return 'insufficient tUSD'; if (a.bal < FEE) return 'need 0.001 tSHOR for the network fee'; const out = outAmt(o.amount, P.u, P.q); if (out < o.minOut) return 'slippage: would receive ' + out.toFixed(4) + ' tSHOR';
      a.usd -= o.amount; a.bal -= FEE; a.bal += out; P.u += o.amount; P.q -= out; rec = { side: 'buy', inAmt: o.amount, out, inSym: 'tUSD', outSym: 'tSHOR', usd: o.amount }; }
    else return 'side must be buy or sell';
    ptTx(o.from);
  } else if (o.kind === 'add') { // amount = tSHOR; matching tUSD at pool ratio; minOut = max tUSD willing to add
    const needU = o.amount * P.u / P.q; if (needU > o.minOut + 1e-9) return 'price moved: needs ' + needU.toFixed(4) + ' tUSD'; if (a.bal < o.amount + FEE - 1e-9 || a.usd < needU - 1e-9) return 'insufficient balance';
    const sh = o.amount / P.q * P.total; a.bal -= o.amount + FEE; a.usd -= needU; P.q += o.amount; P.u += needU; P.total += sh; P.shares[o.from] = (P.shares[o.from] || 0) + sh;
    rec = { side: 'add', inAmt: o.amount, out: needU, inSym: 'tSHOR', outSym: 'tUSD', usd: needU * 2 };
  } else { // remove: amount = shares
    const have = P.shares[o.from] || 0; if (o.amount > have + 1e-9) return 'not enough LP shares'; if (a.bal < FEE) return 'need 0.001 tSHOR for the network fee';
    const fr = o.amount / P.total, dq = P.q * fr, du = P.u * fr; P.q -= dq; P.u -= du; P.total -= o.amount; P.shares[o.from] = have - o.amount; a.bal += dq - FEE; a.usd += du;
    rec = { side: 'remove', inAmt: dq, out: du, inSym: 'tSHOR', outSym: 'tUSD', usd: du * 2 };
  }
  a.dn++; const hash = sha3(dexBody(o) + o.sig), now = Date.now();
  const row = { hash, from: o.from, ...rec, price: price(), at: now };
  P.swaps.unshift(row); if (P.swaps.length > 60) P.swaps.length = 60;
  P.hist.push([now, price()]); if (P.hist.length > 600) P.hist.splice(0, P.hist.length - 600);
  P.vol.push([now, rec.usd]); P.vol = P.vol.filter((v) => now - v[0] < 864e5);
  dexPending.push({ hash, from: o.from, to: POOL_ADDR, amount: rec.inAmt, fee: FEE, nonce: o.dnonce, kind: o.kind === 'swap' ? 'swap-' + rec.side : o.kind + '-liquidity', detail: rec.inAmt.toFixed(4) + ' ' + rec.inSym + ' → ' + rec.out.toFixed(4) + ' ' + rec.outSym, sigBytes: 2420 });
  dirty = true; return { ok: true, hash, ...row };
}
const dexState = () => { const P = S.pool, day = P.hist.filter((h) => Date.now() - h[0] < 864e5); return { pair: 'tSHOR/tUSD', pool: POOL_ADDR, reserves: { tSHOR: P.q, tUSD: P.u }, price: price(), tvl: P.u * 2, lpShares: P.total, feeBps: DEX_FEE_BPS,
  volume24h: P.vol.reduce((x, v) => x + v[1], 0), change24h: day.length ? price() / day[0][1] - 1 : 0, swaps: P.swaps.slice(0, 25), hist: P.hist.slice(-300) }; };

// ---------- the Lifeboat: Solana → SHOR migration registry ----------
// A Solana wallet is an Ed25519 public key, exposed from birth. Boarding binds it to a post-quantum shor1 address:
// the SAME message is signed by the Solana key (Ed25519, via Phantom) and the SHOR key (ML-DSA-44). Both are
// verified here, the binding is written into the next block, and the wallet's real $SHOR balance (Solana mainnet)
// sets its tier and boarding grant.
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58dec(s) { let n = 0n; for (const c of s) { const i = B58.indexOf(c); if (i < 0) throw new Error('bad base58'); n = n * 58n + BigInt(i); }
  let h = n.toString(16); if (h.length % 2) h = '0' + h; const lead = s.match(/^1*/)[0].length; return Buffer.concat([Buffer.alloc(lead), n ? Buffer.from(h, 'hex') : Buffer.alloc(0)]); }
const edVerify = (msg, solAddr, sigHex) => { try { const raw = b58dec(solAddr); if (raw.length !== 32) return false;
  const key = crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]), format: 'der', type: 'spki' });
  return crypto.verify(null, Buffer.from(msg), key, Buffer.from(sigHex, 'hex')); } catch { return false; } };
const boardMsg = (sol, shor) => 'SHOR Lifeboat v1\nI am moving off Ed25519.\nSolana: ' + sol + '\nSHOR: ' + shor + '\nchain: ' + CHAIN_ID;
const TIERS = [['Admiral', 10e6, 25000, 500], ['Captain', 1e6, 10000, 250], ['Crew', 1e5, 5000, 100], ['Passenger', 0, 1000, 25]];
const tierOf = (q) => TIERS.find((t) => q >= t[1]);
S.boats = S.boats || [];
async function shorHeld(sol) { const r = await rpc('https://api.mainnet-beta.solana.com', 'getTokenAccountsByOwner', [sol, { mint: SHOR_MINT }, { encoding: 'jsonParsed' }]);
  if (!r) throw new Error('Solana RPC unavailable, try again'); return (r.value || []).reduce((s, a) => s + (+a.account.data.parsed.info.tokenAmount.uiAmount || 0), 0); }
async function boardBoat(o) {
  if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(o.sol || '')) return 'bad Solana address';
  if (!/^shor1[0-9a-f]{40}$/.test(o.shor || '')) return 'bad shor1 address';
  if (S.boats.some((b) => b.sol === o.sol)) return 'this Solana wallet already boarded';
  if (S.boats.some((b) => b.shor === o.shor)) return 'this SHOR address already holds a seat';
  const msg = boardMsg(o.sol, o.shor);
  if (!/^[0-9a-f]{128}$/.test(o.solSig || '') || !edVerify(msg, o.sol, o.solSig)) return 'invalid Ed25519 signature from the Solana wallet';
  if (!/^[0-9a-f]{2624}$/.test(o.pub || '') || addrOf(o.pub) !== o.shor) return 'pubkey must be the ML-DSA-44 key for the shor1 address';
  if (!/^[0-9a-f]{4840}$/.test(o.sig || '') || !verify(msg, o.pub, o.sig, 'ML-DSA-44')) return 'invalid ML-DSA-44 signature';
  S.sigsVerified += 2;
  const held = await shorHeld(o.sol), [tier, , grant, pts] = tierOf(held);
  const hash = sha3(msg + o.solSig + o.sig), seat = S.boats.length + 1;
  const b = { seat, sol: o.sol, shor: o.shor, held, tier, grant, pts, hash, at: Date.now() };
  S.boats.push(b); acct(o.shor).bal += grant; acct(o.shor).pub = acct(o.shor).pub || o.pub; const pp = ptOf(o.shor); pp.bonus += pts; pp.notes.push({ points: pts, note: 'Lifeboat seat #' + seat + ' (' + tier + ')', at: Date.now() });
  dexPending.push({ hash, from: o.shor, to: 'shor1' + '0'.repeat(32) + '1feb0a7e', amount: grant, fee: 0, nonce: seat, kind: 'lifeboat-board', detail: 'Ed25519 ' + o.sol.slice(0, 6) + '…' + o.sol.slice(-4) + ' → ML-DSA ' + tier, sigBytes: 64 + 2420 });
  dirty = true; return { ok: true, ...b };
}
const boatState = () => { const by = {}; for (const t of TIERS) by[t[0]] = 0; let held = 0; for (const b of S.boats) { by[b.tier]++; held += b.held; }
  return { seats: S.boats.length, shorMigrated: held, tiers: TIERS.map(([name, min, grant, pts]) => ({ name, min, grant, pts, count: by[name] })), manifest: S.boats.slice(-50).reverse(), mint: SHOR_MINT }; };

// ---------- post-quantum multisig vaults (k-of-n ML-DSA-44) ----------
// A vault address is derived from its config (sha3 of signers + threshold + salt), so no key can ever spend it directly.
// Anyone can deposit with a normal transfer. Withdrawals need a proposal plus approvals from `threshold` distinct signers,
// each an ML-DSA-44 signature over the exact (vault, pid, to, amount). The execution lands in the next block.
S.vaults = S.vaults || {};
const vCreateBody = (o) => canon({ chain: CHAIN_ID, kind: 'vault-create', name: o.name, salt: o.salt, signers: o.signers, threshold: o.threshold });
const vPropBody = (o) => canon({ amount: o.amount, chain: CHAIN_ID, kind: 'vault-propose', memo: o.memo || '', pid: o.pid, to: o.to, vault: o.vault });
const vApproveBody = (v, p) => canon({ amount: p.amount, chain: CHAIN_ID, kind: 'vault-approve', pid: p.id, to: p.to, vault: v.addr });
const ADDR_RE = /^shor1[0-9a-f]{40}$/;
function pqAuth(o, msg) { if (!ADDR_RE.test(o.from || '')) return 'bad signer address';
  if (!/^[0-9a-f]{2624}$/.test(o.pub || '') || addrOf(o.pub) !== o.from) return 'pubkey must be the ML-DSA-44 key for from';
  if (!/^[0-9a-f]{4840}$/.test(o.sig || '') || !verify(msg, o.pub, o.sig, 'ML-DSA-44')) return 'invalid ML-DSA-44 signature'; S.sigsVerified++; return lockErr(o.from, msg, o.pub2, o.sig2); }
const vaultView = (v) => ({ ...v, balance: (S.accounts[v.addr] || {}).bal || 0 });
function vaultOp(kind, o) {
  if (kind === 'create') {
    if (!/^[A-Za-z0-9 ._'-]{2,32}$/.test(o.name || '')) return 'name: 2-32 characters';
    if (!Array.isArray(o.signers) || o.signers.length < 2 || o.signers.length > 7 || !o.signers.every((s) => ADDR_RE.test(s))) return '2 to 7 shor1 signer addresses';
    o.signers = [...new Set(o.signers)].sort(); if (o.signers.length < 2) return 'signers must be distinct';
    if (!Number.isInteger(o.threshold) || o.threshold < 1 || o.threshold > o.signers.length) return 'threshold must be 1..' + o.signers.length;
    if (!/^[0-9a-f]{16}$/.test(o.salt || '')) return 'bad salt';
    if (!o.signers.includes(o.from)) return 'creator must be one of the signers';
    const e = pqAuth(o, vCreateBody(o)); if (e) return e;
    const addr = 'shor1' + sha3(vCreateBody(o)).slice(0, 40); if (S.vaults[addr]) return 'vault exists';
    const v = S.vaults[addr] = { addr, name: o.name, signers: o.signers, threshold: o.threshold, creator: o.from, created: Date.now(), proposals: [], executed: 0 };
    dexPending.push({ hash: sha3(vCreateBody(o) + o.sig), from: o.from, to: addr, amount: 0, fee: 0, nonce: 0, kind: 'vault-create', detail: o.threshold + '-of-' + o.signers.length + ' ML-DSA vault "' + o.name + '"', sigBytes: 2420 });
    dirty = true; return { ok: true, vault: vaultView(v) };
  }
  const v = S.vaults[o.vault]; if (!v) return 'unknown vault'; if (!v.signers.includes(o.from)) return 'not a signer of this vault';
  if (kind === 'propose') {
    if (!ADDR_RE.test(o.to || '')) return 'bad recipient'; if (!(o.amount > 0) || !isFinite(o.amount)) return 'bad amount';
    if (o.pid !== v.proposals.length) return 'bad pid (expected ' + v.proposals.length + ')'; o.memo = String(o.memo || '').slice(0, 80);
    const e = pqAuth(o, vPropBody(o)); if (e) return e;
    const p = { id: o.pid, to: o.to, amount: o.amount, memo: o.memo, by: o.from, at: Date.now(), approvals: [], status: 'open' }; v.proposals.push(p);
    o.pid = p.id; return approve(v, p, o, true);
  }
  if (kind === 'approve') { const p = v.proposals[o.pid]; if (!p) return 'unknown proposal'; if (p.status !== 'open') return 'proposal is ' + p.status;
    if (p.approvals.some((a) => a.by === o.from)) return 'already approved'; const e = pqAuth(o, vApproveBody(v, p)); if (e) return e; return approve(v, p, o, false); }
  return 'bad op';
}
function approve(v, p, o, viaPropose) {
  if (viaPropose) { // proposer's approval is a second signature over the approve body
    if (!/^[0-9a-f]{4840}$/.test(o.asig || '') || !verify(vApproveBody(v, p), o.pub, o.asig, 'ML-DSA-44')) { v.proposals.pop(); return 'invalid approval signature'; } S.sigsVerified++;
    { const le = lockErr(o.from, vApproveBody(v, p), o.pub2, o.asig2); if (le) { v.proposals.pop(); return le; } } }
  const a = acct(v.addr), last = p.approvals.length + 1 >= v.threshold;
  if (last && a.bal < p.amount + FEE - 1e-9) { if (viaPropose) v.proposals.pop(); return 'vault balance too low: has ' + a.bal + ' tSHOR, needs ' + (p.amount + FEE); }
  p.approvals.push({ by: o.from, at: Date.now(), sig: (viaPropose ? o.asig : o.sig).slice(0, 32) + '…' });
  if (last) {
    a.bal -= p.amount + FEE; acct(p.to).bal += p.amount; p.status = 'executed'; p.execAt = Date.now(); v.executed++;
    p.hash = sha3(vApproveBody(v, p) + p.approvals.map((x) => x.by).join(''));
    dexPending.push({ hash: p.hash, from: v.addr, to: p.to, amount: p.amount, fee: FEE, nonce: p.id, kind: 'vault-execute', detail: p.approvals.length + '-of-' + v.signers.length + ' ML-DSA approvals' + (p.memo ? ' · ' + p.memo : ''), sigBytes: 2420 * p.approvals.length }); }
  dirty = true; return { ok: true, proposal: p, vault: vaultView(v) };
}

// ---------- http ----------
// ---------- launchpad (server/launchpad.js) ----------
const lpRoute = require('./launchpad')({ S, acct, sha3, canon, CHAIN_ID, pqAuth, pushTx: (t) => dexPending.push(t), ptTx, save: () => { dirty = true; } });

// ---------- public JSON-RPC 2.0 (POST /rpc, CORS open, batches allowed) ----------
let rpcCalls = 0; const RPC_HITS = new Map();
const RPC = {
  shor_chainId: () => CHAIN_ID,
  shor_blockNumber: () => S.height,
  shor_getBlock: ([k, full]) => { const b = S.blocks.find((x) => String(x.height) === String(k) || x.hash === k) || (k === 'latest' && S.blocks[S.blocks.length - 1]); if (!b) return null;
    return full ? b : { ...slim(b), prev: b.prev, txRoot: b.txRoot, proposer: b.proposer, alg: b.alg, alg2: b.alg2 || null, signer2: b.signer2 || null, txs: b.txList.map((t) => t.hash) }; },
  shor_getBalance: ([a]) => { const ac = S.accounts[a] || {}; return { address: a, tSHOR: ac.bal || 0, tUSD: ac.usd || 0 }; },
  shor_getAccount: ([a]) => { const ac = S.accounts[a] || { bal: 0, nonce: 0, txs: 0 }, pend = queued().filter((m) => m.from === a).length; return { address: a, balance: ac.bal, nonce: ac.nonce + pend, txs: ac.txs, pubKnown: !!ac.pub, vault: !!S.vaults[a] }; },
  shor_getTransaction: ([h]) => { const b = S.blocks.find((x) => x.height === S.txIndex[h]); const t = b && b.txList.find((x) => x.hash === h); return t ? { ...t, block: b.height, blockHash: b.hash, time: b.time } : null; },
  shor_sendTransaction: ([t]) => { t = { ...t, fee: FEE }; const err = checkTx(t); if (err) throw { code: -32000, message: err }; mempool.push(t); return { hash: txHash(t), verified: 'ML-DSA-44' }; },
  shor_requestFaucet: ([a]) => { if (!ADDR_RE.test(a || '')) throw { code: -32602, message: 'bad address' }; const last = S.faucet[a] || 0;
    if (Date.now() - last < FAUCET_COOLDOWN) throw { code: -32001, message: 'faucet cooldown: ' + Math.ceil((FAUCET_COOLDOWN - (Date.now() - last)) / 60000) + ' min' };
    S.faucet[a] = Date.now(); acct(a).bal += FAUCET_AMT; acct(a).usd = (acct(a).usd || 0) + USD_FAUCET; ptOf(a).faucet++; dirty = true; return { tSHOR: FAUCET_AMT, tUSD: USD_FAUCET }; },
  shor_estimateFee: () => ({ fee: FEE, unit: 'tSHOR', sigBytes: 2420 }),
  shor_verify: ([msg, pub, sig, alg]) => { alg = alg || 'ML-DSA-44'; if (alg === HASH_ALG) return { valid: /^[0-9a-f]{64}$/.test(pub || '') && verify2(String(msg), pub, String(sig || '')), alg }; if (!['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'].includes(alg)) throw { code: -32602, message: 'alg must be ML-DSA-44/65/87 or ' + HASH_ALG }; return { valid: verify(String(msg), pub, sig, alg), alg }; },
  shor_getValidators: () => ({ core: S.validators.map(coreVal), community: S.community.map(pubVal) }),
  shor_getPending: () => (pending ? { height: pending.header.height, hash: pending.hash, proposer: pending.prop.addr, header: pending.header } : null),
  shor_getPool: () => { const d = dexState(); delete d.hist; return d; },
  shor_getVault: ([a]) => (S.vaults[a] ? vaultView(S.vaults[a]) : null),
  shor_getSettlement: () => settle.view(30),
  shor_getBatch: ([i]) => settle.batch(i),
  shor_algorithms: () => ({ blocks: 'ML-DSA-65', blocksHashBased: HASH_ALG, hybridBlocks: true, tx: 'ML-DSA-44', hash: 'SHA3-256', address: 'shor1 + sha3_256(pubkey)[0..20]', standard: 'NIST FIPS 204 + FIPS 205', layer: 3, settlesTo: 'Elysium (chain 99901)' }),
};
function rpcOne(m) {
  if (!m || m.jsonrpc !== '2.0' || typeof m.method !== 'string') return { jsonrpc: '2.0', id: m && m.id != null ? m.id : null, error: { code: -32600, message: 'invalid request' } };
  const f = RPC[m.method]; if (!f) return { jsonrpc: '2.0', id: m.id ?? null, error: { code: -32601, message: 'method not found: ' + m.method } };
  try { rpcCalls++; return { jsonrpc: '2.0', id: m.id ?? null, result: f(Array.isArray(m.params) ? m.params : m.params != null ? [m.params] : []) }; }
  catch (e) { return { jsonrpc: '2.0', id: m.id ?? null, error: e && e.code ? e : { code: -32603, message: String((e && e.message) || e) } }; }
}
const send = (res, code, obj) => { res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store' }); res.end(JSON.stringify(obj)); };
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.svg': 'image/svg+xml', '.ico': 'image/png', '.mp4': 'video/mp4', '.pdf': 'application/pdf' };
const body = (req, max = 2e5) => new Promise((ok) => { let d = ''; req.on('data', (c) => { d += c; if (d.length > max) req.destroy(); }); req.on('end', () => { try { ok(JSON.parse(d || '{}')); } catch { ok({}); } }); });
function stats() {
  const last = S.blocks.slice(-30); const span = last.length > 1 ? (last[last.length - 1].time - last[0].time) / 1000 : 1;
  return { chain: CHAIN_ID, height: S.height, totalTx: S.totalTx, accounts: Object.keys(S.accounts).length, sigsVerified: S.sigsVerified, mempool: mempool.length, hybridWallets: Object.keys(S.locks).length,
    tps: +(last.reduce((s, b) => s + b.txCount, 0) / span).toFixed(2), slotMs: SLOT_MS, validators: S.validators.map(coreVal), community: S.community.map(pubVal), economics: { stake: STAKE, blockReward: BLOCK_REWARD, attestReward: ATT_REWARD, fee: FEE, signWindowMs: SIGN_WINDOW_MS },
    layer: 3, settlesTo: 'Elysium', settlement: (({ contract, deployed, posting, sealed, posted, settledHeight, batchBlocks, open, lastPostedAt, l2 }) => ({ contract, deployed, posting, sealed, posted, settledHeight, batchBlocks, open, lastPostedAt, l2ChainId: l2.chainId }))(settle.view(0)),
    alg: { blocks: 'ML-DSA-65', blocksHashBased: HASH_ALG, tx: 'ML-DSA-44', hash: 'SHA3-256' }, sizes: { ed25519Sig: 64, mldsa44Sig: 2420, mldsa65Sig: 3309, mldsa44Pub: 1312, slhdsa128sSig: HASH_SIG_BYTES, slhdsa128sPub: 32 }, mint: SHOR_MINT };
}
http.createServer(async (req, res) => {
  if (req.url.startsWith('/scan/')) { req.url = '/scan'; }
  let u; try { u = new URL(req.url, 'http://x'); } catch { res.writeHead(400); return res.end('bad request'); }
  const p = u.pathname;
  try {
    if (p === '/api/stats') return send(res, 200, stats());
    if (p === '/api/settlement') return send(res, 200, settle.view(Math.min(100, +u.searchParams.get('n') || 30)));
    if (p.startsWith('/api/settlement/batch/')) { const b = settle.batch(p.slice(22)); return b ? send(res, 200, b) : send(res, 404, { error: 'no such batch' }); }
    if (p === '/api/blocks') { const n = Math.min(50, +u.searchParams.get('n') || 20); return send(res, 200, S.blocks.slice(-n).reverse().map(slim)); }
    if (p.startsWith('/api/block/')) { const k = p.slice(11); const b = S.blocks.find((x) => String(x.height) === k || x.hash === k); return b ? send(res, 200, b) : send(res, 404, { error: 'not found' }); }
    if (p.startsWith('/api/tx/') && req.method === 'GET') { const h = p.slice(8), b = S.blocks.find((x) => x.height === S.txIndex[h]); const t = b && b.txList.find((x) => x.hash === h);
      return t ? send(res, 200, { ...t, block: b.height, blockHash: b.hash, time: b.time }) : send(res, 404, { error: 'not found' }); }
    if (p.startsWith('/api/account/')) { const a = p.slice(13); const ac = S.accounts[a] || { bal: 0, nonce: 0, txs: 0 }; const pend = queued().filter((m) => m.from === a).length;
      const recent = []; for (let i = S.blocks.length - 1; i >= 0 && recent.length < 25; i--) for (const t of S.blocks[i].txList || []) if (t.from === a || t.to === a) recent.push({ ...t, block: S.blocks[i].height, time: S.blocks[i].time });
      return send(res, 200, { address: a, balance: ac.bal, nonce: ac.nonce + pend, pubKnown: !!ac.pub, txs: ac.txs, hybrid: S.locks[a] || null, recent }); }
    if (p === '/api/lock' && req.method === 'POST') { const o = await body(req);
      if (!/^shor1[0-9a-f]{40}$/.test(o.from || '') || !/^[0-9a-f]{2624}$/.test(o.pub || '') || addrOf(o.pub) !== o.from) return send(res, 400, { error: 'pubkey must be the ML-DSA-44 key for from' });
      if (!/^[0-9a-f]{64}$/.test(o.pub2 || '')) return send(res, 400, { error: 'hybrid key must be an SLH-DSA-SHA2-128s public key (32 bytes)' });
      if (S.locks[o.from]) return send(res, 400, { error: 'this account is already hybrid-locked' });
      const msg = lockBody(o.from, o.pub2);
      if (!/^[0-9a-f]{4840}$/.test(o.sig || '') || !verify(msg, o.pub, o.sig, 'ML-DSA-44')) return send(res, 400, { error: 'invalid ML-DSA signature' });
      if (!/^[0-9a-f]{15712}$/.test(o.sig2 || '') || !verify2(msg, o.pub2, o.sig2)) return send(res, 400, { error: 'invalid SLH-DSA signature' });
      S.sigsVerified += 2; S.locks[o.from] = o.pub2; dirty = true; return send(res, 200, { ok: true, address: o.from, hybrid: o.pub2, alg: HASH_ALG }); }
    if (p === '/api/faucet' && req.method === 'POST') { const { address } = await body(req);
      if (!/^shor1[0-9a-f]{40}$/.test(address || '')) return send(res, 400, { error: 'bad address' });
      const last = S.faucet[address] || 0; if (Date.now() - last < FAUCET_COOLDOWN) return send(res, 429, { error: 'faucet cooldown', retryIn: Math.ceil((FAUCET_COOLDOWN - (Date.now() - last)) / 60000) + ' min' });
      S.faucet[address] = Date.now(); acct(address).bal += FAUCET_AMT; ptOf(address).faucet++; acct(address).usd = (acct(address).usd || 0) + USD_FAUCET; dirty = true; return send(res, 200, { ok: true, amount: FAUCET_AMT, tUSD: USD_FAUCET }); }
    if (p === '/api/tx' && req.method === 'POST') { const t = await body(req); t.fee = FEE; const err = checkTx(t); if (err) return send(res, 400, { error: err });
      mempool.push(t); return send(res, 200, { ok: true, hash: txHash(t), verified: 'ML-DSA-44' }); }
    if (p === '/api/pending') return send(res, 200, pending ? { chain: CHAIN_ID, height: pending.header.height, hash: pending.hash, proposer: pending.prop.addr, proposerName: pending.prop.name, header: pending.header } : { height: null });
    if (p === '/api/validators/keys') return send(res, 200, { lattice: 'ML-DSA-65', hashBased: HASH_ALG, validators: S.validators.map((v) => ({ name: v.name, addr: v.addr, pub: v.pub, pub2: v.pub2 })) });
    if (p === '/api/validators') return send(res, 200, { core: S.validators.map(coreVal), community: S.community.map(pubVal), economics: { stake: STAKE, blockReward: BLOCK_REWARD, attestReward: ATT_REWARD, fee: FEE } });
    if (p === '/api/attest' && req.method === 'POST') { const { addr, hash, sig } = await body(req); const c = S.community.find((x) => x.addr === addr);
      if (!c) return send(res, 404, { error: 'unknown validator' }); if (!pending || pending.hash !== hash) return send(res, 409, { error: 'slot closed' });
      if (!/^[0-9a-f]{6618}$/.test(sig || '') || !verify(hash, c.pub, sig, 'ML-DSA-65')) return send(res, 400, { error: 'invalid ML-DSA-65 signature' });
      c.lastSeen = Date.now(); pending.sigs.set(addr, { addr, name: c.name, sig }); S.sigsVerified++; return send(res, 200, { ok: true, height: pending.header.height, proposer: pending.prop.addr === addr }); }
    if (p === '/api/validator/register' && req.method === 'POST') { const o = await body(req); o.kind = 'register-validator';
      if (!/^[0-9a-f]{3904}$/.test(o.pub || '')) return send(res, 400, { error: 'pub must be an ML-DSA-65 key (1952 bytes)' });
      if (!/^[A-Za-z0-9 ._-]{2,24}$/.test(o.name || '')) return send(res, 400, { error: 'name: 2-24 letters, digits, space . _ -' });
      if (!verify(regBody(o), o.pub, o.sig || '', 'ML-DSA-65')) return send(res, 400, { error: 'invalid ML-DSA-65 signature' });
      const addr = addrOf(o.pub); if (S.community.find((x) => x.addr === addr)) return send(res, 200, { ok: true, addr, already: true });
      if (S.community.length >= MAX_COMMUNITY) return send(res, 403, { error: 'validator set full' });
      if (S.validators.concat(S.community).some((x) => x.name.toLowerCase() === o.name.toLowerCase())) return send(res, 400, { error: 'name taken' });
      const ac = acct(addr); if (ac.bal < STAKE) return send(res, 400, { error: 'need ' + STAKE + ' tSHOR at ' + addr + ' to stake (balance ' + ac.bal + ')' });
      ac.bal -= STAKE; S.community.push({ name: o.name, pub: o.pub, addr, stake: STAKE, browser: !!o.browser, joined: Date.now(), lastSeen: Date.now(), produced: 0, attested: 0, missed: 0, rewards: 0 }); dirty = true;
      return send(res, 200, { ok: true, addr, stake: STAKE }); }
    if (p === '/api/validator/exit' && req.method === 'POST') { const o = await body(req); o.kind = 'exit-validator'; const i = S.community.findIndex((x) => x.pub === o.pub);
      if (i < 0) return send(res, 404, { error: 'unknown validator' }); if (!verify(regBody(o), o.pub, o.sig || '', 'ML-DSA-65')) return send(res, 400, { error: 'invalid ML-DSA-65 signature' });
      const c = S.community[i]; acct(c.addr).bal += c.stake; S.community.splice(i, 1); dirty = true; return send(res, 200, { ok: true, returned: c.stake }); }
    if (p === '/api/points') { const b = board(); return send(res, 200, { season: 'Season 0', rules: { tx: PT_TX, txCapPerDay: TX_CAP, faucet: PT_FAUCET, attest: PT_ATT, propose: PT_PROP, miss: -PT_MISS }, participants: b.length, top: b.slice(0, 100).map((x, i) => ({ rank: i + 1, ...x })) }); }
    if (p.startsWith('/api/points/') && req.method === 'GET') { const a = p.slice(12); const b = board(); const i = b.findIndex((x) => x.addr === a); return send(res, 200, { rank: i < 0 ? null : i + 1, of: b.length, ...pointsOf(a) }); }
    if (p === '/api/points/grant' && req.method === 'POST') { if (!ADMIN_KEY || req.headers['x-admin-key'] !== ADMIN_KEY) return send(res, 403, { error: 'forbidden' });
      const { address, points, note } = await body(req); if (!/^shor1[0-9a-f]{40}$/.test(address || '') || !Number.isFinite(points)) return send(res, 400, { error: 'address + points' });
      const pp = ptOf(address); pp.bonus += points; pp.notes.push({ points, note: String(note || '').slice(0, 140), at: Date.now() }); dirty = true; return send(res, 200, { ok: true, bonus: pp.bonus }); }
    if (p === '/api/scan') { const a = (u.searchParams.get('a') || '').trim(); try { return send(res, 200, await scan(a)); } catch (e) { return send(res, 400, { error: String(e.message || e) }); } }
    if (p === '/api/forge' && req.method === 'GET') return send(res, 200, { alg: 'ML-DSA-65', pub: S.forge.pub, pubBytes: S.forge.pub.length / 2, address: forgeAddr, created: S.forge.created, attempts: S.forge.attempts, winner: S.forge.winner, bounty: { tshor: FORGE_TSHOR, shor: FORGE_SHOR }, message: 'shor-forge-v1:<your shor1 address>' });
    if (p === '/api/forge' && req.method === 'POST') { const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress; if (Date.now() - (lastTry.get(ip) || 0) < 1000) return send(res, 429, { error: 'one attempt per second' }); lastTry.set(ip, Date.now());
      const { address, sig } = await body(req); if (!/^shor1[0-9a-f]{40}$/.test(address || '')) return send(res, 400, { error: 'address must be your shor1 address' });
      if (S.forge.winner) return send(res, 409, { error: 'already won', winner: S.forge.winner });
      S.forge.attempts++; dirty = true; const ok = /^[0-9a-f]+$/.test(sig || '') && verify(forgeMsg(address), S.forge.pub, sig, 'ML-DSA-65');
      if (!ok) return send(res, 200, { ok: false, attempts: S.forge.attempts, result: 'invalid signature. ML-DSA holds.' });
      S.forge.winner = { address, at: Date.now(), sig }; acct(address).bal += FORGE_TSHOR; return send(res, 200, { ok: true, result: 'VALID FORGERY', winner: S.forge.winner }); }
    if (p === '/api/dex' && req.method === 'GET') return send(res, 200, dexState());
    if (p.startsWith('/api/dex/account/')) { const a = p.slice(17), ac = S.accounts[a] || {}; return send(res, 200, { address: a, tSHOR: ac.bal || 0, tUSD: ac.usd || 0, dnonce: ac.dn || 0, lpShares: S.pool.shares[a] || 0, lpTotal: S.pool.total }); }
    if (p === '/api/dex' && req.method === 'POST') { const r = dexOp(await body(req)); return typeof r === 'string' ? send(res, 400, { error: r }) : send(res, 200, r); }
    if (p === '/api/lifeboat' && req.method === 'GET') return send(res, 200, boatState());
    if (p === '/api/lifeboat/quote') { const sol = u.searchParams.get('sol') || ''; if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(sol)) return send(res, 400, { error: 'bad Solana address' });
      try { const held = await shorHeld(sol), t = tierOf(held), seat = S.boats.find((b) => b.sol === sol); return send(res, 200, { sol, held, tier: t[0], grant: t[2], pts: t[3], seat: seat || null }); } catch (e) { return send(res, 502, { error: String(e.message || e) }); } }
    if (p === '/api/lifeboat/msg') return send(res, 200, { message: boardMsg(u.searchParams.get('sol') || '', u.searchParams.get('shor') || '') });
    if (p.startsWith('/api/lifeboat/seat/')) { const k = decodeURIComponent(p.slice(19)); const b = S.boats.find((x) => x.sol === k || x.shor === k); return b ? send(res, 200, b) : send(res, 404, { error: 'no seat' }); }
    if (p === '/api/lifeboat' && req.method === 'POST') { try { const r = await boardBoat(await body(req)); return typeof r === 'string' ? send(res, 400, { error: r }) : send(res, 200, r); } catch (e) { return send(res, 502, { error: String(e.message || e) }); } }
    if (await lpRoute(p, req, res, u, (c, o) => send(res, c, o), () => body(req, 600000))) return;
    if (p === '/api/vaults') { const m = u.searchParams.get('member'); const all = Object.values(S.vaults); const list = (m ? all.filter((v) => v.signers.includes(m)) : all).sort((a, b) => b.created - a.created).slice(0, 50).map(vaultView);
      return send(res, 200, { count: all.length, held: all.reduce((s, v) => s + ((S.accounts[v.addr] || {}).bal || 0), 0), executed: all.reduce((s, v) => s + v.executed, 0), vaults: list }); }
    if (p.startsWith('/api/vault/') && req.method === 'GET') { const v = S.vaults[p.slice(11)]; return v ? send(res, 200, vaultView(v)) : send(res, 404, { error: 'unknown vault' }); }
    if (/^\/api\/vault\/(create|propose|approve)$/.test(p) && req.method === 'POST') { const r = vaultOp(p.slice(11), await body(req)); return typeof r === 'string' ? send(res, 400, { error: r }) : send(res, 200, r); }
    if (p === '/rpc' && (req.method === 'POST' || req.method === 'OPTIONS')) { const H = { 'content-type': 'application/json', 'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type', 'access-control-allow-methods': 'POST, OPTIONS', 'cache-control': 'no-store' };
      if (req.method === 'OPTIONS') { res.writeHead(204, H); return res.end(); }
      const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress, sec = Math.floor(Date.now() / 1000), h = RPC_HITS.get(ip); if (h && h[0] === sec && h[1] >= 40) { res.writeHead(429, H); return res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32005, message: 'rate limit: 40 req/s' } })); }
      RPC_HITS.set(ip, h && h[0] === sec ? [sec, h[1] + 1] : [sec, 1]); if (RPC_HITS.size > 5000) RPC_HITS.clear();
      const m = await body(req); const out = Array.isArray(m) ? m.slice(0, 50).map(rpcOne) : rpcOne(m); res.writeHead(200, H); return res.end(JSON.stringify(out)); }
    if (p === '/api/rpcstats') return send(res, 200, { calls: rpcCalls, methods: Object.keys(RPC) });
    if (p === '/api/live') { res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive' }); res.write(': hi\n\n'); subs.add(res); req.on('close', () => subs.delete(res)); return; }
    // static
    const routes = { '/': 'index.html', '/settlement': 'settlement.html', '/explorer': 'explorer.html', '/wallet': 'wallet.html', '/docs': 'docs.html', '/validators': 'validators.html', '/points': 'points.html', '/scan': 'scan.html', '/forge': 'forge.html', '/dex': 'dex.html', '/vault': 'vault.html', '/node': 'node.html', '/rpc': 'rpc.html', '/launchpad': 'launchpad.html' };
    let f = routes[p] || p.slice(1); if (p.startsWith('/explorer/')) f = 'explorer.html';
    const fp = path.join(CLIENT, path.normalize(f).replace(/^(\.\.[\/\\])+/, ''));
    if (!fp.startsWith(CLIENT) || !fs.existsSync(fp) || fs.statSync(fp).isDirectory()) { res.writeHead(404); return res.end('not found'); }
    const ext = path.extname(fp), type = MIME[ext] || 'application/octet-stream';
    // pages and scripts carry the site's own address and X link, filled in as they are served
    if (ext === '.html' || ext === '.js') { const origin = SITE_URL || (req.headers['x-forwarded-proto'] || 'http') + '://' + req.headers.host; res.writeHead(200, { 'content-type': type, 'cache-control': 'no-cache' }); return res.end(fs.readFileSync(fp, 'utf8').replaceAll('https://shorchain.org', origin).replaceAll('{{X_URL}}', X_URL).replaceAll('{{GH_URL}}', GH_URL)); }
    res.writeHead(200, { 'content-type': type }); fs.createReadStream(fp).pipe(res);
  } catch (e) { try { if (res.headersSent) res.end(); else send(res, 500, { error: String(e.message || e) }); } catch {} }
}).listen(PORT, () => console.log('SHOR Chain (layer 3) on :' + PORT, 'height', S.height));

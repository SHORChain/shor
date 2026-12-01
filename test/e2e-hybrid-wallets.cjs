// Hybrid wallets E2E: a real node in-process, real ML-DSA-44 and SLH-DSA-SHA2-128s signatures from node:crypto.
// Once an account binds a hash-based key, every transfer, swap, launchpad order and vault action from it
// must carry a valid signature from both families.
'use strict';
const path = require('path'), fs = require('fs'), os = require('os'), crypto = require('crypto');
const DATA = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'shorhw-')), 'data.json'); process.env.DATA_PATH = DATA; process.env.PORT = '8365';
let pass = 0, fail = 0; const ok = (c, m) => { c ? pass++ : fail++; console.log(c ? '  ✓' : '  ✗', m); };
const sha3 = (b) => crypto.createHash('sha3-256').update(b).digest('hex'), canon = (o) => JSON.stringify(o, Object.keys(o).sort()), CH = 'shor-l3-1', FEE = 0.001, sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const SPKI = Buffer.from('3030300b0609608648016503040314032100', 'hex');
const wallet = () => { const k = crypto.generateKeyPairSync('ml-dsa-44'), pub = Buffer.from(k.publicKey.export({ format: 'jwk' }).pub, 'base64url').toString('hex'), h = crypto.generateKeyPairSync('slh-dsa-sha2-128s');
  return { pub, addr: 'shor1' + sha3(Buffer.from(pub, 'hex')).slice(0, 40), sign: (m) => crypto.sign(null, Buffer.from(m), k.privateKey).toString('hex'),
    pub2: h.publicKey.export({ format: 'der', type: 'spki' }).subarray(SPKI.length).toString('hex'), sign2: (m) => crypto.sign(null, Buffer.from(m), h.privateKey).toString('hex') }; };
const lockBody = (from, pub2) => JSON.stringify({ chain: CH, from, kind: 'hybrid-lock', pub2 }, ['chain', 'from', 'kind', 'pub2']);
require('../server/index.js'); const U = 'http://localhost:8365';
// a keep-alive socket closed by the server between requests surfaces as ECONNRESET: send again on a fresh one
const fetchR = (u, o) => fetch(u, o).catch(() => fetch(u, o));
const post = async (p, b) => { const r = await fetchR(U + p, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b) }); return { status: r.status, ...(await r.json()) }; };
const get = async (p) => (await fetch(U + p)).json();
const rpc = async (method, params = []) => (await (await fetch(U + '/rpc', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) })).json());
const txMsg = (t) => canon({ amount: t.amount, chain: CH, fee: FEE, from: t.from, nonce: t.nonce, to: t.to });
async function tx(w, to, amount, mode = 'auto', by = w) { const a = await get('/api/account/' + w.addr), t = { from: w.addr, to, amount, nonce: a.nonce, fee: FEE, pub: w.pub }; t.sig = w.sign(txMsg(t));
  if (mode === 'both') { t.pub2 = by.pub2; t.sig2 = by.sign2(txMsg(t)); } if (mode === 'wrongmsg') { t.pub2 = w.pub2; t.sig2 = w.sign2(txMsg({ ...t, amount: amount + 1 })); } return { t, r: await post('/api/tx', t) }; }
const lock = (w, o = {}) => { const m = lockBody(w.addr, o.pub2 || w.pub2); return post('/api/lock', { from: w.addr, pub: w.pub, pub2: w.pub2, sig: w.sign(m), sig2: w.sign2(m), ...o }); };
const dexMsg = (b) => canon({ amount: b.amount, chain: CH, dnonce: b.dnonce, fee: FEE, from: b.from, kind: b.kind, minOut: b.minOut, side: b.side || '' });
async function swap(w, two) { const a = await get('/api/dex/account/' + w.addr), b = { kind: 'swap', side: 'sell', amount: 5, minOut: 0, from: w.addr, dnonce: a.dnonce, pub: w.pub }; b.sig = w.sign(dexMsg(b)); if (two) { b.pub2 = w.pub2; b.sig2 = w.sign2(dexMsg(b)); } return post('/api/dex', b); }

(async () => {
  console.log('hybrid wallets');
  for (let i = 0; i < 40; i++) { await sleep(500); if (await get('/api/stats').catch(() => null)) break; }
  const A = wallet(), B = wallet(), C = wallet();
  for (const w of [A, B, C]) await post('/api/faucet', { address: w.addr });
  const a0 = await get('/api/account/' + A.addr);
  ok(a0.balance > 50 && a0.hybrid === null, 'a new wallet starts with one key (hybrid: null)');
  ok((await tx(A, B.addr, 1)).r.ok === true, 'an unlocked wallet sends with ML-DSA alone, as before');

  ok((await lock(A, { sig2: 'ab'.repeat(7856) })).status === 400, 'a lock with a bad SLH-DSA signature is refused');
  ok((await lock(A, { sig: A.sign('something else') })).status === 400, 'a lock with a bad ML-DSA signature is refused');
  ok((await lock(A, { pub: B.pub })).status === 400, 'a lock for somebody else\'s address is refused');
  ok((await post('/api/lock', { from: A.addr, pub: A.pub, pub2: B.pub2, sig: A.sign(lockBody(A.addr, B.pub2)), sig2: A.sign2(lockBody(A.addr, B.pub2)) })).status === 400, 'a lock naming a key the signer does not hold is refused');
  ok((await get('/api/account/' + A.addr)).hybrid === null, 'none of those attempts locked the account');
  const L = await lock(A);
  ok(L.ok === true && L.hybrid === A.pub2 && L.alg === 'SLH-DSA-SHA2-128s', 'a lock signed by both keys is accepted');
  ok((await get('/api/account/' + A.addr)).hybrid === A.pub2, 'the account reports its hash-based key');
  ok((await lock(A)).status === 400 && (await lock({ ...A, pub2: C.pub2, sign2: C.sign2 })).status === 400, 'a lock is permanent: it cannot be repeated or replaced');

  console.log('transfers from a locked account');
  let r = await tx(A, B.addr, 1, 'none'); ok(r.r.status === 400 && /hybrid-locked/.test(r.r.error), 'ML-DSA alone is refused: ' + r.r.error);
  r = await tx(A, B.addr, 1, 'both', C); ok(r.r.status === 400 && /hybrid-locked/.test(r.r.error), 'a different SLH-DSA key is refused');
  r = await tx(A, B.addr, 1, 'wrongmsg'); ok(r.r.status === 400 && /invalid SLH-DSA/.test(r.r.error), 'an SLH-DSA signature over other data is refused');
  const sent = await tx(A, B.addr, 1, 'both'), forged = sent.t; ok(sent.r.ok === true && /^[0-9a-f]{64}$/.test(sent.r.hash || ''), 'a transfer with both signatures is accepted' + (sent.r.ok ? '' : ' (' + sent.r.error + ')'));
  const bad = { ...forged, nonce: forged.nonce + 1 }; bad.sig = A.sign(txMsg(bad)); ok((await post('/api/tx', bad)).status === 400, 'reusing its SLH-DSA signature on a new transfer is refused');
  const viaRpc = await rpc('shor_sendTransaction', [{ ...bad, sig2: undefined, pub2: undefined }]); ok(viaRpc.error && /hybrid-locked/.test(viaRpc.error.message), 'the JSON-RPC path enforces the lock too');
  let mined = null; for (let i = 0; i < 40 && !mined; i++) { await sleep(500); mined = (await rpc('shor_getTransaction', [sent.r.hash])).result; }
  ok(!!mined, 'the two-signature transfer landed in a block');
  ok((await tx(B, A.addr, 0.5)).r.ok === true, 'other wallets are unaffected');

  console.log('DEX, launchpad and vaults from a locked account');
  r = await swap(A, false); ok(r.status === 400 && /hybrid-locked/.test(r.error), 'a swap with ML-DSA alone is refused');
  r = await swap(A, true); ok(!r.error && r.out > 0, 'a swap with both signatures executes');
  ok(!(await swap(B, false)).error, 'an unlocked wallet still swaps with one signature');
  const IMG = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==', lb0 = await get('/api/launchpad/account/' + B.addr), lb = { desc: '', repo: '', devBuy: 0, image: IMG, name: 'Hybrid Test', symbol: 'HYB', type: 'meme', lnonce: lb0.lnonce, from: B.addr, pub: B.pub };
  lb.sig = B.sign(canon({ chain: CH, desc: '', devBuy: 0, from: B.addr, img: sha3(IMG), kind: 'lp-launch', lnonce: lb.lnonce, name: lb.name, repo: '', symbol: 'HYB', type: 'meme' })); const LT = await post('/api/launchpad/launch', lb), TID = LT.id || (LT.token || {}).id;
  ok(!LT.error && !!TID, 'an unlocked wallet launches a token with one signature' + (LT.error ? ' (' + LT.error + ')' : ''));
  const la = await get('/api/launchpad/account/' + A.addr), tb = { id: TID, side: 'buy', amount: 1, minOut: 0, lnonce: la.lnonce, from: A.addr, pub: A.pub }, tm = canon({ amount: 1, chain: CH, from: A.addr, id: TID, kind: 'lp-trade', lnonce: la.lnonce, minOut: 0, side: 'buy' }); tb.sig = A.sign(tm);
  r = await post('/api/launchpad/trade', tb); ok(r.status === 400 && /hybrid-locked/.test(r.error), 'a launchpad order with ML-DSA alone is refused: ' + r.error);
  r = await post('/api/launchpad/trade', { ...tb, pub2: A.pub2, sig2: A.sign2(tm) }); ok(!r.error, 'with both signatures the launchpad buy executes' + (r.error ? ' (' + r.error + ')' : ''));
  const vb = { name: 'ops', signers: [A.addr, B.addr].sort(), threshold: 2, salt: '0123456789abcdef', from: A.addr, pub: A.pub }, vm = canon({ chain: CH, kind: 'vault-create', name: vb.name, salt: vb.salt, signers: vb.signers, threshold: 2 }); vb.sig = A.sign(vm);
  r = await post('/api/vault/create', vb); ok(r.status === 400 && /hybrid-locked/.test(r.error), 'a vault action with ML-DSA alone is refused');
  r = await post('/api/vault/create', { ...vb, pub2: A.pub2, sig2: A.sign2(vm) }); ok(!r.error, 'with both signatures the vault is created' + (r.error ? ' (' + r.error + ')' : ''));

  const st = await get('/api/stats'); ok(st.hybridWallets === 1, 'stats count one hybrid wallet');
  console.log(`\nhybrid wallets: ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });

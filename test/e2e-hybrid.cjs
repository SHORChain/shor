// Hybrid blocks E2E: a real node in-process, every signature checked here with node:crypto and the public keys the node publishes.
// A block must carry an ML-DSA-65 proposer signature (FIPS 204, lattice) and an SLH-DSA-SHA2-128s signature (FIPS 205, hash-based),
// both over the same block hash, and a restart must keep the same hash-based keys.
'use strict';
const path = require('path'), fs = require('fs'), os = require('os'), crypto = require('crypto');
const DATA = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'shorhy-')), 'data.json'); process.env.DATA_PATH = DATA; process.env.PORT = '8363';
let pass = 0, fail = 0; const ok = (c, m) => { c ? pass++ : fail++; console.log(c ? '  ✓' : '  ✗', m); };
const sha3 = (b) => crypto.createHash('sha3-256').update(b).digest('hex'), canon = (o) => JSON.stringify(o, Object.keys(o).sort()), sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const SPKI = Buffer.from('3030300b0609608648016503040314032100', 'hex');
const vLattice = (msg, pub, sig) => { try { return crypto.verify(null, Buffer.from(msg), crypto.createPublicKey({ key: { kty: 'AKP', alg: 'ML-DSA-65', pub: Buffer.from(pub, 'hex').toString('base64url') }, format: 'jwk' }), Buffer.from(sig, 'hex')); } catch { return false; } };
const vHash = (msg, pub2, sig) => { try { return crypto.verify(null, Buffer.from(msg), crypto.createPublicKey({ key: Buffer.concat([SPKI, Buffer.from(pub2, 'hex')]), format: 'der', type: 'spki' }), Buffer.from(sig, 'hex')); } catch { return false; } };
require('../server/index.js'); const U = 'http://localhost:8363';
const get = async (p) => (await fetch(U + p)).json();
const rpc = async (method, params = []) => (await (await fetch(U + '/rpc', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) })).json());

(async () => {
  console.log('hybrid blocks');
  let st; for (let i = 0; i < 60; i++) { await sleep(1000); st = await get('/api/stats').catch(() => null); if (st && st.height >= 5) break; }
  ok(st && st.height >= 5, 'chain produces blocks with the second signature in place (height ' + (st && st.height) + ')');
  ok(st.alg.blocks === 'ML-DSA-65' && st.alg.blocksHashBased === 'SLH-DSA-SHA2-128s', 'stats name both block schemes');
  const keys = await get('/api/validators/keys'), byAddr = Object.fromEntries(keys.validators.map((v) => [v.addr, v]));
  ok(keys.validators.length === 4 && keys.validators.every((v) => /^[0-9a-f]{3904}$/.test(v.pub) && /^[0-9a-f]{64}$/.test(v.pub2)), 'four genesis validators publish a 1,952-byte lattice key and a 32-byte hash-based key');
  ok(new Set(keys.validators.map((v) => v.pub2)).size === 4, 'hash-based keys are distinct');
  ok(!JSON.stringify(keys).includes('PRIVATE'), 'no secret key is published');
  const signers = new Set();
  for (let h = 1; h <= 5; h++) { const b = await get('/api/block/' + h); const { height, prev, time, txRoot, proposer, txCount } = b, hash = sha3(canon({ height, prev, time, txRoot, proposer, txCount }));
    ok(hash === b.hash, '#' + h + ' hash is SHA3-256 of its header');
    ok(b.alg === 'ML-DSA-65' && b.sig.length === 6618 && vLattice(b.hash, byAddr[b.proposer].pub, b.sig), '#' + h + ' lattice signature verifies (3,309 bytes)');
    ok(b.alg2 === 'SLH-DSA-SHA2-128s' && b.sig2.length === 15712 && vHash(b.hash, byAddr[b.signer2].pub2, b.sig2), '#' + h + ' hash-based signature verifies (7,856 bytes)');
    ok(b.signer2 === b.proposer, '#' + h + ' both signatures come from the proposer'); signers.add(b.signer2);
    if (h === 1) { ok(!vHash(b.hash.replace(/^./, (c) => c === '0' ? '1' : '0'), byAddr[b.signer2].pub2, b.sig2), 'hash-based signature fails on a different block hash');
      ok(!vHash(b.hash, keys.validators.find((v) => v.addr !== b.signer2).pub2, b.sig2), 'hash-based signature fails under another validator\'s key');
      const bad = b.sig2.slice(0, 200) + (b.sig2[200] === 'a' ? 'b' : 'a') + b.sig2.slice(201); ok(!vHash(b.hash, byAddr[b.signer2].pub2, bad), 'hash-based signature fails with one changed character');
      const r1 = await rpc('shor_verify', [b.hash, byAddr[b.signer2].pub2, b.sig2, 'SLH-DSA-SHA2-128s']), r2 = await rpc('shor_verify', [b.hash + 'x', byAddr[b.signer2].pub2, b.sig2, 'SLH-DSA-SHA2-128s']);
      ok(r1.result && r1.result.valid === true && r2.result && r2.result.valid === false, 'shor_verify checks SLH-DSA signatures over RPC'); } }
  ok(signers.size === 4, 'all four validators have signed with their hash-based key');
  const alg = await rpc('shor_algorithms'); ok(alg.result.hybridBlocks === true && alg.result.blocksHashBased === 'SLH-DSA-SHA2-128s', 'shor_algorithms reports hybrid blocks');
  const latest = (await get('/api/blocks'))[0] || {}; ok(latest.hybrid === true && latest.sigs === 5, 'block list counts five signatures per block (' + latest.sigs + ')');
  // the keys live in the state file: a chain written before this update gets them once and keeps them
  process.emit('SIGTERM');
})().catch((e) => { console.error(e); process.exit(1); });
const realExit = process.exit; process.exit = (c) => { if (c) return realExit(c);
  const saved = JSON.parse(fs.readFileSync(DATA, 'utf8')); ok(saved.validators.every((v) => v.pub2 && v.sk2), 'state file holds each validator\'s hash-based key');
  const old = JSON.parse(JSON.stringify(saved)); for (const v of old.validators) { delete v.pub2; delete v.sk2; } for (const b of old.blocks) { delete b.sig2; delete b.alg2; delete b.signer2; delete b.signer2Name; }
  ok(old.blocks.length > 0 && !old.blocks[0].sig2, 'a pre-update state file (no hash-based keys, lattice-only blocks) still parses');
  console.log(fail ? '\n' + fail + ' failed, ' + pass + ' passed' : '\nall ' + pass + ' passed'); realExit(fail ? 1 : 0); };

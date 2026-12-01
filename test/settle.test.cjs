// Unit tests for the settlement module: roots, sealing and what happens without a contract.  node test/settle.test.cjs
'use strict';
const assert = require('assert'), crypto = require('crypto'), { createSettlement, merkleRoot, stateRoot, accountLeaf } = require('../server/settle');
const sha3 = (b) => crypto.createHash('sha3-256').update(b).digest(), h = (s) => sha3(s).toString('hex');
let n = 0; const test = async (name, f) => { await f(); n++; console.log('ok', n, name); };
const blocks = (from, count) => Array.from({ length: count }, (_, i) => ({ height: from + i, hash: h('block' + (from + i)) }));

(async () => {
  await test('merkle root of one leaf is the leaf', () => assert.equal(merkleRoot([h('a')]), h('a')));
  await test('merkle root of two leaves is the hash of both', () => assert.equal(merkleRoot([h('a'), h('b')]), sha3(Buffer.concat([sha3('a'), sha3('b')])).toString('hex')));
  await test('an odd leaf is carried up unchanged', () => { const ab = sha3(Buffer.concat([sha3('a'), sha3('b')])); assert.equal(merkleRoot([h('a'), h('b'), h('c')]), sha3(Buffer.concat([ab, sha3('c')])).toString('hex')); });
  await test('the root changes when any leaf or the order changes', () => { const a = [h('1'), h('2'), h('3'), h('4'), h('5')], r = merkleRoot(a); assert.notEqual(merkleRoot([...a.slice(0, 4), h('6')]), r); assert.notEqual(merkleRoot([a[1], a[0], ...a.slice(2)]), r); assert.equal(merkleRoot(a.slice()), r); });
  await test('state root ignores key order and sees every field', () => {
    const A = { shor1b: { bal: 5, nonce: 1, usd: 2 }, shor1a: { bal: 1.5, nonce: 0 } }, B = { shor1a: { bal: 1.5, nonce: 0 }, shor1b: { bal: 5, nonce: 1, usd: 2 } }, r = stateRoot(A);
    assert.equal(stateRoot(B), r); assert.equal(r, merkleRoot([accountLeaf('shor1a', A.shor1a), accountLeaf('shor1b', A.shor1b)]));
    for (const ch of [{ bal: 5.000000001 }, { nonce: 2 }, { usd: 3 }]) assert.notEqual(stateRoot({ ...A, shor1b: { ...A.shor1b, ...ch } }), r);
    assert.equal(stateRoot({}).length, 64); assert.equal(accountLeaf('shor1a', { bal: 1.5, nonce: 0 }), h('shor1a:1.500000000:0.000000000:0'));
  });
  await test('a batch is sealed every batchBlocks blocks with the right range and roots', async () => {
    const S = { height: 0, accounts: { shor1a: { bal: 1, nonce: 0 } } }, st = createSettlement(S, { batchBlocks: 5, log: () => {} }); await st.boot();
    const bs = blocks(1, 12); for (const b of bs) { S.height = b.height; st.onBlock(b, S.accounts); }
    const v = st.view(); assert.equal(v.sealed, 2); assert.equal(v.posted, 0); assert.deepEqual(v.open, { from: 11, blocks: 2, of: 5 });
    const b0 = st.batch(0), b1 = st.batch(1); assert.deepEqual([b0.from, b0.to, b1.from, b1.to], [1, 5, 6, 10]);
    assert.equal(b0.blocksRoot, merkleRoot(bs.slice(0, 5).map((x) => x.hash))); assert.equal(b1.blocksRoot, merkleRoot(bs.slice(5, 10).map((x) => x.hash))); assert.equal(b0.stateRoot, stateRoot(S.accounts));
    assert.deepEqual(b0.hashes, bs.slice(0, 5).map((x) => x.hash)); assert.equal(b0.status, 'sealed'); assert.equal(st.batch(9), null);
  });
  await test('without a contract nothing is ever reported as posted', async () => {
    const S = { height: 0, accounts: {} }, st = createSettlement(S, { batchBlocks: 2, log: () => {} }); await st.boot(); for (const b of blocks(1, 6)) st.onBlock(b, S.accounts); await st.post();
    const v = st.view(); assert.equal(v.deployed, false); assert.equal(v.posting, false); assert.equal(v.posted, 0); assert.equal(v.settledHeight, 0); assert.ok(v.batches.every((b) => b.status === 'sealed' && !b.tx));
  });
  await test('blocks at or below the last sealed height are not sealed twice', async () => {
    const S = { height: 0, accounts: {} }, st = createSettlement(S, { batchBlocks: 3, log: () => {} }); await st.boot(); const bs = blocks(1, 3); for (const b of bs) st.onBlock(b, S.accounts); for (const b of bs) st.onBlock(b, S.accounts);
    assert.equal(st.view().sealed, 1); assert.equal(st.view().open.blocks, 0);
  });
  await test('state survives a reload: batch numbering and the open batch continue', async () => {
    const S = { height: 0, accounts: {} }, st = createSettlement(S, { batchBlocks: 4, log: () => {} }); await st.boot(); for (const b of blocks(1, 6)) st.onBlock(b, S.accounts);
    const S2 = JSON.parse(JSON.stringify(S)), st2 = createSettlement(S2, { batchBlocks: 4, log: () => {} }); await st2.boot(); for (const b of blocks(7, 2)) st2.onBlock(b, S2.accounts);
    const b1 = st2.batch(1); assert.deepEqual([b1.index, b1.from, b1.to], [1, 5, 8]); assert.equal(b1.blocksRoot, merkleRoot(blocks(5, 4).map((x) => x.hash)));
  });
  await test('old batches drop their hash lists but keep their roots', async () => {
    const S = { height: 0, accounts: {} }, st = createSettlement(S, { batchBlocks: 1, log: () => {} }); await st.boot(); for (const b of blocks(1, 70)) st.onBlock(b, S.accounts);
    assert.equal(st.batch(0).hashes, null); assert.equal(st.batch(0).blocksRoot, h('block1')); assert.equal(st.batch(69).hashes.length, 1);
  });
  await test('bad contract address or key is ignored, not half-used', () => { const st = createSettlement({ height: 0, accounts: {} }, { contract: '0x123', key: 'abc', log: () => {} }); assert.equal(st.cfg.contract, ''); assert.equal(st.cfg.key, ''); });
  console.log(n + ' passed');
})().catch((e) => { console.error('FAILED', e); process.exit(1); });

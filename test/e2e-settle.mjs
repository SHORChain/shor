// End to end: a SHOR node settling to a local Elysium. Checks what lands in the contract against what the node reports,
// then loses the node's state on purpose and checks it resumes above the settled height.   node test/e2e-settle.mjs
import assert from 'node:assert'; import path from 'node:path'; import os from 'node:os'; import fs from 'node:fs'; import { createRequire } from 'node:module';
import { startElysium, startNode, rpcCall, sleep, SEQ, OTHER_KEY, CHAIN_HASH } from '../_dev/local.mjs';
const { merkleRoot, SEL } = createRequire(import.meta.url)('../server/settle.js');
const tmp = (n) => path.join(os.tmpdir(), `shor-e2e-${process.pid}-${n}.json`), get = async (u) => (await fetch(u)).json();
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
let pass = 0; const ok = (c, name) => { assert.ok(c, name); pass++; console.log('ok', pass, name); };
const until = async (f, ms, what) => { const end = Date.now() + ms; for (;;) { const v = await f().catch(() => null); if (v) return v; if (Date.now() > end) throw new Error('timed out waiting for ' + what); await sleep(700); } };

const el = await startElysium(8549); const call = (data) => rpcCall(el.url, 'eth_call', [{ to: el.contract, data }, 'latest']);
const onchain = async (i) => { const r = (await call(SEL.batch + word(i))).slice(2), w = (k) => r.slice(k * 64, k * 64 + 64); return { from: Number(BigInt('0x' + w(0))), to: Number(BigInt('0x' + w(1))), blocksRoot: w(3), stateRoot: w(4), chainHash: w(5) }; };
const count = async () => Number(BigInt(await call(SEL.batchCount)));
const env = { ELYSIUM_RPC: el.url, SETTLEMENT_ADDR: el.contract, SETTLE_KEY: SEQ.key, BATCH_BLOCKS: '3' };
let node, node2, node3; const files = [tmp(1), tmp(2), tmp(3)];
try {
  ok((await call('0x9a8a0592')) === CHAIN_HASH, 'contract deployed with the chain id hash');
  node = startNode({ port: 8351, dataPath: files[0], env });
  const s1 = await until(async () => { const s = await get(node.url + '/api/settlement'); return s.posted >= 2 ? s : null; }, 60000, 'two posted batches');
  ok(s1.deployed && s1.posting && s1.sequencer.toLowerCase() === SEQ.address.toLowerCase(), 'node reports the contract and its sequencer');
  ok((await count()) >= 2, 'contract holds the batches');
  const posted = s1.batches.filter((b) => b.status === 'posted').sort((a, b) => a.index - b.index);
  for (const b of posted.slice(0, 2)) {
    const c = await onchain(b.index);
    ok(c.from === b.from && c.to === b.to && c.blocksRoot === b.blocksRoot && c.stateRoot === b.stateRoot, `batch ${b.index}: contract matches the node (blocks ${b.from}-${b.to})`);
    const full = await get(node.url + '/api/settlement/batch/' + b.index);
    ok(full.hashes.length === b.to - b.from + 1 && merkleRoot(full.hashes) === c.blocksRoot, `batch ${b.index}: block hashes recompute to the root on Elysium`);
    const blk = await get(node.url + '/api/block/' + b.to); ok(blk.hash === full.hashes[full.hashes.length - 1], `batch ${b.index}: last hash is block ${b.to}`);
    const rc = await rpcCall(el.url, 'eth_getTransactionReceipt', [b.tx]); ok(rc && rc.status === '0x1' && rc.to.toLowerCase() === el.contract.toLowerCase(), `batch ${b.index}: transaction succeeded on Elysium`);
  }
  ok(posted[0].from === 1 && posted[1].from === posted[0].to + 1, 'batches are contiguous from height 1');
  const st = await get(node.url + '/api/stats'); ok(st.layer === 3 && st.settlement.posted >= 2 && st.settlement.settledHeight >= posted[1].to, 'stats report the settled height');
  const r = await (await fetch(node.url + '/rpc', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'shor_getBatch', params: [0] }) })).json();
  ok(r.result && r.result.blocksRoot === posted[0].blocksRoot, 'shor_getBatch over JSON-RPC');
  await node.stop();

  // the node comes back with its state gone: it must not reuse settled heights or batch numbers
  const before = await count(), lastH = Number(BigInt(await call(SEL.lastHeight)));
  node2 = startNode({ port: 8351, dataPath: files[1], env });
  const s2 = await until(async () => { const s = await get(node2.url + '/api/settlement'); return (await count()) > before && s.posted >= 1 ? s : null; }, 60000, 'a batch after the restart');
  const nb = s2.batches.filter((b) => b.status === 'posted').sort((a, b) => a.index - b.index)[0], c2 = await onchain(nb.index);
  ok(nb.index === before && nb.from === lastH + 1, `after losing its state the node resumed at batch ${before}, height ${lastH + 1}`);
  ok(c2.from === lastH + 1 && c2.blocksRoot === nb.blocksRoot, 'and the contract accepted it as the next batch');
  ok((await get(node2.url + '/api/stats')).height > lastH, 'chain height continues above the settled height');
  await node2.stop();

  // a key that is not the sequencer must never post, and the node must say why
  const frozen = await count(); node3 = startNode({ port: 8351, dataPath: files[2], env: { ...env, SETTLE_KEY: OTHER_KEY } });
  const s3 = await until(async () => { const s = await get(node3.url + '/api/settlement'); return s.sealed > frozen ? s : null; }, 60000, 'a sealed batch with the wrong key');
  ok(!s3.posting && /sequencer/.test(s3.error), 'wrong key: posting is off and the reason is reported');
  ok(s3.batches.every((b) => b.status !== 'posted' || b.index < frozen) && (await count()) === frozen, 'wrong key: nothing new reached the contract');
  console.log(pass + ' passed');
} catch (e) { console.error('FAILED', e.message); for (const n of [node, node2, node3]) if (n) console.error(n.log().slice(-600)); process.exitCode = 1; }
finally { for (const n of [node, node2, node3]) if (n) await n.stop(); el.stop(); for (const f of files) for (const x of ['', '.bak', '.tmp']) { try { fs.unlinkSync(f + x); } catch {} } }

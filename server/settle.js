// SHOR settlement: seals batches of layer 3 blocks and posts one commitment per batch to the ShorSettlement contract on Elysium.
//
//   blocksRoot  SHA3-256 Merkle root of the block hashes in the batch
//   stateRoot   SHA3-256 Merkle root of every account ("addr:tSHOR:tUSD:nonce", sorted by address) after the batch's last block
//
// Reading the contract needs nothing but JSON-RPC. Posting needs SETTLE_KEY (the sequencer's key) and loads viem only then.
// Without a contract or key the node still seals batches and reports them as sealed, never as posted.
'use strict';
const crypto = require('crypto');
const sha3 = (b) => crypto.createHash('sha3-256').update(b).digest();
const SEL = { postBatch: '0x0d21f55b', batchCount: '0x06f13056', lastHeight: '0x25159aa9', batch: '0x0eaa75fe', sequencer: '0x5c1bba38' };
const ABI = [{ type: 'function', name: 'postBatch', stateMutability: 'nonpayable', inputs: [{ name: 'index', type: 'uint256' }, { name: 'fromHeight', type: 'uint64' }, { name: 'toHeight', type: 'uint64' }, { name: 'blocksRoot', type: 'bytes32' }, { name: 'stateRoot', type: 'bytes32' }], outputs: [] }];

// Merkle root over 32-byte leaves given as hex. A level with an odd count carries its last node up unchanged.
function merkleRoot(hexLeaves) {
  if (!hexLeaves.length) return '0'.repeat(64);
  let level = hexLeaves.map((h) => Buffer.from(h, 'hex'));
  while (level.length > 1) { const next = []; for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? sha3(Buffer.concat([level[i], level[i + 1]])) : level[i]); level = next; }
  return level[0].toString('hex');
}
const accountLeaf = (addr, a) => sha3(`${addr}:${(+a.bal || 0).toFixed(9)}:${(+a.usd || 0).toFixed(9)}:${a.nonce || 0}`).toString('hex');
function stateRoot(accounts) { const keys = Object.keys(accounts).sort(); return keys.length ? merkleRoot(keys.map((k) => accountLeaf(k, accounts[k]))) : sha3('empty').toString('hex'); }

function createSettlement(S, opt = {}) {
  const cfg = {
    batchBlocks: Math.max(1, +opt.batchBlocks || 75), rpc: opt.rpc || '', contract: /^0x[0-9a-fA-F]{40}$/.test(opt.contract || '') ? opt.contract : '', key: /^0x[0-9a-fA-F]{64}$/.test(opt.key || '') ? opt.key : '',
    chainId: +opt.chainId || 99901, explorer: opt.explorer || '', keepBatches: 400, keepHashes: 60, log: opt.log || console.log, dirty: opt.dirty || (() => {}),
  };
  S.settle = S.settle || { next: 0, lastSealed: 0, open: [], batches: [] };
  const st = S.settle; let ready = false, busy = false, lastError = '', sequencer = '', wallet = null, pub = null, onchain = { count: null, lastHeight: null, at: 0 };

  const rpc = async (method, params) => { const r = await fetch(cfg.rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }), signal: AbortSignal.timeout(12000) }); const j = await r.json(); if (j.error) throw new Error(j.error.message || 'rpc error'); return j.result; };
  const call = (data) => rpc('eth_call', [{ to: cfg.contract, data }, 'latest']);
  const word = (n) => BigInt(n).toString(16).padStart(64, '0');
  async function readChain() { const [c, h] = await Promise.all([call(SEL.batchCount), call(SEL.lastHeight)]); onchain = { count: Number(BigInt(c)), lastHeight: Number(BigInt(h)), at: Date.now() }; return onchain; }
  async function readBatch(i) { const r = (await call(SEL.batch + word(i))).slice(2), w = (k) => r.slice(k * 64, k * 64 + 64); return { fromHeight: Number(BigInt('0x' + w(0))), toHeight: Number(BigInt('0x' + w(1))), postedAt: Number(BigInt('0x' + w(2))) * 1000, blocksRoot: w(3), stateRoot: w(4), chainHash: w(5) }; }

  // Called once at start. If the contract is ahead of this node (its state was lost), the node resumes above the settled
  // height and continues the batch numbering, so nothing already settled is ever posted again under a different root.
  async function boot() {
    if (!cfg.contract || !cfg.rpc) { ready = true; return; }
    try {
      const code = await rpc('eth_getCode', [cfg.contract, 'latest']); if (!code || code === '0x') throw new Error('no contract at ' + cfg.contract);
      sequencer = '0x' + (await call(SEL.sequencer)).slice(26); const c = await readChain();
      if (c.lastHeight > S.height) { cfg.log('settlement: contract is at height', c.lastHeight, 'and this node at', S.height, '· resuming above the settled height'); S.height = c.lastHeight; st.open = []; st.lastSealed = c.lastHeight; }
      if (c.count > st.next) st.next = c.count;
      for (const b of st.batches) if (b.status === 'sealed' && b.index < c.count) { const o = await readBatch(b.index); if (o.blocksRoot === b.blocksRoot && o.stateRoot === b.stateRoot) { b.status = 'posted'; b.postedAt = o.postedAt; } else b.status = 'superseded'; }
      if (cfg.key) { const { createWalletClient, createPublicClient, http, defineChain } = await import('viem'), { privateKeyToAccount } = await import('viem/accounts');
        const chain = defineChain({ id: cfg.chainId, name: 'Elysium', nativeCurrency: { name: 'HYPE', symbol: 'HYPE', decimals: 18 }, rpcUrls: { default: { http: [cfg.rpc] } } }), account = privateKeyToAccount(cfg.key);
        if (account.address.toLowerCase() !== sequencer.toLowerCase()) throw new Error('SETTLE_KEY is ' + account.address + ' but the contract sequencer is ' + sequencer);
        wallet = createWalletClient({ account, chain, transport: http(cfg.rpc) }); pub = createPublicClient({ chain, transport: http(cfg.rpc) }); }
      cfg.log('settlement: contract', cfg.contract, '· batches on chain', c.count, '· last height', c.lastHeight, wallet ? '· posting on' : '· read only'); cfg.dirty();
    } catch (e) { lastError = String(e.message || e); cfg.log('settlement: not started ·', lastError); }
    ready = true;
  }

  // Called for every finalized block, in order, in the same tick that applied it: the state root is exact for that height.
  function onBlock(block, accounts) {
    if (block.height <= st.lastSealed) return;
    st.open.push(block.hash);
    if (!ready || st.open.length < cfg.batchBlocks) return;
    const from = block.height - st.open.length + 1, b = { index: st.next++, from, to: block.height, blocksRoot: merkleRoot(st.open), stateRoot: stateRoot(accounts), hashes: st.open, sealedAt: Date.now(), status: 'sealed', tx: null, l2Block: null, postedAt: null };
    st.batches.push(b); st.open = []; st.lastSealed = block.height;
    if (st.batches.length > cfg.keepBatches) st.batches.splice(0, st.batches.length - cfg.keepBatches);
    for (const x of st.batches.slice(0, -cfg.keepHashes)) delete x.hashes;
    cfg.dirty(); post();
  }

  // Posts sealed batches in order, one transaction at a time. A batch is only marked posted after its receipt succeeds.
  async function post() {
    if (busy || !wallet) return; busy = true;
    try {
      for (;;) {
        const c = await readChain(), b = st.batches.find((x) => x.status === 'sealed'); if (!b) break;
        if (b.index < c.count) { const o = await readBatch(b.index); b.status = o.blocksRoot === b.blocksRoot && o.stateRoot === b.stateRoot ? 'posted' : 'superseded'; b.postedAt = o.postedAt; cfg.dirty(); continue; }
        if (b.index > c.count) { lastError = `batch ${b.index} is sealed but the contract expects ${c.count}`; break; }
        const hash = await wallet.writeContract({ address: cfg.contract, abi: ABI, functionName: 'postBatch', args: [BigInt(b.index), BigInt(b.from), BigInt(b.to), '0x' + b.blocksRoot, '0x' + b.stateRoot] });
        const rc = await pub.waitForTransactionReceipt({ hash, timeout: 120000 }); if (rc.status !== 'success') throw new Error('postBatch reverted in ' + hash);
        b.status = 'posted'; b.tx = hash; b.l2Block = Number(rc.blockNumber); b.postedAt = Date.now(); lastError = ''; cfg.dirty(); cfg.log('settlement: batch', b.index, 'blocks', b.from + '-' + b.to, 'posted in', hash);
      }
    } catch (e) { lastError = String(e.shortMessage || e.message || e).slice(0, 200); cfg.log('settlement: post failed ·', lastError); }
    busy = false;
  }
  const timer = setInterval(() => { if (ready) post(); }, 30000); timer.unref();

  const slim = (b) => ({ index: b.index, from: b.from, to: b.to, blocks: b.to - b.from + 1, blocksRoot: b.blocksRoot, stateRoot: b.stateRoot, sealedAt: b.sealedAt, status: b.status, tx: b.tx, l2Block: b.l2Block, postedAt: b.postedAt });
  function view(n = 30) {
    const posted = st.batches.filter((b) => b.status === 'posted'), last = posted[posted.length - 1];
    return { l2: { name: 'Elysium', chainId: cfg.chainId, rpc: cfg.rpc, explorer: cfg.explorer }, contract: cfg.contract, sequencer, batchBlocks: cfg.batchBlocks, deployed: !!cfg.contract && !!sequencer, posting: !!wallet, error: lastError,
      onchain: onchain.count == null ? null : onchain, sealed: st.next, posted: posted.length, settledHeight: last ? last.to : (onchain.lastHeight || 0), lastPostedAt: last ? last.postedAt : null,
      open: { from: st.lastSealed + 1, blocks: st.open.length, of: cfg.batchBlocks }, batches: st.batches.slice(-n).reverse().map(slim) };
  }
  const batch = (i) => { const b = st.batches.find((x) => x.index === +i); return b ? { ...slim(b), hashes: b.hashes || null } : null; };
  return { boot, onBlock, post, view, batch, cfg };
}
module.exports = { createSettlement, merkleRoot, stateRoot, accountLeaf, SEL };

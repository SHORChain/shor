// Local development: a local Elysium (anvil, chain 99901) + ShorSettlement + the SHOR node, with small batches so settlement is visible quickly.
//   npm run dev        then open http://localhost:8348
import path from 'node:path'; import os from 'node:os';
import { startElysium, startNode, SEQ } from './local.mjs';
const el = await startElysium(8548); console.log('local Elysium on', el.url, '· ShorSettlement at', el.contract);
const node = startNode({ port: process.env.PORT || 8348, dataPath: process.env.DATA_PATH || path.join(os.tmpdir(), 'shor-dev-' + Date.now() + '.json'),
  env: { ELYSIUM_RPC: el.url, SETTLEMENT_ADDR: el.contract, SETTLE_KEY: SEQ.key, BATCH_BLOCKS: process.env.BATCH_BLOCKS || '5', ELYSIUM_EXPLORER: '' } });
node.child.stdout.pipe(process.stdout); node.child.stderr.pipe(process.stderr);
const stop = () => { node.child.kill(); el.stop(); process.exit(0); }; process.on('SIGINT', stop); process.on('SIGTERM', stop); node.child.on('exit', stop);

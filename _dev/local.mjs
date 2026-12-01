// Shared by the dev launcher and the end-to-end test: a local Elysium (anvil, chain 99901) with ShorSettlement deployed.
// Uses anvil's public development keys. Never use these keys anywhere else.
import { spawn, execFileSync } from 'node:child_process'; import path from 'node:path'; import os from 'node:os'; import { fileURLToPath } from 'node:url';
const FB = path.join(os.homedir(), '.foundry', 'bin'), bin = (n) => path.join(FB, n + (process.platform === 'win32' ? '.exe' : ''));
export const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
export const DEPLOYER_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
export const SEQ = { address: '0x70997970C51812dc3A010C7d01b50e0d17dc79C8', key: '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d' };
export const OTHER_KEY = '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a';
export const CHAIN_HASH = '0x420132c506487c4bfc082b6d2c6cd226cdfccffce3d340428f3582ad44a97d68'; // keccak256("shor-l3-1")
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const rpcCall = async (url, method, params = []) => { const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) }); const j = await r.json(); if (j.error) throw new Error(j.error.message); return j.result; };

export async function startElysium(port) {
  const url = 'http://127.0.0.1:' + port, anvil = spawn(bin('anvil'), ['--port', String(port), '--chain-id', '99901', '--block-time', '1', '--silent'], { stdio: 'ignore' });
  let up = false; for (let i = 0; i < 80 && !up; i++) { try { await rpcCall(url, 'eth_chainId'); up = true; } catch { await sleep(250); } } if (!up) { anvil.kill(); throw new Error('anvil did not start'); }
  const out = execFileSync(bin('forge'), ['create', 'src/ShorSettlement.sol:ShorSettlement', '--rpc-url', url, '--private-key', DEPLOYER_KEY, '--broadcast', '--constructor-args', SEQ.address, CHAIN_HASH], { cwd: path.join(ROOT, 'contracts'), encoding: 'utf8' });
  const m = out.match(/Deployed to: (0x[0-9a-fA-F]{40})/); if (!m) { anvil.kill(); throw new Error('deploy failed: ' + out.slice(-300)); }
  return { url, contract: m[1], stop: () => anvil.kill() };
}
export function startNode({ port, dataPath, env = {} }) {
  const child = spawn(process.execPath, [path.join(ROOT, 'server', 'index.js')], { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, PORT: String(port), DATA_PATH: dataPath, ...env } });
  let log = ''; child.stdout.on('data', (d) => { log += d; }); child.stderr.on('data', (d) => { log += d; });
  return { child, url: 'http://127.0.0.1:' + port, log: () => log, stop: () => new Promise((r) => { if (child.exitCode != null) return r(); child.once('exit', r); child.kill(); }) };
}

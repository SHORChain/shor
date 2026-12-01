// shared rail, footer and helpers for every SHOR page
const abs = (u) => (u && !u.startsWith('http://') && !u.startsWith('https://') ? 'https://' + u : u),X_URL = abs('{{X_URL}}'), GH_URL = abs('{{GH_URL}}');
// the mark: three stacked layers. Two base layers in outline, the third on top, filled.
const LOGO = '<svg viewBox="0 0 40 40" aria-hidden="true"><path d="M20 22 5 29.5 20 37l15-7.5Z" fill="none" stroke="#3d6b60" stroke-width="1.8" stroke-linejoin="round"/><path d="M20 12.5 5 20l15 7.5L35 20Z" fill="#07100e" stroke="#6fbfab" stroke-width="1.8" stroke-linejoin="round"/><path d="M20 3 5 10.5 20 18l15-7.5Z" fill="#97fce4" stroke="#97fce4" stroke-width="1.8" stroke-linejoin="round"/></svg>';
const NAV = [['/settlement', 'Settlement'], ['/explorer', 'Explorer'], ['/wallet', 'Wallet'], ['/launchpad', 'Launchpad'], ['/dex', 'DEX'], ['/vault', 'Vaults'], ['/node', 'Run a node'], ['/rpc', 'Build']];
const MORE = [['/scan', 'Scanner'], ['/forge', 'Forge'], ['/validators', 'Validators'], ['/points', 'Points'], ['/docs', 'Docs']];
const XI = '<svg width="13" height="13" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M18.9 1.2h3.7l-8 9.2 9.4 12.4h-7.4l-5.8-7.6-6.6 7.6H.5l8.6-9.8L.1 1.2h7.6l5.2 6.9 6-6.9Zm-1.3 19.4h2L6.5 3.3H4.3l13.3 17.3Z"/></svg>';
const GI = '<svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .5a11.5 11.5 0 0 0-3.64 22.41c.58.1.79-.25.79-.56v-2c-3.2.7-3.88-1.36-3.88-1.36-.52-1.33-1.28-1.69-1.28-1.69-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.55-.29-5.24-1.28-5.24-5.69 0-1.26.45-2.29 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.17 1.18a11 11 0 0 1 5.78 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.11 3.05.74.8 1.19 1.83 1.19 3.09 0 4.42-2.69 5.39-5.26 5.68.41.36.78 1.06.78 2.14v3.17c0 .31.21.67.8.56A11.5 11.5 0 0 0 12 .5Z"/></svg>';
function chrome(active, links) {
  const h = document.createElement('header'); h.className = 'nav';
  h.innerHTML = `<a class="logo" href="/">${LOGO}<span>SHOR</span></a><nav>${(links || NAV).map(([u, l]) => `<a href="${u}" class="${active === u ? 'on' : ''}">${l}</a>`).join('')}</nav>
    <a class="pill" href="/settlement" title="Layer 3 height and the height settled on Elysium"><span class="dot"></span><span id="navh">layer 3</span></a>
    ${X_URL || GH_URL ? `<div class="links">${X_URL ? `<a class="pbtn" href="${X_URL}" target="_blank" rel="noopener" aria-label="SHOR on X">${XI}</a>` : ''}${GH_URL ? `<a class="pbtn" href="${GH_URL}" target="_blank" rel="noopener" aria-label="SHOR on GitHub">${GI}</a>` : ''}</div>` : ''}
    <a class="btn pri ow" href="/wallet">Open wallet</a><button class="pbtn burger" aria-label="menu">menu</button>`;
  document.body.prepend(h); h.querySelector('.burger').onclick = () => h.classList.toggle('open'); h.querySelectorAll('nav a').forEach((a) => a.addEventListener('click', () => h.classList.remove('open')));
  const f = document.createElement('footer'); f.className = 'foot';
  f.innerHTML = `<div class="wrap"><a class="logo" href="/">${LOGO}<span>SHOR</span></a><div class="fl">${[...NAV, ...MORE].map(([u, l]) => `<a href="${u}">${l}</a>`).join('')}${X_URL ? `<a href="${X_URL}" target="_blank" rel="noopener">X</a>` : ''}${GH_URL ? `<a href="${GH_URL}" target="_blank" rel="noopener">GitHub</a>` : ''}</div><p>SHOR Chain is a quantum-resistant layer 3 that settles to Elysium, Hyperliquid's layer 2. Every block, attestation and transaction is signed with ML-DSA (FIPS 204) and hashed with SHA3-256.</p></div>`;
  document.body.append(f);
  setInterval(tickH, 4000); tickH(); return h;
}
async function tickH() { try { const s = await (await fetch('/api/stats')).json(); const e = document.getElementById('navh'); if (e) e.innerHTML = 'L3 #' + s.height.toLocaleString() + (s.settlement && s.settlement.posted ? '<br>settled #' + s.settlement.settledHeight.toLocaleString() : ''); } catch {} }
const short = (h, a = 8, b = 6) => h ? h.slice(0, a) + '…' + h.slice(-b) : '';
const ago = (t) => { const s = Math.max(0, Math.round((Date.now() - t) / 1000)); return s < 60 ? s + 's ago' : s < 3600 ? Math.round(s / 60) + 'm ago' : Math.round(s / 3600) + 'h ago'; };
function toast(m) { let t = document.querySelector('.toast'); if (!t) { t = document.createElement('div'); t.className = 'toast'; document.body.append(t); } t.textContent = m; t.classList.add('on'); clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove('on'), 2600); }
function copy(v) { navigator.clipboard.writeText(v).then(() => toast('Copied')); }

'use strict';
// SixRay panel (English default, Persian optional).

const T = {
  en: {
    loginHint: 'Sign in to manage your Iran server and foreign IPv6 nodes.', user: 'Username', pass: 'Password', signIn: 'Sign in',
    dash: 'Dashboard', nodes: 'Nodes', inbounds: 'Inbounds', clients: 'Clients', logout: 'Log out',
    xray: "SixRay's Xray", panel: 'Panel version', onlineTotal: 'online / total', allSub: 'Subscription with every config',
    copy: 'Copy', newLink: 'New link', copied: 'Copied', topo: 'How traffic flows',
    topoText: 'Client → this Iran server → (IPv6, VLESS Reality) → foreign node with only IPv6 → IPv6 sites directly, IPv4-only sites through Cloudflare WARP (or IPv6 only, per inbound; or a chosen country through Psiphon) → internet.',
    coreTitle: 'Xray core', coreHint: "SixRay's own Xray (sixray-xray.service). Downloaded from XTLS GitHub releases with SHA256 check; other Xray installs on this server are not touched. Optional: mirror URL of the Xray zip.", updateCore: 'Install / update', restart: 'Restart',
    nodesHint: 'Foreign servers reached over IPv6. Each one exits IPv6 directly and IPv4 through WARP.', addNode: 'Add node',
    inboundsHint: 'What your users connect to on this Iran server. Each inbound chooses the node it exits through.', quick: 'Quick setup',
    addClient: 'Add client', name: 'Name', ipv6: 'Node IPv6 address (or domain with AAAA)', sshPort: 'SSH port', sshUser: 'SSH user', sshPass: 'SSH password',
    sshPassHint: 'Used once to install the panel key; never stored.', viaSSH: 'Deploy over SSH', viaJoin: 'One-line join command',
    joinHint: 'Run this on the node as root. It downloads everything from this Iran server over IPv6 (no GitHub needed). Valid 24 hours.',
    transport: 'Link Iran → node', sni: 'Reality SNI (needs an IPv6 address)', v4test: 'IPv6-only test mode',
    v4testHint: 'Blocks new outgoing IPv4 on the node (your current IPv4 SSH keeps working), so a dual-stack server behaves like an IPv6-only one. Survives reboot; turn off any time.',
    cancel: 'Cancel', save: 'Save', create: 'Create', close: 'Close', test: 'Test', refresh: 'Refresh', redeploy: 'Redeploy', log: 'Log', remove: 'Remove', updateAgent: 'Update agent',
    online: 'online', offline: 'offline', warpOk: 'WARP ok', warpDown: 'WARP down', warpNone: 'WARP –', agent: 'Agent', linkPort: 'Link port',
    lastTest: 'Last test', ping: 'ping', speed: 'speed', v6out: 'IPv6 out', v4out: 'IPv4 out (WARP)', state: 'State', traffic: 'Traffic',
    removeNode: 'Remove this node? Inbounds that exit through it go back to direct.', alsoUninstall: 'Also uninstall SixRay from the node',
    preset: 'Preset', port: 'Port (empty = random free)', path: 'Path (empty = random)', exit: 'Exit', direct: 'Direct (from Iran)', addAll: 'Add all existing clients',
    enabled: 'Enabled', del: 'Delete', confirmDel: 'Delete this?', days: 'Days (0 = never expires)', limitGb: 'Traffic limit GB (0 = unlimited)',
    links: 'Links', edit: 'Edit', disable: 'Disable', enable: 'Enable', resetTraffic: 'Reset traffic', sub: 'Subscription', never: 'never', unlimited: 'unlimited',
    expired: 'expired', limit: 'limit reached', off: 'off', active: 'active', noNodes: 'No nodes yet. Add your first foreign IPv6 server.',
    noInbounds: 'No inbounds yet. Use Quick setup.', noClients: 'No clients yet.', expires: 'Expires', used: 'Used', testing: 'Testing… (up to 30 s)',
    redeployPass: 'SSH password (empty = use the installed key)', missingNode: 'node missing', waitingJoin: 'Waiting for the node to run the join command',
    nodeIPv6: 'IPv6', xrayNode: 'Xray', v4on: 'IPv6-only test ON', needSSL: 'needs SSL', joinCmd: 'Join command',
    egress: 'Exit on the node', egWarp: 'IPv6 direct + IPv4 via WARP', egV6: 'IPv6 only (IPv4 sites blocked)', bWarp: 'WARP', bV6: 'IPv6 only',
    countries: 'Countries (Psiphon)', countriesHint: 'Tick a country to get extra links that exit there ("🇩🇪 DE - inbound name"), for every inbound of this node that exits through WARP. Psiphon runs on the node and reaches its servers through the node WARP: slower than plain WARP, and the first connect can take a few minutes. QUIC (UDP 443) is blocked on these paths so apps use TCP.',
    cfStarting: 'starting', cfConnecting: 'Psiphon connecting…', cfError: 'error', cfOk: 'ok', cfDown: 'down', cfLast: 'Psiphon:', exitIp: 'Exit IP', seenAs: 'seen in', show: 'Show', hide: 'Hide', agentOld: 'agent update available',
    cfSaving: 'Saving… the node sets up each country in the background (watch the Log).'
  },
  fa: {
    loginHint: 'برای مدیریت سرور ایران و نودهای IPv6 خارج وارد شوید.', user: 'نام کاربری', pass: 'رمز عبور', signIn: 'ورود',
    dash: 'داشبورد', nodes: 'نودها', inbounds: 'اینباندها', clients: 'کاربران', logout: 'خروج',
    xray: 'Xray مخصوص SixRay', panel: 'نسخه پنل', onlineTotal: 'آنلاین / کل', allSub: 'لینک اشتراک همه کانفیگ‌ها',
    copy: 'کپی', newLink: 'لینک جدید', copied: 'کپی شد', topo: 'مسیر ترافیک',
    topoText: 'کاربر ← سرور ایران ← (IPv6، VLESS Reality) ← نود خارج که فقط IPv6 دارد ← سایت‌های IPv6 مستقیم، سایت‌های فقط-IPv4 از طریق Cloudflare WARP (یا برای هر اینباند فقط IPv6، یا کشور دلخواه از طریق سایفون) ← اینترنت.',
    coreTitle: 'هسته Xray', coreHint: 'Xray مستقل SixRay (sixray-xray.service). از ریلیزهای XTLS در GitHub با بررسی SHA256 دانلود می‌شود و به Xray دیگر روی سرور دست نمی‌زند. اختیاری: آدرس میرور فایل zip.', updateCore: 'نصب / به‌روزرسانی', restart: 'ری‌استارت',
    nodesHint: 'سرورهای خارج که از طریق IPv6 وصل می‌شوند. ترافیک IPv6 مستقیم و IPv4 از WARP خارج می‌شود.', addNode: 'افزودن نود',
    inboundsHint: 'چیزی که کاربران به آن روی سرور ایران وصل می‌شوند. هر اینباند نود خروجی خودش را دارد.', quick: 'ساخت سریع',
    addClient: 'افزودن کاربر', name: 'نام', ipv6: 'آدرس IPv6 نود (یا دامنه با AAAA)', sshPort: 'پورت SSH', sshUser: 'کاربر SSH', sshPass: 'رمز SSH',
    sshPassHint: 'فقط یک‌بار برای نصب کلید پنل استفاده می‌شود و ذخیره نمی‌شود.', viaSSH: 'نصب با SSH', viaJoin: 'دستور یک‌خطی',
    joinHint: 'این را روی نود با root اجرا کنید. همه‌چیز از همین سرور ایران و روی IPv6 دانلود می‌شود (بدون GitHub). ۲۴ ساعت اعتبار دارد.',
    transport: 'لینک ایران ← نود', sni: 'SNI ریالیتی (باید IPv6 داشته باشد)', v4test: 'حالت تست فقط-IPv6',
    v4testHint: 'اتصال‌های جدید IPv4 خروجی روی نود بسته می‌شود (SSH فعلی شما روی IPv4 قطع نمی‌شود) تا سرور دوپشته مثل سرور فقط-IPv6 رفتار کند. بعد از ریبوت می‌ماند و هر وقت خواستید خاموش کنید.',
    cancel: 'انصراف', save: 'ذخیره', create: 'ساخت', close: 'بستن', test: 'تست', refresh: 'بروزرسانی', redeploy: 'نصب مجدد', log: 'لاگ', remove: 'حذف', updateAgent: 'به‌روزرسانی ایجنت',
    online: 'آنلاین', offline: 'آفلاین', warpOk: 'WARP سالم', warpDown: 'WARP قطع', warpNone: 'WARP –', agent: 'ایجنت', linkPort: 'پورت لینک',
    lastTest: 'آخرین تست', ping: 'پینگ', speed: 'سرعت', v6out: 'خروجی IPv6', v4out: 'خروجی IPv4 (WARP)', state: 'وضعیت', traffic: 'ترافیک',
    removeNode: 'این نود حذف شود؟ اینباندهایی که از آن خارج می‌شوند مستقیم می‌شوند.', alsoUninstall: 'SixRay از روی خود نود هم حذف شود',
    preset: 'نوع', port: 'پورت (خالی = تصادفی آزاد)', path: 'مسیر (خالی = تصادفی)', exit: 'خروجی', direct: 'مستقیم (از ایران)', addAll: 'همه کاربران فعلی اضافه شوند',
    enabled: 'فعال', del: 'حذف', confirmDel: 'حذف شود؟', days: 'روز (۰ = بدون انقضا)', limitGb: 'حجم گیگ (۰ = نامحدود)',
    links: 'لینک‌ها', edit: 'ویرایش', disable: 'غیرفعال', enable: 'فعال', resetTraffic: 'صفر کردن ترافیک', sub: 'اشتراک', never: 'هرگز', unlimited: 'نامحدود',
    expired: 'منقضی', limit: 'حجم تمام', off: 'خاموش', active: 'فعال', noNodes: 'هنوز نودی ندارید. اولین سرور IPv6 خارج را اضافه کنید.',
    noInbounds: 'هنوز اینباندی نیست. از ساخت سریع استفاده کنید.', noClients: 'هنوز کاربری نیست.', expires: 'انقضا', used: 'مصرف', testing: 'در حال تست… (تا ۳۰ ثانیه)',
    redeployPass: 'رمز SSH (خالی = کلید نصب‌شده)', missingNode: 'نود پیدا نشد', waitingJoin: 'منتظر اجرای دستور روی نود',
    nodeIPv6: 'IPv6', xrayNode: 'Xray', v4on: 'تست فقط-IPv6 روشن', needSSL: 'نیاز به SSL', joinCmd: 'دستور اتصال',
    egress: 'خروجی روی نود', egWarp: 'IPv6 مستقیم + IPv4 از WARP', egV6: 'فقط IPv6 (سایت‌های IPv4 بسته)', bWarp: 'WARP', bV6: 'فقط IPv6',
    countries: 'کشورها (سایفون)', countriesHint: 'با تیک زدن هر کشور، برای هر اینباندِ این نود که از WARP خارج می‌شود لینک‌های اضافه با خروجی همان کشور ساخته می‌شود («🇩🇪 DE - نام اینباند»). سایفون روی نود اجرا می‌شود و از طریق WARP همان نود به سرورهایش وصل می‌شود: از WARP معمولی کندتر است و اولین اتصال ممکن است چند دقیقه طول بکشد. QUIC (UDP 443) در این مسیرها بسته است تا برنامه‌ها از TCP استفاده کنند.',
    cfStarting: 'در حال راه‌اندازی', cfConnecting: 'سایفون در حال اتصال…', cfError: 'خطا', cfOk: 'سالم', cfDown: 'قطع', cfLast: 'سایفون:', exitIp: 'IP خروجی', seenAs: 'کشور', show: 'نمایش', hide: 'بستن', agentOld: 'نسخه جدید ایجنت موجود است',
    cfSaving: 'ذخیره شد… نود هر کشور را در پس‌زمینه راه‌اندازی می‌کند (لاگ را ببینید).'
  }
};
let lang = localStorage.getItem('sixray-lang') || 'en';
const t = k => (T[lang] && T[lang][k]) || T.en[k] || k;
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtB = n => { n = +n || 0; const u = ['B','KB','MB','GB','TB']; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return (i ? n.toFixed(2) : n) + ' ' + u[i]; };
const ago = s => { if (!s) return '—'; const d = Math.floor(Date.now()/1000 - s); if (d < 60) return d + 's'; if (d < 3600) return Math.floor(d/60) + 'm'; if (d < 86400) return Math.floor(d/3600) + 'h'; return Math.floor(d/86400) + 'd'; };
const flag = cc => String.fromCodePoint(...[...String(cc).toUpperCase()].map(ch => 0x1F1E6 + ch.charCodeAt(0) - 65));
const verLess = (a, b) => { const x = String(a || '0').split('.').map(Number), y = String(b || '0').split('.').map(Number); for (let i = 0; i < Math.max(x.length, y.length); i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) < (y[i] || 0); } return false; };
const openCC = new Set();
const date = s => s ? new Date(s*1000).toISOString().slice(0,10) : t('never');

function applyLang() {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'fa' ? 'rtl' : 'ltr';
  document.querySelectorAll('[data-t]').forEach(e => e.textContent = t(e.dataset.t));
  document.querySelectorAll('.langBtn').forEach(b => b.textContent = lang === 'fa' ? 'English' : 'فارسی');
}
document.querySelectorAll('.langBtn').forEach(b => b.onclick = () => { lang = lang === 'fa' ? 'en' : 'fa'; localStorage.setItem('sixray-lang', lang); applyLang(); render(); });

async function api(path, opts = {}) {
  const o = { method: opts.method || 'GET', headers: { 'X-Requested-With': 'sixray' } };
  if (opts.body !== undefined) { o.body = JSON.stringify(opts.body); o.headers['Content-Type'] = 'application/json'; }
  const r = await fetch('api/' + path, o);
  if (r.status === 401 && path !== 'login') { showLogin(); throw new Error('login'); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}
function toast(msg, ms = 2200) { const e = $('#toast'); e.textContent = msg; e.classList.remove('hidden'); clearTimeout(e._t); e._t = setTimeout(() => e.classList.add('hidden'), ms); }
async function copy(text) { try { await navigator.clipboard.writeText(text); } catch { const a = document.createElement('textarea'); a.value = text; document.body.appendChild(a); a.select(); document.execCommand('copy'); a.remove(); } toast(t('copied')); }
function modal(html) { $('#modalCard').innerHTML = html; $('#modal').classList.remove('hidden'); return $('#modalCard'); }
function closeModal() { $('#modal').classList.add('hidden'); $('#modalCard').innerHTML = ''; }
$('#modal').addEventListener('click', e => { if (e.target.id === 'modal') closeModal(); });
function qr(text, title) {
  const m = modal(`<h3>${esc(title || 'QR')}</h3><img class="qr" src="api/qr?text=${encodeURIComponent(text)}" alt="QR"><div class="copy"><input readonly value="${esc(text)}"><button class="btn small" id="qc">${t('copy')}</button></div><div class="actions"><button class="btn wide" id="qx">${t('close')}</button></div>`);
  m.querySelector('#qc').onclick = () => copy(text); m.querySelector('#qx').onclick = closeModal;
}
function ask(msg) { return confirm(msg); }

// ---------- login ----------
function showLogin() { $('#app').classList.add('hidden'); $('#login').classList.remove('hidden'); }
$('#loginForm').onsubmit = async e => {
  e.preventDefault(); const f = new FormData(e.target);
  try { await api('login', { method: 'POST', body: { user: f.get('user'), pass: f.get('pass') } }); $('#loginErr').textContent = ''; start(); }
  catch (er) { $('#loginErr').textContent = er.message; }
};
$('#logoutBtn').onclick = async () => { await api('logout', { method: 'POST' }).catch(() => {}); showLogin(); };

// ---------- state ----------
let S = { status: null, nodes: [], inbounds: [], clients: [] }, view = 'dash';
document.querySelectorAll('#tabs button').forEach(b => b.onclick = () => { view = b.dataset.view; render(); load(); });

async function load() {
  try {
    const [status, nodes, inbounds, clients] = await Promise.all([api('status'), api('nodes'), api('inbounds'), api('clients')]);
    clients.forEach(c => { c.inbounds = c.inbounds || []; c.links = c.links || []; });
    S = { status, nodes, inbounds, clients }; render();
  } catch (e) { if (e.message !== 'login') toast(e.message); }
}
function start() { $('#login').classList.add('hidden'); $('#app').classList.remove('hidden'); applyLang(); load(); clearInterval(window._lt); window._lt = setInterval(load, 10000); }

function render() {
  document.querySelectorAll('#tabs button').forEach(b => b.classList.toggle('active', b.dataset.view === view));
  document.querySelectorAll('.view').forEach(v => v.classList.toggle('hidden', v.id !== 'view-' + view));
  if (!S.status) return;
  renderDash(); renderNodes(); renderInbounds(); renderClients();
}

// ---------- dashboard ----------
function renderDash() {
  const s = S.status, c = s.core || {};
  $('#panelVer').textContent = 'v' + s.version;
  const ok = c.installed && c.active;
  $('#coreDot').className = 'dot' + (ok ? '' : ' bad'); $('#sDot').className = 'dot' + (ok ? '' : ' bad');
  $('#sStatus').textContent = c.installed ? (c.active ? t('active') : (c.state || t('off'))) : '—';
  $('#sVersion').textContent = c.installed ? 'v' + c.version : 'not installed';
  $('#sPanel').textContent = 'v' + s.version; $('#sIPv6').textContent = s.ipv6 ? 'IPv6 ' + s.ipv6 : 'no IPv6!';
  $('#sNodes').textContent = s.nodesOnline + ' / ' + s.nodes;
  $('#sClients').textContent = s.clientsActive + ' / ' + s.clients; $('#sTraffic').textContent = '↑ ' + fmtB(s.up) + '  ↓ ' + fmtB(s.down);
  $('#allSubUrl').textContent = s.allSub;
  const ae = $('#applyErr'); ae.classList.toggle('hidden', !s.applyError); ae.textContent = s.applyError || '';
}
$('#allSubCopy').onclick = () => copy(S.status.allSub);
$('#allSubQr').onclick = () => qr(S.status.allSub, t('allSub'));
$('#allSubReset').onclick = async () => { if (!ask(t('newLink') + '?')) return; await api('sub/reset', { method: 'POST' }); load(); };
$('#coreRestartBtn').onclick = async () => { try { await api('core/restart', { method: 'POST' }); toast('OK'); load(); } catch (e) { toast(e.message, 5000); } };
$('#coreUpdBtn').onclick = async () => {
  try { await api('core/update', { method: 'POST', body: { version: $('#verInput').value.trim(), url: $('#mirrorInput').value.trim() } }); } catch (e) { toast(e.message); return; }
  const lg = $('#jobLog'); lg.classList.remove('hidden');
  const poll = async () => { const j = await api('core/job'); lg.textContent = j.log; lg.scrollTop = 1e9; if (j.running) setTimeout(poll, 1500); else { toast(j.ok ? 'OK' : 'Failed'); load(); } };
  poll();
};

// ---------- nodes ----------
function nodeCard(n) {
  const a = n.agent || {};
  const st = n.state === 'ready' ? (n.online ? `<span class="pill ok">${t('online')}</span>` : `<span class="pill bad">${t('offline')}</span>`) : `<span class="pill gray">${esc(n.state)}</span>`;
  const warp = !n.agent ? `<span class="pill gray">${t('warpNone')}</span>` : (a.warpOk ? `<span class="pill ok">${t('warpOk')} ${esc(a.warpIp || '')}</span>` : `<span class="pill bad" title="${esc(a.warpError || '')}">${t('warpDown')}</span>`);
  const v4 = n.ipv4Block ? `<span class="pill warn">${t('v4on')}</span>` : '';
  const old = a.version && verLess(a.version, S.status.version) ? `<span class="pill warn">${t('agentOld')}</span>` : '';
  let test = '';
  if (n.test) {
    const r = n.test;
    test = `<div class="kv"><span>${t('lastTest')}</span><span>${ago(r.at)} ago ${r.error ? '<b class="err">' + esc(r.error) + '</b>' : ''}</span>
      <span>${t('ping')}</span><span>${r.pingMs ? r.pingMs.toFixed(1) + ' ms (TCP, IPv6)' : '—'}</span>
      <span>${t('speed')}</span><span>${r.speedMbps ? r.speedMbps.toFixed(1) + ' Mbps' : '—'}</span>
      <span>${t('v6out')}</span><span class="mono">${esc(r.ipv6Out || '—')}</span>
      <span>${t('v4out')}</span><span class="mono">${esc(r.ipv4Out || '—')}${r.warp ? ' (warp=' + esc(r.warp) + ')' : ''}</span></div>`;
  }
  const join = n.joinCmd ? `<p class="muted">${t('waitingJoin')}</p><div class="cmd">${esc(n.joinCmd)}</div><button class="btn small" data-a="copyjoin">${t('copy')}</button>` : (n.joinErr ? `<p class="err">${esc(n.joinErr)}</p>` : '');
  return `<div class="card" data-id="${n.id}">
    <div class="ib-head"><div class="ib-title"><span class="dot ${n.online ? '' : (n.state === 'ready' ? 'bad' : 'gray')}"></span><b>${esc(n.name)}</b>${st}${warp}${v4}${old}</div>
      <div class="actions"><label class="switch small"><input type="checkbox" data-a="v4" ${n.ipv4Block ? 'checked' : ''} ${n.apiFp ? '' : 'disabled'}><span>${t('v4test')}</span></label></div></div>
    <div class="kv"><span>${t('nodeIPv6')}</span><span class="mono">${esc(n.ipv6 || '—')}</span>
      <span>${t('linkPort')}</span><span class="mono">${n.linkPort || '—'} · ${esc(n.transport)} · ${esc(n.sni)}</span>
      <span>${t('agent')}</span><span>${a.version ? 'v' + esc(a.version) + ' · ' + esc(a.arch || '') + ' · ' + ago(n.lastSeen) + ' ago' : '—'}</span>
      <span>${t('xrayNode')}</span><span>${a.xrayVersion ? (a.xrayActive ? '● ' : '○ ') + 'v' + esc(a.xrayVersion) : '—'} ${a.xrayError ? '<span class="err">' + esc(a.xrayError) + '</span>' : ''}</span>
      <span>${t('traffic')}</span><span>↑ ${fmtB(n.up)} ↓ ${fmtB(n.down)} · ${n.inboundCount} ${t('inbounds')}</span></div>
    ${n.lastError ? `<p class="err">${esc(n.lastError)}</p>` : ''}${join}${test}${n.apiFp ? countriesBox(n) : ''}
    <div class="actions"><button class="btn small primary" data-a="test" ${n.state === 'ready' ? '' : 'disabled'}>${t('test')}</button>
      <button class="btn small" data-a="refresh" ${n.apiFp ? '' : 'disabled'}>${t('refresh')}</button>
      <button class="btn small" data-a="redeploy">${t('redeploy')}</button>
      <button class="btn small" data-a="upd" ${n.apiFp ? '' : 'disabled'}>${t('updateAgent')}</button>
      <button class="btn small" data-a="log">${t('log')}</button>
      <button class="btn small danger" data-a="rm">${t('remove')}</button></div>
  </div>`;
}
// country status from the agent: phase (0.2.2+) or the older fields
function ccPhase(c) {
  if (!c) return 'starting';
  if (c.ok) return 'ok';
  if (c.phase) return c.phase;
  return c.active || /start/.test(c.error || '') ? 'starting' : 'down';
}
function ccBusy(c) { const p = ccPhase(c); return p === 'starting' || p === 'connecting'; }
function ccPill(c) {
  const p = ccPhase(c);
  if (p === 'ok') return `<span class="pill ok">${t('cfOk')}</span>`;
  if (p === 'starting') return `<span class="pill gray">${t('cfStarting')}</span>`;
  if (p === 'connecting') return `<span class="pill gray">${t('cfConnecting')}</span>`;
  if (p === 'error') return `<span class="pill bad">${t('cfError')}</span>`;
  return `<span class="pill bad">${t('cfDown')}</span>`;
}
function countriesBox(n) {
  const on = n.countries || [], cf = (n.agent && n.agent.cfon) || {}, tests = n.countryTests || {};
  const open = openCC.has(n.id);
  const summary = on.map(cc => { const c = cf[cc]; const cls = !c ? 'gray' : c.ok ? 'ok' : (ccBusy(c) ? 'gray' : 'bad'); return `<span class="pill ${cls}" title="${esc(c ? (c.error || c.last || '') : '')}">${flag(cc)} ${cc}</span>`; }).join(' ');
  let body = '';
  if (open) {
    const ticks = (S.status.countries || []).map(c => `<label class="switch cc" title="${esc(c.Name)}"><input type="checkbox" data-cc="${c.Code}" ${on.includes(c.Code) ? 'checked' : ''}><span>${flag(c.Code)} ${c.Code}</span></label>`).join('');
    const rows = on.map(cc => {
      const c = cf[cc], r = tests[cc];
      const stp = ccPill(c);
      const res = r ? (r.error ? `<span class="err">${esc(r.error)}</span>` : `${r.proxyMs ? r.proxyMs.toFixed(0) + ' ms' : ''}${r.speedMbps ? ' · ' + r.speedMbps.toFixed(1) + ' Mbps' : ''} <span class="muted">(${ago(r.at)})</span>`) : '';
      return `<div class="ccrow"><b>${flag(cc)} ${cc}</b>${stp}
        <span class="mono">${c && c.ip ? esc(c.ip) : '—'}</span>
        <span class="muted">${c && c.loc ? t('seenAs') + ' ' + flag(c.loc) + ' ' + esc(c.loc) : ''}</span>
        <span>${res}${c && c.error && !c.ok ? ' <span class="' + (ccBusy(c) ? 'muted' : 'err') + ' small">' + esc(c.error) + '</span>' : ''}${c && c.last && !c.ok && !(c.error || '').includes(c.last) ? ' <span class="muted small">' + t('cfLast') + ' ' + esc(c.last) + '</span>' : ''}</span>
        <button class="btn small" data-a="cctest" data-c="${cc}">${t('test')}</button></div>`;
    }).join('');
    body = `<p class="muted small">${t('countriesHint')}</p><div class="ccgrid">${ticks}</div>${rows ? '<div class="cclist">' + rows + '</div>' : ''}`;
  }
  return `<div class="ccbox"><div class="row-between"><div><b>${t('countries')}</b> ${summary}</div>
    <button class="btn small ghost" data-a="cctoggle">${open ? t('hide') : t('show')}</button></div>${body}</div>`;
}
function renderNodes() {
  const el = $('#nodeList');
  el.innerHTML = S.nodes.length ? S.nodes.map(nodeCard).join('') : `<div class="card empty">${t('noNodes')}</div>`;
  el.querySelectorAll('[data-cc]').forEach(b => b.onchange = async () => {
    const card = b.closest('[data-id]'), id = card.dataset.id;
    const list = [...card.querySelectorAll('[data-cc]')].filter(x => x.checked).map(x => x.dataset.cc);
    card.querySelectorAll('[data-cc]').forEach(x => x.disabled = true);
    try { await api(`nodes/${id}/countries`, { method: 'POST', body: { countries: list } }); toast(t('cfSaving'), 5000); }
    catch (e) { toast(e.message, 6000); }
    load();
  });
  el.querySelectorAll('[data-a]').forEach(b => {
    const id = b.closest('[data-id]').dataset.id, n = S.nodes.find(x => x.id === id);
    const act = b.dataset.a;
    const ev = act === 'v4' ? 'onchange' : 'onclick';
    if (act === 'cctoggle') { b.onclick = () => { openCC.has(id) ? openCC.delete(id) : openCC.add(id); renderNodes(); }; return; }
    if (act === 'cctest') {
      b.onclick = async () => {
        const cc = b.dataset.c; b.disabled = true; b.textContent = t('testing');
        try { const r = await api(`nodes/${id}/countries/${cc}/test`, { method: 'POST' }); showLog(n.name + ' · ' + flag(cc) + ' ' + cc, (r.log || '') + (r.error ? '\n' + r.error : '')); }
        catch (e) { toast(e.message, 6000); }
        load();
      };
      return;
    }
    b[ev] = async () => {
      try {
        if (act === 'copyjoin') return copy(n.joinCmd);
        if (act === 'v4') { b.disabled = true; await api(`nodes/${id}/ipv4block`, { method: 'POST', body: { on: b.checked } }); toast('OK'); }
        if (act === 'test') { b.disabled = true; b.textContent = t('testing'); const r = await api(`nodes/${id}/test`, { method: 'POST' }); showLog(n.name + ' · ' + t('test'), r.log + (r.error ? '\n' + r.error : '')); }
        if (act === 'refresh') { b.disabled = true; await api(`nodes/${id}/refresh`, { method: 'POST' }); }
        if (act === 'upd') { b.disabled = true; await api(`nodes/${id}/update`, { method: 'POST' }); toast('OK'); }
        if (act === 'log') return showLog(n.name, n.log || '');
        if (act === 'redeploy') {
          if (n.method === 'join' && !n.keyOk) { await api(`nodes/${id}/deploy`, { method: 'POST', body: { join: true } }); load(); return; }
          const p = prompt(t('redeployPass')); if (p === null) return;
          await api(`nodes/${id}/deploy`, { method: 'POST', body: { password: p } }); followLog(id);
        }
        if (act === 'rm') {
          if (!ask(t('removeNode'))) return;
          const remote = n.apiFp && ask(t('alsoUninstall') + '?');
          const r = await api(`nodes/${id}?remote=${remote ? 1 : 0}`, { method: 'DELETE' }); if (r.warning) toast(r.warning, 5000);
        }
      } catch (e) { toast(e.message, 6000); if (act === 'v4') b.checked = !b.checked; }
      load();
    };
  });
}
function showLog(title, text) {
  const m = modal(`<h3>${esc(title)}</h3><pre class="log">${esc(text || '—')}</pre><div class="actions"><button class="btn wide" id="lx">${t('close')}</button></div>`);
  m.querySelector('#lx').onclick = closeModal;
}
function followLog(id) {
  const m = modal(`<h3>${t('log')}</h3><pre class="log" id="flog">…</pre><div class="actions"><button class="btn wide" id="lx">${t('close')}</button></div>`);
  let open = true; m.querySelector('#lx').onclick = () => { open = false; closeModal(); load(); };
  const poll = async () => {
    if (!open) return;
    const ns = await api('nodes').catch(() => []); const n = ns.find(x => x.id === id); if (!n) return;
    const p = $('#flog'); if (!p) return; p.textContent = n.log || '…'; p.scrollTop = 1e9;
    if (n.state === 'deploying' || n.state === 'new') setTimeout(poll, 1500); else { S.nodes = ns; render(); }
  };
  poll();
}
$('#addNodeBtn').onclick = () => {
  const m = modal(`<h3>${t('addNode')}</h3>
    <div class="tabs2"><button class="btn small on" data-m="ssh">${t('viaSSH')}</button><button class="btn small" data-m="join">${t('viaJoin')}</button></div>
    <form class="form" id="nf">
      <label class="full"><span>${t('name')}</span><input name="name" placeholder="turkey-1"></label>
      <label class="full ssh"><span>${t('ipv6')}</span><input name="ipv6" placeholder="2a01:4f8::1" dir="ltr"></label>
      <label class="ssh"><span>${t('sshPort')}</span><input name="sshPort" type="number" value="22"></label>
      <label class="ssh"><span>${t('sshUser')}</span><input name="sshUser" value="root" dir="ltr"></label>
      <label class="full ssh"><span>${t('sshPass')}</span><input name="password" type="password" autocomplete="new-password"><small class="muted">${t('sshPassHint')}</small></label>
      <p class="muted full join hidden">${t('joinHint')}</p>
      <label><span>${t('transport')}</span><select name="transport"><option value="reality">VLESS Reality (TCP, vision)</option><option value="xhttp">VLESS XHTTP + Reality</option></select></label>
      <label><span>${t('sni')}</span><input name="sni" placeholder="addons.mozilla.org" dir="ltr"></label>
      <label class="switch full"><input type="checkbox" name="ipv4Block"><span>${t('v4test')}</span></label>
      <small class="muted full">${t('v4testHint')}</small>
      <p class="err full" id="nfErr"></p>
      <div class="actions full"><button type="button" class="btn" id="nfx">${t('cancel')}</button><button class="btn primary">${t('create')}</button></div>
    </form>`);
  let method = 'ssh';
  m.querySelectorAll('[data-m]').forEach(b => b.onclick = () => { method = b.dataset.m; m.querySelectorAll('[data-m]').forEach(x => x.classList.toggle('on', x === b)); m.querySelectorAll('.ssh').forEach(x => x.classList.toggle('hidden', method === 'join')); m.querySelectorAll('.join').forEach(x => x.classList.toggle('hidden', method !== 'join')); });
  m.querySelector('#nfx').onclick = closeModal;
  m.querySelector('#nf').onsubmit = async e => {
    e.preventDefault(); const f = new FormData(e.target);
    const body = { method, name: f.get('name'), ipv6: f.get('ipv6') || '', sshPort: +f.get('sshPort') || 22, sshUser: f.get('sshUser'), password: f.get('password'), transport: f.get('transport'), sni: f.get('sni'), ipv4Block: !!f.get('ipv4Block') };
    try { const r = await api('nodes', { method: 'POST', body }); view = 'nodes'; if (method === 'ssh') followLog(r.id); else { closeModal(); } load(); }
    catch (er) { m.querySelector('#nfErr').textContent = er.message; }
  };
};

// ---------- inbounds ----------
const PRESETS = [['reality', 'VLESS Reality (TCP)'], ['xhttp-tls', 'VLESS XHTTP + TLS'], ['ws-tls', 'VLESS WS + TLS'], ['trojan', 'Trojan TLS'], ['vmess', 'VMess WS'], ['ss', 'Shadowsocks']];
function exitOptions(sel) {
  return `<option value="">${t('direct')}</option>` + S.nodes.map(n => `<option value="${n.id}" ${n.id === sel ? 'selected' : ''}>${esc(n.name)}${n.state === 'ready' ? '' : ' (' + esc(n.state) + ')'}</option>`).join('');
}
function renderInbounds() {
  const el = $('#inboundList');
  el.innerHTML = S.inbounds.length ? S.inbounds.map(ib => {
    const missing = ib.exit && !S.nodes.find(n => n.id === ib.exit);
    const v6 = ib.egress === 'v6';
    const eg = ib.exit && !missing ? `<span class="pill ${v6 ? 'warn' : ''}">${v6 ? t('bV6') : t('bWarp')}</span>` : '';
    const egSel = ib.exit && !missing ? `<label style="min-width:170px"><span>${t('egress')}</span><select data-a="egress"><option value="warp" ${v6 ? '' : 'selected'}>${t('egWarp')}</option><option value="v6" ${v6 ? 'selected' : ''}>${t('egV6')}</option></select></label>` : '';
    return `<div class="card" data-id="${ib.id}"><div class="ib-head"><div class="ib-title"><span class="dot ${ib.enabled ? '' : 'gray'}"></span><b>${esc(ib.remark)}</b>
      <span class="pill">${esc(ib.protocol)}</span><span class="pill gray" dir="ltr">${esc(ib.network)} · ${esc(ib.security)}</span><span class="pill gray" dir="ltr">:${ib.port}</span>${eg}${missing ? `<span class="pill bad">${t('missingNode')}</span>` : ''}</div>
      <div class="actions"><label class="switch"><input type="checkbox" data-a="en" ${ib.enabled ? 'checked' : ''}><span>${t('enabled')}</span></label>
      <label style="min-width:170px"><span>${t('exit')}</span><select data-a="exit">${exitOptions(ib.exit)}</select></label>${egSel}
      <button class="btn small danger" data-a="del">${t('del')}</button></div></div>
      <p class="muted mono">${ib.sni ? 'SNI ' + esc(ib.sni) + ' · ' : ''}${ib.path ? 'path ' + esc(ib.path) + ' · ' : ''}${ib.clients} ${t('clients')}</p></div>`;
  }).join('') : `<div class="card empty">${t('noInbounds')}</div>`;
  el.querySelectorAll('[data-a]').forEach(b => {
    const id = b.closest('[data-id]').dataset.id;
    const h = async () => {
      try {
        if (b.dataset.a === 'en') await api('inbounds/' + id, { method: 'PUT', body: { enabled: b.checked } });
        if (b.dataset.a === 'exit') await api('inbounds/' + id, { method: 'PUT', body: { exit: b.value } });
        if (b.dataset.a === 'egress') await api('inbounds/' + id, { method: 'PUT', body: { egress: b.value } });
        if (b.dataset.a === 'del') { if (!ask(t('confirmDel'))) return; await api('inbounds/' + id, { method: 'DELETE' }); }
        toast('OK');
      } catch (e) { toast(e.message, 6000); }
      load();
    };
    if (b.tagName === 'BUTTON') b.onclick = h; else b.onchange = h;
  });
}
$('#addInboundBtn').onclick = () => {
  const hasCert = S.status && S.status.hasCert;
  const m = modal(`<h3>${t('quick')}</h3><form class="form" id="if">
    <label class="full"><span>${t('preset')}</span><select name="preset">${PRESETS.map(([v, l]) => `<option value="${v}" ${!hasCert && ['ws-tls', 'xhttp-tls', 'trojan'].includes(v) ? 'disabled' : ''}>${l}${!hasCert && ['ws-tls', 'xhttp-tls', 'trojan'].includes(v) ? ' — ' + t('needSSL') : ''}</option>`).join('')}</select></label>
    <label><span>${t('name')}</span><input name="remark"></label>
    <label><span>${t('port')}</span><input name="port" type="number" min="1" max="65535"></label>
    <label class="rsni"><span>Reality SNI</span><input name="sni" placeholder="addons.mozilla.org" dir="ltr"></label>
    <label class="rpath hidden"><span>${t('path')}</span><input name="path" dir="ltr"></label>
    <label><span>${t('exit')}</span><select name="exit">${exitOptions(S.nodes.find(n => n.state === 'ready')?.id || '')}</select></label>
    <label class="egsel"><span>${t('egress')}</span><select name="egress"><option value="warp">${t('egWarp')}</option><option value="v6">${t('egV6')}</option></select></label>
    <label class="switch full"><input type="checkbox" name="addAll" checked><span>${t('addAll')}</span></label>
    <p class="err full" id="ifErr"></p>
    <div class="actions full"><button type="button" class="btn" id="ifx">${t('cancel')}</button><button class="btn primary">${t('create')}</button></div></form>`);
  const sel = m.querySelector('[name=preset]');
  const upd = () => { m.querySelector('.rsni').classList.toggle('hidden', sel.value !== 'reality'); m.querySelector('.rpath').classList.toggle('hidden', !['ws-tls', 'xhttp-tls', 'vmess'].includes(sel.value)); };
  const exitSel = m.querySelector('[name=exit]');
  const updEg = () => m.querySelector('.egsel').classList.toggle('hidden', !exitSel.value);
  exitSel.onchange = updEg; updEg();
  sel.onchange = upd; upd();
  m.querySelector('#ifx').onclick = closeModal;
  m.querySelector('#if').onsubmit = async e => {
    e.preventDefault(); const f = new FormData(e.target);
    try {
      const r = await api('inbounds', { method: 'POST', body: { preset: f.get('preset'), remark: f.get('remark'), port: +f.get('port') || 0, sni: f.get('sni'), path: f.get('path'), exit: f.get('exit'), egress: f.get('egress') || 'warp', addAll: !!f.get('addAll') } });
      closeModal(); if (r.warning) toast(r.warning, 6000); load();
    } catch (er) { m.querySelector('#ifErr').textContent = er.message; }
  };
};

// ---------- clients ----------
function renderClients() {
  const el = $('#clientList');
  el.innerHTML = S.clients.length ? S.clients.map(c => {
    const used = c.up + c.down, pct = c.limitBytes ? Math.min(100, used / c.limitBytes * 100) : 0;
    const stp = !c.enabled ? `<span class="pill gray">${t('off')}</span>` : c.reason ? `<span class="pill bad">${t(c.reason)}</span>` : `<span class="pill ok">${t('active')}</span>`;
    return `<div class="client" data-id="${c.id}"><div><div class="name">${esc(c.name)} ${stp}</div><div class="muted small">${c.inbounds.length} ${t('inbounds')}</div></div>
      <div><div class="muted small">${t('used')}: ${fmtB(used)} / ${c.limitBytes ? fmtB(c.limitBytes) : t('unlimited')}</div>${c.limitBytes ? `<div class="bar"><i style="width:${pct}%"></i></div>` : ''}</div>
      <div class="muted small">${t('expires')}: ${date(c.expiry)}</div>
      <div class="actions"><button class="btn small primary" data-a="links">${t('links')}</button><button class="btn small" data-a="edit">${t('edit')}</button>
      <button class="btn small" data-a="tog">${c.enabled ? t('disable') : t('enable')}</button><button class="btn small" data-a="reset">${t('resetTraffic')}</button>
      <button class="btn small danger" data-a="del">${t('del')}</button></div></div>`;
  }).join('') : `<div class="empty">${t('noClients')}</div>`;
  el.querySelectorAll('[data-a]').forEach(b => b.onclick = async () => {
    const id = b.closest('[data-id]').dataset.id, c = S.clients.find(x => x.id === id);
    try {
      if (b.dataset.a === 'links') return showLinks(c);
      if (b.dataset.a === 'edit') return clientForm(c);
      if (b.dataset.a === 'tog') await api('clients/' + id, { method: 'PUT', body: { enabled: !c.enabled } });
      if (b.dataset.a === 'reset') await api('clients/' + id, { method: 'PUT', body: { resetTraffic: true } });
      if (b.dataset.a === 'del') { if (!ask(t('confirmDel'))) return; await api('clients/' + id, { method: 'DELETE' }); }
    } catch (e) { toast(e.message, 6000); }
    load();
  });
}
function showLinks(c) {
  const rows = c.links.map((l, i) => `<div class="linkrow"><b>${esc(l.remark)}</b><span class="mono">${esc(l.link)}</span><div class="actions"><button class="btn small" data-c="${i}">${t('copy')}</button><button class="btn small" data-q="${i}">QR</button></div></div>`).join('');
  const m = modal(`<h3>${esc(c.name)}</h3><div class="linkrow"><b>${t('sub')}</b><span class="mono">${esc(c.subUrl)}</span><div class="actions"><button class="btn small primary" id="sc">${t('copy')}</button><button class="btn small" id="sq">QR</button></div></div>${rows}<div class="actions"><button class="btn wide" id="lx">${t('close')}</button></div>`);
  m.querySelector('#sc').onclick = () => copy(c.subUrl); m.querySelector('#sq').onclick = () => qr(c.subUrl, c.name);
  m.querySelectorAll('[data-c]').forEach(b => b.onclick = () => copy(c.links[+b.dataset.c].link));
  m.querySelectorAll('[data-q]').forEach(b => b.onclick = () => qr(c.links[+b.dataset.q].link, c.links[+b.dataset.q].remark));
  m.querySelector('#lx').onclick = closeModal;
}
function clientForm(c) {
  const edit = !!c;
  const daysLeft = c && c.expiry ? Math.max(1, Math.ceil((c.expiry - Date.now() / 1000) / 86400)) : 0;
  const m = modal(`<h3>${edit ? t('edit') : t('addClient')}</h3><form class="form" id="cf">
    <label class="full"><span>${t('name')}</span><input name="name" required pattern="[A-Za-z0-9._@\\-]{1,32}" dir="ltr" value="${esc(c ? c.name : '')}"></label>
    <label><span>${t('days')}</span><input name="days" type="number" min="0" value="${edit ? daysLeft : 30}"></label>
    <label><span>${t('limitGb')}</span><input name="gb" type="number" min="0" step="0.1" value="${edit ? +(c.limitBytes / 1073741824).toFixed(2) : 0}"></label>
    <div class="checks">${S.inbounds.map(ib => `<label class="switch"><input type="checkbox" name="ib" value="${ib.id}" ${(!edit || c.inbounds.includes(ib.id)) ? 'checked' : ''}><span>${esc(ib.remark)} <span class="muted">:${ib.port}</span></span></label>`).join('')}</div>
    <p class="err full" id="cfErr"></p>
    <div class="actions full"><button type="button" class="btn" id="cfx">${t('cancel')}</button><button class="btn primary">${edit ? t('save') : t('create')}</button></div></form>`);
  m.querySelector('#cfx').onclick = closeModal;
  m.querySelector('#cf').onsubmit = async e => {
    e.preventDefault(); const f = new FormData(e.target);
    const body = { name: f.get('name'), days: +f.get('days') || 0, limitGb: +f.get('gb') || 0, inbounds: f.getAll('ib') };
    if (edit && body.days === daysLeft) delete body.days;
    try { const r = await api(edit ? 'clients/' + c.id : 'clients', { method: edit ? 'PUT' : 'POST', body }); closeModal(); if (r.warning) toast(r.warning, 6000); load(); }
    catch (er) { m.querySelector('#cfErr').textContent = er.message; }
  };
}
$('#addClientBtn').onclick = () => clientForm(null);

applyLang();
api('status').then(s => { S.status = s; start(); }).catch(() => showLogin());

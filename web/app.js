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
    egAll: 'Everything via WARP (IPv4)', bAll: 'All WARP', gWarp: 'YouTube & Google via WARP', bG: 'YouTube→WARP',
    gWarpHint: 'Fixes "not available in your country" on YouTube: Google often places the node IPv6 in another country.',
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
    egAll: 'همه از WARP (IPv4)', bAll: 'همه WARP', gWarp: 'یوتیوب و گوگل از WARP', bG: 'یوتیوب←WARP',
    gWarpHint: 'برای خطای «در کشور شما در دسترس نیست» یوتیوب: گوگل گاهی IPv6 نود را مال کشور دیگری می‌داند.',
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

// 0.2.3: XRay One's look (themes, language picker, dashboard)
Object.assign(T.en, {
  dash: 'Dashboard', coreStatus: 'Xray status', coreVersion: 'Xray version', running: 'Running', stopped: 'Stopped', notInstalled: 'Not installed',
  trafficTotal: 'Total traffic', online: 'online',
  themeT: 'Theme', thPal: 'Colour', thP_classic: 'Classic', thP_x1: 'X1', thP_x1v: 'X1 Violet', thP_x1m: 'X1 Mint', thMode: 'Mode',
  thM_auto: 'Auto', thM_light: 'Light', thM_dark: 'Dark', thM_black: 'Black', thHc: 'High contrast', langT: 'Language', langQ: 'Search',
  resTitle: 'Server status', cpuLbl: 'CPU', ramLbl: 'RAM', swapLbl: 'Swap', diskLbl: 'Disk', noSwap: 'no swap',
  liveTitle: 'Live server traffic', dlLbl: 'Download', ulLbl: 'Upload', dailyTitle: 'Daily server traffic', d7: '7 days', dMonthLbl: 'Month', dSince: 'Counting since',
  gNodesTitle: 'Nodes', gOpen: 'Open', gCountries: 'Countries', gWarpOn: 'Active', gWarpOff: 'Off', gWarpPart: 'Partly down', gWarpNone: 'No node yet',
  gWarpSub: '{a} of {b} nodes · IPv4 out via WARP', ccNone: 'No country ticked', ccSub: '{a} of {b} connected',
  uptime: 'Uptime', loadLbl: 'Load 1 / 5 / 15 min', cpuInfo: 'Processor', conns: 'Connections', netBoot: 'Network since boot', osLbl: 'System', ipv4Lbl: 'IPv4', ipv6Lbl: 'IPv6',
  sixrayVer: 'SixRay', cores: 'cores', noIPv6: 'no IPv6!', total: 'Total', liveIdle: 'No traffic right now.'
});
Object.assign(T.fa, {
  dash: 'داشبورد', coreStatus: 'وضعیت Xray', coreVersion: 'نسخه Xray', running: 'در حال اجرا', stopped: 'متوقف', notInstalled: 'نصب نیست',
  trafficTotal: 'ترافیک کل', online: 'آنلاین',
  themeT: 'تم', thPal: 'رنگ', thP_classic: 'کلاسیک', thP_x1: 'X1', thP_x1v: 'X1 بنفش', thP_x1m: 'X1 نعنایی', thMode: 'حالت',
  thM_auto: 'خودکار', thM_light: 'روشن', thM_dark: 'تاریک', thM_black: 'مشکی', thHc: 'کنتراست بالا', langT: 'زبان', langQ: 'جستجو',
  resTitle: 'وضعیت سرور', cpuLbl: 'CPU', ramLbl: 'RAM', swapLbl: 'Swap', diskLbl: 'دیسک', noSwap: 'بدون swap',
  liveTitle: 'مصرف لحظه‌ای سرور', dlLbl: 'دانلود', ulLbl: 'آپلود', dailyTitle: 'مصرف روزانه سرور', d7: '۷ روز', dMonthLbl: 'ماه', dSince: 'شمارش از',
  gNodesTitle: 'نودها', gOpen: 'باز کردن', gCountries: 'کشورها', gWarpOn: 'فعال', gWarpOff: 'خاموش', gWarpPart: 'بعضی قطع', gWarpNone: 'هنوز نودی نیست',
  gWarpSub: '{a} از {b} نود · خروجی IPv4 از WARP', ccNone: 'کشوری انتخاب نشده', ccSub: '{a} از {b} وصل',
  uptime: 'آپتایم', loadLbl: 'لود ۱ / ۵ / ۱۵ دقیقه', cpuInfo: 'پردازنده', conns: 'اتصال‌ها', netBoot: 'شبکه از زمان روشن شدن', osLbl: 'سیستم', ipv4Lbl: 'IPv4', ipv6Lbl: 'IPv6',
  sixrayVer: 'SixRay', cores: 'هسته', noIPv6: 'IPv6 ندارد!', total: 'کل', liveIdle: 'الان ترافیکی نیست.'
});
const LANGS = [['en', 'English', 'English', false], ['fa', 'فارسی', 'Persian', true]];
if (!T[lang]) lang = 'en';
const tf = (k, o) => t(k).replace(/\{(\w+)\}/g, (_, x) => o[x] ?? '');

// a "?" with a short explanation next to a card's or page's title (as in XRay One)
function qm(key) { return `<span class="qm" tabindex="0" role="note" aria-label="${esc(t(key))}" data-tip="${esc(t(key))}">?</span>`; }
document.addEventListener('click', e => { const q = e.target.closest('.qm'); if (q) { e.preventDefault(); q.focus(); } });
function hintify(root) {
  if (!root || !root.querySelectorAll) return;
  const els = root.matches && root.matches('[data-hint]') ? [root] : [...root.querySelectorAll('[data-hint]')];
  els.forEach(el => {
    const k = el.dataset.hint, box = el.closest('.card, #modalCard, .view'), h = box && box.querySelector(box.matches('.view') ? 'h2' : 'h3');
    const q = document.createElement('span'); q.className = 'hq'; q.dataset.qm = k; q.innerHTML = qm(k);
    if (h) { if (!h.querySelector(`[data-qm="${k}"]`)) h.appendChild(q); el.remove(); } else el.replaceWith(q);
  });
}
new MutationObserver(ms => ms.forEach(m => m.addedNodes.forEach(n => n.nodeType === 1 && hintify(n)))).observe(document.documentElement, { childList: true, subtree: true });
hintify(document.body);

function applyLang() {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'fa' ? 'rtl' : 'ltr';
  document.querySelectorAll('[data-t]').forEach(e => e.textContent = t(e.dataset.t));
  document.querySelectorAll('[data-qm]').forEach(e => e.innerHTML = qm(e.dataset.qm));
  $('#themeBtn').title = t('themeT');
  langPickers.forEach(p => p.set(lang, t('langT'), t('langQ')));
}
const langPickers = [...document.querySelectorAll('.lang-slot')].map(slot => XOLang.mount(slot, LANGS, lang, l => {
  lang = l; localStorage.setItem('sixray-lang', l); applyLang(); render(); if (daily.last) drawDaily(daily.last); if (usage.last) drawDaily(usage.last, UOPT); if (srv.last) renderServer(srv.last);
}, t('langT')));

// ---------- theme picker (palette, mode, high contrast; kept in this browser) ----------
function renderThemePop() {
  const c = xoTheme.get(), pop = $('#thPop');
  pop.innerHTML = `<div class="lbl">${t('thPal')}</div>
    <div class="thsw">${XO_PALS.map(([k, col]) => `<button type="button" data-pal="${k}" title="${esc(t('thP_' + k))}" class="${c.pal === k && !c.acc ? 'on' : ''}" style="background:${col}"></button>`).join('')}</div>
    <div class="lbl">${t('thMode')}</div>
    <div class="thmode">${['auto', 'light', 'dark', 'black'].map(m => `<button type="button" data-mode="${m}" class="${c.mode === m ? 'on' : ''}">${t('thM_' + m)}</button>`).join('')}</div>
    <div class="throw"><label><input type="checkbox" id="thHc"${c.hc ? ' checked' : ''}> ${t('thHc')}</label></div>`;
}
$('#themeBtn').onclick = e => { e.stopPropagation(); const pop = $('#thPop'); if (pop.classList.toggle('hidden')) return; renderThemePop(); };
$('#thPop').addEventListener('click', e => {
  e.stopPropagation();
  const b = e.target.closest('button'); if (!b) return;
  if (b.dataset.pal) xoTheme.set({ pal: b.dataset.pal, acc: '' });
  else if (b.dataset.mode) xoTheme.set({ mode: b.dataset.mode });
  renderThemePop();
});
$('#thPop').addEventListener('change', e => { if (e.target.id === 'thHc') xoTheme.set({ hc: e.target.checked }); });
document.addEventListener('click', () => $('#thPop').classList.add('hidden'));
document.addEventListener('keydown', e => { if (e.key === 'Escape') $('#thPop').classList.add('hidden'); });
// charts use the theme's colours: draw them again when it changes
xoTheme.onChange(() => { if (live.pts.length) { drawLive(); drawSpark(); drawRes(); } if (daily.last) drawDaily(daily.last); if (usage.last) drawDaily(usage.last, UOPT); });

// ---------- api / helpers ----------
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
function showLogin() { $('#app').classList.add('hidden'); $('#login').classList.remove('hidden'); liveSync(); }
$('#loginForm').onsubmit = async e => {
  e.preventDefault(); const f = new FormData(e.target);
  try { await api('login', { method: 'POST', body: { user: f.get('user'), pass: f.get('pass') } }); $('#loginErr').textContent = ''; start(); }
  catch (er) { $('#loginErr').textContent = er.message; }
};
$('#logoutBtn').onclick = async () => { await api('logout', { method: 'POST' }).catch(() => {}); showLogin(); };

// ---------- state + navigation (the open page lives in the address: #nodes) ----------
const views = ['dash', 'inbounds', 'clients', 'nodes', 'ipbank'];
let S = { status: null, nodes: [], inbounds: [], clients: [] }, view = views.includes(location.hash.slice(1)) ? location.hash.slice(1) : 'dash';
function goView(v) {
  view = views.includes(v) ? v : 'dash';
  if (location.hash.slice(1) !== view) history.replaceState(null, '', view === 'dash' ? location.pathname + location.search : '#' + view);
  render(); load();
}
document.querySelectorAll('#tabs button, [data-go]').forEach(b => b.onclick = () => { goView(b.dataset.view || b.dataset.go); scrollTo(0, 0); });
window.addEventListener('hashchange', () => { if (location.hash.slice(1) !== view) goView(location.hash.slice(1)); });

async function load() {
  try {
    const [status, nodes, inbounds, clients] = await Promise.all([api('status'), api('nodes'), api('inbounds'), api('clients')]);
    clients.forEach(c => { c.inbounds = c.inbounds || []; c.links = c.links || []; });
    S = { status, nodes, inbounds, clients }; render();
  } catch (e) { if (e.message !== 'login') toast(e.message); }
}
function start() { $('#login').classList.add('hidden'); $('#app').classList.remove('hidden'); applyLang(); render(); load(); setTimeout(loadSM, 0); clearInterval(window._lt); window._lt = setInterval(load, 10000); }

function render() {
  document.querySelectorAll('#tabs button').forEach(b => b.classList.toggle('active', b.dataset.view === view));
  document.querySelectorAll('.view').forEach(v => v.classList.toggle('hidden', v.id !== 'view-' + view));
  liveSync();
  if (view === 'dash' && !daily.loaded && !$('#app').classList.contains('hidden')) { daily.loaded = true; loadDaily().catch(() => (daily.loaded = false)); }
  if (view === 'dash' && !usage.loaded && !$('#app').classList.contains('hidden')) { usage.loaded = true; loadUsage().catch(() => (usage.loaded = false)); }
  if (!S.status) return;
  renderDash(); renderNodes(); renderInbounds(); renderClients();
  if (view === 'ipbank' && typeof ibOnShow === 'function') ibOnShow();
  if (SM) renderSM();
}

// ---------- dashboard ----------
// a number in a card rolls to its new value instead of jumping
function countTo(el, text) {
  const num = s => { const m = /^([\d.]+)(.*)$/.exec(s || ''); return m ? [parseFloat(m[1]), m[2], (m[1].split('.')[1] || '').length] : null; };
  const a = num(el.textContent), b = num(text);
  cancelAnimationFrame(el._raf);
  if (!a || !b || a[1] !== b[1] || a[0] === b[0] || matchMedia('(prefers-reduced-motion: reduce)').matches) { el.textContent = text; return; }
  const t0 = performance.now(), dur = 700;
  const step = now => { const k = Math.min(1, (now - t0) / dur), e = 1 - Math.pow(1 - k, 3);
    el.textContent = k < 1 ? (a[0] + (b[0] - a[0]) * e).toFixed(b[2]) + b[1] : text; if (k < 1) el._raf = requestAnimationFrame(step); };
  el._raf = requestAnimationFrame(step);
}
function renderDash() {
  const s = S.status, c = s.core || {};
  $('#panelVer').textContent = 'v' + s.version;
  const ok = c.installed && c.active;
  $('#coreDot').className = 'dot' + (ok ? '' : ' bad');
  $('#coreDot').title = 'Xray: ' + (!c.installed ? t('notInstalled') : ok ? t('running') : t('stopped'));
  $('#sDot').classList.toggle('bad', !ok);
  $('#sStatus').textContent = !c.installed ? t('notInstalled') : ok ? t('running') : t('stopped');
  $('#sStatus').style.color = ok ? 'var(--ok)' : 'var(--warn)';
  $('#sService').textContent = c.installed ? 'sixray-xray · ' + (c.state || '?') : '';
  $('#sVersion').textContent = c.installed && c.version ? c.version : '—';
  $('#sPanel').textContent = t('sixrayVer') + ' v' + s.version;
  countTo($('#sClients'), String(s.clients));
  $('#sInbounds').textContent = `${s.inbounds} ${t('inbounds')} · ${s.clientsOnline || 0} ${t('online')}`;
  countTo($('#sTraffic'), fmtB(s.up + s.down));
  $('#sUpDown').innerHTML = '<bdi dir="ltr">↑ ' + fmtB(s.up) + '</bdi><br><bdi dir="ltr">↓ ' + fmtB(s.down) + '</bdi>';
  $('#allSubUrl').textContent = s.allSub;
  const ae = $('#applyErr'); ae.classList.toggle('hidden', !s.applyError); ae.textContent = s.applyError || '';
  renderGlance();
}
// nodes, WARP and countries at a glance
function renderGlance() {
  const ns = S.nodes, now = Date.now() / 1000;
  const on = ns.filter(n => n.online).length;
  $('#gNodesCount').textContent = on + ' / ' + ns.length;
  $('#gNodeList').innerHTML = ns.length ? ns.slice(0, 8).map(n => {
    const a = n.agent || {}, ready = n.state === 'ready';
    const st = ready ? `<span class="pill ${n.online ? 'ok' : 'bad'}">${n.online ? t('online') : t('offline')}${n.lastSeen ? ' · ' + ago(n.lastSeen) : ''}</span>` : `<span class="pill gray">${esc(n.state)}</span>`;
    const w = !n.agent ? '' : `<span class="pill ${a.warpOk ? 'ok' : 'bad'}">WARP</span>`;
    const cc = (n.countries || []).length ? `<span class="pill gray">${(n.countries || []).map(flag).join('')} ${(n.countries || []).length}</span>` : '';
    return `<div class="gsrv"><span class="dot ${n.online ? '' : (ready ? 'bad' : 'gray')}"></span><b>${esc(n.name)}</b>
      <span class="muted small mono">${esc((n.transport || '').toUpperCase())}${n.test && n.test.pingMs ? ' · ' + n.test.pingMs.toFixed(0) + ' ms' : ''}</span><span class="gmeta">${w}${cc}${st}</span></div>`;
  }).join('') + (ns.length > 8 ? `<div class="muted small">+${ns.length - 8}</div>` : '') : `<p class="muted gempty">${t('noNodes')}</p>`;
  // WARP: every node's own WARP (IPv4 egress)
  const withAgent = ns.filter(n => n.agent), wok = withAgent.filter(n => n.agent.warpOk).length;
  const ws = !withAgent.length ? ['', t('gWarpNone'), true] : wok === withAgent.length ? ['', t('gWarpOn'), false] : wok ? [' bad', t('gWarpPart'), false] : [' bad', t('gWarpOff'), false];
  $('#gWarpSt').innerHTML = ws[2] ? `<span class="muted">${ws[1]}</span>` : `<span class="sdot${ws[0]}"></span>${ws[1]}`;
  $('#gWarpSub').textContent = withAgent.length ? tf('gWarpSub', { a: wok, b: withAgent.length }) + (withAgent.length === 1 && withAgent[0].agent.warpIp ? ' · ' + withAgent[0].agent.warpIp : '') : '';
  // countries (Psiphon) over all nodes
  const list = [];
  ns.forEach(n => (n.countries || []).forEach(cc => list.push([cc, ((n.agent && n.agent.cfon) || {})[cc], n.name])));
  const cok = list.filter(x => x[1] && x[1].ok).length;
  $('#gCcSt').innerHTML = list.length ? `<span class="sdot${cok ? '' : ' bad'}"></span>${tf('ccSub', { a: cok, b: list.length })}` : `<span class="muted">${t('ccNone')}</span>`;
  $('#gCcList').innerHTML = list.map(([cc, c, nn]) => `<span class="pill ${!c ? 'gray' : c.ok ? 'ok' : (ccBusy(c) ? 'gray' : 'bad')}" title="${esc(nn)}${c && c.ip ? ' · ' + esc(c.ip) : ''}">${flag(cc)} ${cc}</span>`).join('');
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

// ---------- server status + live charts (polled every 2 s while the dashboard is on screen) ----------
const live = { pts: [], timer: 0, n: 0 }, srv = { last: null };
const fmtRate = n => fmtB(n) + '/s';
function liveWanted() { return view === 'dash' && document.visibilityState === 'visible' && !$('#app').classList.contains('hidden'); }
function liveSync() {
  if (liveWanted() && !live.timer) { live.timer = setInterval(liveTick, 2000); liveTick(); }
  else if (!liveWanted() && live.timer) { clearInterval(live.timer); live.timer = 0; }
}
document.addEventListener('visibilitychange', liveSync);
async function liveTick() {
  if (live.busy) return; live.busy = true;
  try {
    const last = live.pts.length ? live.pts[live.pts.length - 1].t : 0, full = !srv.last || live.n++ % 5 === 0;
    const r = await api('server?after=' + last + (full ? '' : '&only=points'));
    if (!last) live.pts = []; // first answer: the server's last 3 minutes
    live.pts.push(...(r.points || [])); if (live.pts.length > 90) live.pts.splice(0, live.pts.length - 90);
    const p = live.pts[live.pts.length - 1];
    if (p) { $('#liveRx').textContent = fmtRate(p.rx); $('#liveTx').textContent = fmtRate(p.tx); }
    if (full) srv.last = r;
    drawLive(); drawSpark(); liveRes(); if (full) renderServer(r);
  } catch (e) { /* login or network: the 10 s loop reports it */ }
  live.busy = false;
}
function fmtUp(s) {
  const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  return lang === 'fa' ? (d ? d + ' روز ' : '') + h + ' ساعت ' + (d ? '' : m + ' دقیقه') : (d ? d + 'd ' : '') + h + 'h ' + (d ? '' : m + 'm');
}
function renderServer(r) {
  const g = (el, pct, sub) => {
    const v = Math.max(0, Math.min(100, pct || 0));
    el.querySelector('.val').style.strokeDasharray = `${v} 100`;
    el.querySelector('b').textContent = (v < 10 ? v.toFixed(1) : Math.round(v)) + '%';
    el.classList.toggle('hot', v >= 90);
    if (sub != null) el.querySelector('small').textContent = sub;
  };
  if (r.swapT) g($('#gSwap'), r.swap / r.swapT * 100, memPair(r.swap, r.swapT));
  else { g($('#gSwap'), 0, t('noSwap')); $('#gSwap b').textContent = '—'; }
  if (r.diskT) g($('#gDisk'), r.disk / r.diskT * 100, memPair(r.disk, r.diskT));
  $('#gCpuSub').textContent = r.cores ? r.cores + ' ' + t('cores') : '';
  $('#gCpu').title = (r.cores || '?') + '× ' + (r.cpuModel || '');
  $('#srvHost').textContent = r.host || '';
  const load = (r.load || []).map(x => x.toFixed(2)).join(' · ') || '—';
  const items = [
    [t('uptime'), r.uptime ? fmtUp(r.uptime) : '—'],
    [t('loadLbl'), load],
    [t('conns'), `TCP ${r.tcp ?? '—'} · UDP ${r.udp ?? '—'}`],
    [t('ipv4Lbl'), esc(r.ipv4 || '—'), r.ipv4 ? 'mono' : ''],
    [t('ipv6Lbl'), esc(r.ipv6 || t('noIPv6')), r.ipv6 ? 'mono' : ''],
    [t('osLbl'), esc(r.os || '—')],
  ];
  $('#sysinfo').innerHTML = items.map(([k, v, cls]) => `<div><span class="k">${k}</span><span class="v ${cls === 'mono' ? 'mono' : ''}"${cls === 'title' ? ` title="${v}"` : ''}>${v}</span></div>`).join('');
  $('#netSum').innerHTML = `<span>${t('netBoot')}: <b class="dl">↓ ${fmtB(r.netRx)}</b> · <b class="ul">↑ ${fmtB(r.netTx)}</b></span>`;
}
// y-axis scale in KB/MB/GB with round steps (1, 2, 2.5, 5 × 10^n), 4 lines
function niceScale(max) {
  const units = [['B', 1], ['KB', 1024], ['MB', 1024 ** 2], ['GB', 1024 ** 3], ['TB', 1024 ** 4]];
  max = Math.max(max, 1024);
  let u = units[0]; for (const x of units) if (max >= x[1]) u = x;
  const v = max / u[1] / 4, p = 10 ** Math.floor(Math.log10(v));
  const step = [1, 2, 2.5, 5, 10].map(m => m * p).find(m => m >= v);
  const fmt = i => { if (!i) return '0'; const n = step * i; return (Number.isInteger(n) ? n : +n.toFixed(2)) + ' ' + u[0]; };
  return { top: step * 4 * u[1], ticks: [0, 1, 2, 3, 4].map(i => ({ v: step * i * u[1], label: fmt(i) })) };
}
const cDL = () => xoTheme.v('--dl', '#27ae60'), cUL = () => xoTheme.v('--ul', '#e5484d'), cMut = () => xoTheme.v('--muted', '#888');
function alpha(col, a) {
  const m = /^#([0-9a-f]{6})$/i.exec(col);
  if (m) { const n = parseInt(m[1], 16); return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`; }
  return `color-mix(in srgb, ${col} ${Math.round(a * 100)}%, transparent)`;
}
function drawLive() {
  const c = $('#liveChart'), r = devicePixelRatio, W = c.clientWidth, H = c.clientHeight || 150;
  if (!W) return;
  c.width = W * r; c.height = H * r; const x = c.getContext('2d'); x.scale(r, r); x.clearRect(0, 0, W, H);
  const padL = 58, padR = 58, padT = 8, padB = 8, w = W - padL - padR, h = H - padT - padB;
  const sc = niceScale(Math.max(0, ...live.pts.map(p => Math.max(p.rx, p.tx))));
  x.font = '11px Vazirmatn, sans-serif'; x.textBaseline = 'middle';
  for (const tk of sc.ticks) {
    const Y = padT + h - (tk.v / sc.top) * h;
    x.strokeStyle = 'rgba(128,128,128,.16)'; x.lineWidth = 1; x.setLineDash(tk.v ? [3, 4] : []); x.beginPath(); x.moveTo(padL, Y); x.lineTo(padL + w, Y); x.stroke();
    x.fillStyle = cMut(); x.textAlign = 'right'; x.fillText(tk.label + '/s', padL - 6, Y); x.textAlign = 'left'; x.fillText(tk.label + '/s', padL + w + 6, Y);
  }
  x.setLineDash([]);
  const step = w / 89, X = i => padL + w - (live.pts.length - 1 - i) * step, Y = v => padT + h - (v / sc.top) * h;
  live.geo = { padL, w, step, n: live.pts.length };
  const path = k => { x.beginPath(); live.pts.forEach((p, i) => {
    if (!i) return x.moveTo(X(i), Y(p[k]));
    const px = X(i - 1), py = Y(live.pts[i - 1][k]), cx = (px + X(i)) / 2; x.bezierCurveTo(cx, py, cx, Y(p[k]), X(i), Y(p[k])); }); };
  const line = (k, col) => {
    if (!live.pts.length) return;
    path(k); x.lineTo(X(live.pts.length - 1), padT + h); x.lineTo(X(0), padT + h); x.closePath();
    const g = x.createLinearGradient(0, padT, 0, padT + h); g.addColorStop(0, alpha(col, .28)); g.addColorStop(1, alpha(col, 0));
    x.fillStyle = g; x.fill();
    path(k); x.strokeStyle = col; x.lineWidth = 2; x.lineJoin = 'round'; x.shadowColor = alpha(col, .45); x.shadowBlur = 8; x.stroke(); x.shadowBlur = 0;
    const last = live.pts[live.pts.length - 1]; x.beginPath(); x.arc(X(live.pts.length - 1), Y(last[k]), 3, 0, 7); x.fillStyle = col; x.fill();
  };
  line('rx', cDL()); line('tx', cUL());
  if (live.hover != null && live.pts[live.hover]) {
    const hx = X(live.hover); x.strokeStyle = 'rgba(128,128,128,.5)'; x.lineWidth = 1; x.beginPath(); x.moveTo(hx, padT); x.lineTo(hx, padT + h); x.stroke();
    for (const [k, col] of [['rx', cDL()], ['tx', cUL()]]) { x.beginPath(); x.arc(hx, Y(live.pts[live.hover][k]), 4, 0, 7); x.fillStyle = col; x.fill(); }
  }
}
// hover on a chart: a line and the values at that moment
function chartHover(canvas, tipEl, geoKey, hoverKey, draw, html) {
  const off = () => { live[hoverKey] = null; tipEl.classList.add('hidden'); if (live.pts.length) draw(); };
  canvas.addEventListener('mousemove', e => {
    const g = live[geoKey]; if (!g || !g.n) return off();
    const rc = canvas.getBoundingClientRect(), mx = e.clientX - rc.left;
    const i = Math.round(g.n - 1 - (g.padL + g.w - mx) / g.step);
    if (i < 0 || i >= g.n || mx < g.padL || mx > g.padL + g.w) return off();
    live[hoverKey] = i; draw();
    const ago = (g.n - 1 - i) * 2;
    tipEl.innerHTML = html((g.pts || live.pts)[i]) + (ago ? ` <span class="muted">−${ago}s</span>` : '');
    tipEl.classList.remove('hidden');
    const tx = Math.min(Math.max(mx - tipEl.offsetWidth / 2, 0), rc.width - tipEl.offsetWidth); tipEl.style.left = tx + 'px';
  });
  canvas.addEventListener('mouseleave', off);
}
chartHover($('#liveChart'), $('#liveTip'), 'geo', 'hover', drawLive, p => `<span class="dl">↓ ${fmtRate(p.rx)}</span> · <span class="ul">↑ ${fmtRate(p.tx)}</span>`);
// small total-speed line in the traffic card
function drawSpark() {
  const c = $('#sSpark'); if (!c || !c.clientWidth) return;
  const r = devicePixelRatio, W = c.clientWidth, H = c.clientHeight; c.width = W * r; c.height = H * r;
  const x = c.getContext('2d'); x.scale(r, r);
  const pts = live.pts.slice(-40).map(p => p.rx + p.tx); if (pts.length < 2) return;
  const mx = Math.max(1, ...pts), X = i => (i / (pts.length - 1)) * W, Y = v => H - 2 - (v / mx) * (H - 4);
  x.beginPath(); pts.forEach((v, i) => (i ? x.lineTo(X(i), Y(v)) : x.moveTo(X(i), Y(v))));
  const col = xoTheme.v('--accent', '#2f6f5e'); x.strokeStyle = col; x.lineWidth = 1.6; x.lineJoin = 'round'; x.stroke();
  x.lineTo(W, H); x.lineTo(0, H); x.closePath(); const g = x.createLinearGradient(0, 0, 0, H); g.addColorStop(0, alpha(col, .25)); g.addColorStop(1, alpha(col, 0)); x.fillStyle = g; x.fill();
}
addEventListener('resize', () => { if (live.pts.length) { drawLive(); drawSpark(); drawRes(); } });
// CPU / RAM gauges and chart, from the same points
const cCPU = () => xoTheme.v('--cpu', '#3d8bfd'), cRAM = () => xoTheme.v('--ram', '#f0902a');
const memPct = p => (p.memT ? (p.mem / p.memT) * 100 : 0);
function memPair(u, tot) {
  const [n, d] = tot >= 1024 ** 3 ? ['GB', 1024 ** 3] : ['MB', 1024 ** 2];
  const f = v => { v /= d; return v >= 100 ? Math.round(v) : v.toFixed(1); };
  return `${f(u)} / ${f(tot)} ${n}`;
}
function liveRes() {
  const d = live.pts[live.pts.length - 1]; if (!d) return;
  const gauge = (el, pct, sub) => {
    const v = Math.max(0, Math.min(100, pct || 0));
    el.querySelector('.val').style.strokeDasharray = `${v} 100`;
    el.querySelector('b').textContent = (v < 10 ? v.toFixed(1) : Math.round(v)) + '%';
    el.classList.toggle('hot', v >= 90);
    if (sub != null) el.querySelector('small').textContent = sub;
  };
  gauge($('#gCpu'), d.cpu);
  if (d.memT) gauge($('#gRam'), memPct(d), memPair(d.mem, d.memT));
  drawRes();
}
function drawRes() {
  const c = $('#resChart'), r = devicePixelRatio, W = c.clientWidth, H = c.clientHeight || 150;
  if (!W) return;
  const pts = live.pts.filter(p => p.memT);
  c.width = W * r; c.height = H * r; const x = c.getContext('2d'); x.scale(r, r); x.clearRect(0, 0, W, H);
  const padL = 40, padR = 40, padT = 8, padB = 8, w = W - padL - padR, h = H - padT - padB;
  x.font = '11px Vazirmatn, sans-serif'; x.textBaseline = 'middle';
  for (const v of [0, 25, 50, 75, 100]) {
    const Y = padT + h - (v / 100) * h;
    x.strokeStyle = 'rgba(128,128,128,.16)'; x.lineWidth = 1; x.setLineDash(v ? [3, 4] : []); x.beginPath(); x.moveTo(padL, Y); x.lineTo(padL + w, Y); x.stroke();
    x.fillStyle = cMut(); x.textAlign = 'right'; x.fillText(v + '%', padL - 6, Y); x.textAlign = 'left'; x.fillText(v + '%', padL + w + 6, Y);
  }
  x.setLineDash([]);
  const step = w / 89, X = i => padL + w - (pts.length - 1 - i) * step, Y = v => padT + h - (Math.max(0, Math.min(100, v)) / 100) * h;
  live.rgeo = { padL, w, step, n: pts.length, pts };
  const val = { cpu: p => p.cpu || 0, ram: memPct };
  const path = f => { x.beginPath(); pts.forEach((p, i) => {
    if (!i) return x.moveTo(X(i), Y(f(p)));
    const px = X(i - 1), py = Y(f(pts[i - 1])), cx = (px + X(i)) / 2; x.bezierCurveTo(cx, py, cx, Y(f(p)), X(i), Y(f(p))); }); };
  const line = (f, col) => {
    if (!pts.length) return;
    path(f); x.lineTo(X(pts.length - 1), padT + h); x.lineTo(X(0), padT + h); x.closePath();
    const g = x.createLinearGradient(0, padT, 0, padT + h); g.addColorStop(0, alpha(col, .24)); g.addColorStop(1, alpha(col, 0));
    x.fillStyle = g; x.fill();
    path(f); x.strokeStyle = col; x.lineWidth = 2; x.lineJoin = 'round'; x.shadowColor = alpha(col, .45); x.shadowBlur = 8; x.stroke(); x.shadowBlur = 0;
    const last = pts[pts.length - 1]; x.beginPath(); x.arc(X(pts.length - 1), Y(f(last)), 3, 0, 7); x.fillStyle = col; x.fill();
  };
  line(val.ram, cRAM()); line(val.cpu, cCPU());
  if (live.rhover != null && pts[live.rhover]) {
    const hx = X(live.rhover); x.strokeStyle = 'rgba(128,128,128,.5)'; x.lineWidth = 1; x.beginPath(); x.moveTo(hx, padT); x.lineTo(hx, padT + h); x.stroke();
    for (const [f, col] of [[val.cpu, cCPU()], [val.ram, cRAM()]]) { x.beginPath(); x.arc(hx, Y(f(pts[live.rhover])), 4, 0, 7); x.fillStyle = col; x.fill(); }
  }
}
chartHover($('#resChart'), $('#resTip'), 'rgeo', 'rhover', drawRes, p => `<span class="cpu">CPU ${(p.cpu || 0).toFixed(1)}%</span> · <span class="ram">RAM ${Math.round(memPct(p))}%${p.memT ? ` (${fmtB(p.mem)})` : ''}</span>`);

// daily server traffic (week or month)
const daily = { month: '', mode: localStorage.getItem('sixray-daily') || 'month' };
async function loadDaily(shift) {
  if (shift && daily.month) { const [y, m] = daily.month.split('-').map(Number); const d = new Date(y, m - 1 + shift, 1); daily.month = d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0'); }
  const wk = daily.mode === 'week';
  document.querySelectorAll('#dMode button').forEach(b => b.classList.toggle('primary', b.dataset.m === daily.mode));
  $('#dNav').classList.toggle('hidden', wk);
  const r = await api('traffic/daily' + (wk ? '?days=7' : daily.month ? '?month=' + daily.month : ''));
  if (!wk) { daily.month = r.month; $('#dMonth').textContent = r.month; }
  daily.last = r; drawDaily(r);
}
function drawDaily(r, o) {
  o = o || { sum: '#dSum', chart: '#dailyChart', g: 'gD' };
  const DL = cDL(), UL = cUL();
  const bd = v => `<bdi dir="ltr">${v}</bdi>`;
  $(o.sum).innerHTML = `<span style="color:${DL}">↓ ${t('dlLbl')} ${bd(fmtB(r.rx))}</span> · <span style="color:${UL}">↑ ${t('ulLbl')} ${bd(fmtB(r.tx))}</span> · ${t('total')} ${bd(fmtB(r.rx + r.tx))}` + (r.since ? ` · ${t('dSince')} ${bd(r.since)}` : '');
  const W = 760, H = 230, padL = 62, padR = 8, padT = 10, padB = 24, w = W - padL - padR, h = H - padT - padB;
  const sc = niceScale(Math.max(0, ...r.days.map(d => d.rx + d.tx))), n = r.days.length, slot = w / n;
  const bw = Math.min(slot * 0.62, 34);
  let g = `<defs><linearGradient id="${o.g}l" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${DL}"/><stop offset="1" stop-color="${DL}" stop-opacity=".55"/></linearGradient>
    <linearGradient id="${o.g}u" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${UL}"/><stop offset="1" stop-color="${UL}" stop-opacity=".7"/></linearGradient></defs>`;
  g += sc.ticks.map(tk => { const Y = padT + h - (tk.v / sc.top) * h;
    return `<line x1="${padL}" x2="${W - padR}" y1="${Y}" y2="${Y}" stroke="rgba(128,128,128,.18)"${tk.v ? ' stroke-dasharray="3 4"' : ''}/><text x="${padL - 6}" y="${Y + 4}" text-anchor="end" class="ax">${tk.label}</text>`; }).join('');
  g += r.days.map((d, i) => {
    const cx = padL + slot * i + slot / 2, hr = (d.rx / sc.top) * h, ht = (d.tx / sc.top) * h, today = d.date === r.today;
    const yb = padT + h - hr, rad = Math.min(4, bw / 3);
    return `<g><title>${d.date}\n↓ ${t('dlLbl')} ${fmtB(d.rx)}\n↑ ${t('ulLbl')} ${fmtB(d.tx)}</title>
      <rect x="${cx - slot / 2}" y="${padT}" width="${slot}" height="${h}" fill="${today ? 'rgba(128,128,128,.10)' : 'transparent'}"/>
      ${hr > 0 ? `<rect class="b" x="${cx - bw / 2}" y="${yb}" width="${bw}" height="${hr}" rx="${ht > 0.5 ? 0 : rad}" fill="url(#${o.g}l)"/>` : ''}
      ${ht > 0 ? `<path class="b" d="M${cx - bw / 2},${yb}v${-Math.max(0, ht - rad)}q0,${-rad} ${rad},${-rad}h${bw - 2 * rad}q${rad},0 ${rad},${rad}v${Math.max(0, ht - rad)}z" fill="url(#${o.g}u)"/>` : ''}
      <text x="${cx}" y="${H - 7}" text-anchor="middle" class="ax${today ? ' today' : ''}">${d.day}</text></g>`;
  }).join('');
  $(o.chart).innerHTML = `<svg viewBox="0 0 ${W} ${H}">${g}</svg>`;
}
$('#dPrev').onclick = () => loadDaily(-1).catch(e => toast(e.message)); $('#dNext').onclick = () => loadDaily(1).catch(e => toast(e.message));
document.querySelectorAll('#dMode button').forEach(b => b.onclick = () => { daily.mode = b.dataset.m; localStorage.setItem('sixray-daily', daily.mode); loadDaily().catch(e => toast(e.message)); });
setInterval(() => { if (view === 'dash' && daily.loaded && document.visibilityState === 'visible' && !$('#app').classList.contains('hidden')) loadDaily().catch(() => {}); }, 60000);

// SixRay's own daily usage (since 0.4.1): what SixRay's clients moved,
// counted once (Xray's per-user counters), next to the server's NIC total
const usage = { month: '', mode: localStorage.getItem('sixray-usage') || 'month', loaded: false, last: null };
const UOPT = { sum: '#uSum', chart: '#usageChart', g: 'gU' };
async function loadUsage(shift) {
  if (shift && usage.month) { const [y, m] = usage.month.split('-').map(Number); const d = new Date(y, m - 1 + shift, 1); usage.month = d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0'); }
  const wk = usage.mode === 'week';
  document.querySelectorAll('#uMode button').forEach(b => b.classList.toggle('primary', b.dataset.m === usage.mode));
  $('#uNav').classList.toggle('hidden', wk);
  const r = await api('traffic/sixray' + (wk ? '?days=7' : usage.month ? '?month=' + usage.month : ''));
  if (!wk) { usage.month = r.month; $('#uMonth').textContent = r.month; }
  usage.last = r; drawDaily(r, UOPT);
}
$('#uPrev').onclick = () => loadUsage(-1).catch(e => toast(e.message)); $('#uNext').onclick = () => loadUsage(1).catch(e => toast(e.message));
document.querySelectorAll('#uMode button').forEach(b => b.onclick = () => { usage.mode = b.dataset.m; localStorage.setItem('sixray-usage', usage.mode); loadUsage().catch(e => toast(e.message)); });
setInterval(() => { if (view === 'dash' && usage.loaded && document.visibilityState === 'visible' && !$('#app').classList.contains('hidden')) loadUsage().catch(() => {}); }, 60000);
Object.assign(T.en, {
  usageTitle: 'Daily SixRay usage',
  usageHint: "What SixRay's clients downloaded and uploaded through SixRay's own Xray, counted once per byte (country links included). Other programs on the server are not in it.",
  dailyHint: "Everything that crossed the server's network cards (all programs, not only SixRay). A relay server sees each byte of a user twice: once coming in and once going out to the node, so this total is about twice what the users used. Tunnels and virtual links are not counted again."
});
Object.assign(T.fa, {
  usageTitle: 'مصرف روزانه SixRay',
  usageHint: 'آنچه کاربران SixRay از طریق Xray خود SixRay دانلود و آپلود کرده‌اند؛ هر بایت یک بار شمرده می‌شود (لینک‌های کشور هم داخلش است). برنامه‌های دیگر سرور در آن نیستند.',
  dailyHint: 'هر چیزی که از کارت شبکه سرور رد شده (همه برنامه‌ها، نه فقط SixRay). سرور واسط هر بایت کاربر را دو بار می‌بیند: یک بار ورود و یک بار خروج به سمت نود؛ پس این عدد حدوداً دو برابر مصرف کاربران است. تونل‌ها و لینک‌های مجازی دوباره شمرده نمی‌شوند.'
});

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
    try { const r = await api('nodes', { method: 'POST', body }); goView('nodes'); if (method === 'ssh') followLog(r.id); else { closeModal(); } load(); }
    catch (er) { m.querySelector('#nfErr').textContent = er.message; }
  };
};

// ---------- inbounds ----------
const PRESETS = [['reality', 'VLESS Reality (TCP)'], ['xhttp-tls', 'VLESS XHTTP + TLS'], ['ws-tls', 'VLESS WS + TLS'], ['trojan', 'Trojan TLS'], ['vmess', 'VMess WS'], ['ss', 'Shadowsocks'], ['cdn', 'CDN (Cloudflare) → node'], ['direct', 'XHTTP Reality · direct download from node']];
// CDN inbounds (since 0.5.0): VLESS XHTTP TLS on the exit node itself,
// reached through Cloudflare; the Iran server carries none of it
Object.assign(T.en, {
  cdnDomain: 'Domain (Cloudflare record → node)', cdnCert: 'Certificate (PEM)', cdnKey: 'Private key (PEM)',
  cdnAddrs: 'Addresses for the links (clean Cloudflare IPs, one per line; empty = the domain)', cdnPort: 'Port (empty = auto)',
  cdnHint: 'Clients connect to Cloudflare, Cloudflare to the node over IPv6; the Iran server carries none of this traffic. In Cloudflare: an AAAA record for the domain → the node IPv6, orange cloud (Proxied); SSL/TLS mode Full (strict); SSL/TLS → Origin Server → Create certificate, paste the certificate and key here. REALITY cannot go through Cloudflare, so this is XHTTP + TLS. One link per address.',
  ddPill: 'Direct download · node', ddHint: 'Upload goes through this server, download comes straight from the node\'s IPv6 (no domain, no Cloudflare). The client\'s internet needs IPv6 for the download part (most mobile networks have it). The same port is used here and on the node.', ddNeedNode: 'A direct download inbound runs on a node: choose the exit node.',
  coTitle: 'Client settings (only the links change)', coHint: 'Empty = SixRay\'s default. Use what SixSpeed found best. Clients update their subscription.', coFP: 'TLS fingerprint', coALPN: 'ALPN', coMode: 'XHTTP mode', coXmux: 'xmux (connections, e.g. 4-6)', coLinkPort: 'Port in the links', coLinkPortHint: 'Another Cloudflare port in the links (e.g. 443) works only with an Origin Rule in Cloudflare that sends it to the inbound\'s port.', coFrag: 'Fragment cannot be put in a link: set it in the client app (v2rayNG / Hiddify) if SixSpeed found it better.', coWS: 'WebSocket always uses http/1.1.', coDef: 'default',
  ibEdit: 'Edit', portFix: 'Port', cdnPortFix: 'Port (443, 2053, 2083, 2087, 2096, 8443)', pathFix: 'Path', editLinks: 'Changing the port, path or domain changes the clients\' links: they update their subscription.',
  cdnTest: 'Test', ct_agent: 'Node agent', ct_node_xray: 'Xray on the node', ct_port_on_node: 'Port on the node', ct_from_outside: 'Port from outside (from the Iran server)', ct_DNS: 'Domain in Cloudflare (orange cloud)', ct_via_Cloudflare: 'Through Cloudflare to the node', ct_warp: 'WARP on the node (IPv4)', ct_relay: 'Upload relay on this server',
  upTitle: 'Upload through this server (for clients without IPv6)', upOn: 'Also give links that send the upload through this server (IPv6 to the node) and take the download through Cloudflare', upPort: 'Upload port (here and on the node; empty = auto)', upHint: 'Works with IPv4-only internet. This server carries only the small upload part. The links are added next to the usual CDN links, marked ⬆IR. The node\'s agent updates itself to 0.5.5.', upPill: '⬆ via Iran', ct_upload_door: 'Upload door on the node (from this server)',
  cdnNeedNode: 'A CDN inbound runs on a node: choose the exit node.', cdnPill: 'CDN · on node', cdnEdit: 'CDN settings', cdnNewCert: 'New certificate (empty = keep)', save: 'Save',
  cdnTr: 'Transport', cdnTrHint: 'XHTTP is the faster and newer one and the only one that can send the upload through this server. WebSocket works with older client apps. The node\'s agent updates itself to 0.5.12 for WebSocket.',
  upOnly: 'Only these links in the subscription (hide the usual CDN links)', upWsNo: 'Upload through this server works only with XHTTP.',
  opAddrsT: 'Addresses per operator', opAddrsHint: 'Every address is used. Everyone gets the list above; on top of it a client gets the list of its operator (set in the client), or of every operator when it is set to "All operators" (the default). Links from an operator list carry its short name (MCI, MTN, TCI …). One IP per line, at most 20 per box.', opAddrsShow: 'Operators',
  cOp: 'Operator (for CDN addresses)', cOpAll: 'All operators (default)', cOpMain: 'Only the inbound\'s main list',
  cAll: 'Country links through every address (not only the first; the subscription gets longer)',
});
Object.assign(T.fa, {
  cdnDomain: 'دامنه (رکورد Cloudflare به نود)', cdnCert: 'گواهی (PEM)', cdnKey: 'کلید خصوصی (PEM)',
  cdnAddrs: 'آدرس‌های لینک (آی‌پی تمیز Cloudflare، هر خط یکی؛ خالی = خود دامنه)', cdnPort: 'پورت (خالی = خودکار)',
  cdnHint: 'کاربر به Cloudflare وصل می‌شود و Cloudflare با IPv6 به نود؛ هیچ ترافیکی از سرور ایران رد نمی‌شود. در Cloudflare: رکورد AAAA دامنه به IPv6 نود با ابر نارنجی (Proxied)؛ حالت SSL/TLS روی Full (strict)؛ از SSL/TLS → Origin Server → Create certificate گواهی بسازید و گواهی و کلید را اینجا بگذارید. REALITY از Cloudflare رد نمی‌شود، پس این XHTTP + TLS است. برای هر آدرس یک لینک ساخته می‌شود.',
  ddPill: 'دانلود مستقیم · نود', ddHint: 'آپلود از همین سرور می‌رود و دانلود مستقیم از IPv6 نود می‌آید (بدون دامنه و Cloudflare). اینترنت کاربر برای دانلود باید IPv6 داشته باشد (بیشتر اینترنت‌های همراه دارند). همین پورت هم اینجا و هم روی نود استفاده می‌شود.', ddNeedNode: 'اینباند دانلود مستقیم روی نود اجرا می‌شود: نود خروجی را انتخاب کنید.',
  coTitle: 'تنظیمات کلاینت (فقط لینک‌ها عوض می‌شوند)', coHint: 'خالی = پیش‌فرض SixRay. هر چه SixSpeed بهترین پیدا کرد را بگذارید. کاربران سابسکریپشن را به‌روز کنند.', coFP: 'اثر انگشت TLS', coALPN: 'ALPN', coMode: 'حالت XHTTP', coXmux: 'xmux (تعداد اتصال، مثلاً 4-6)', coLinkPort: 'پورت در لینک', coLinkPortHint: 'پورت دیگر کلودفلر در لینک (مثلاً 443) فقط با Origin Rule در Cloudflare کار می‌کند که آن را به پورت اینباند بفرستد.', coFrag: 'Fragment در لینک جا نمی‌شود: اگر SixSpeed بهتر دید، در خود برنامه کاربر (v2rayNG / Hiddify) روشنش کنید.', coWS: 'WebSocket همیشه http/1.1 است.', coDef: 'پیش‌فرض',
  ibEdit: 'ویرایش', portFix: 'پورت', cdnPortFix: 'پورت (443، 2053، 2083، 2087، 2096، 8443)', pathFix: 'مسیر', editLinks: 'با عوض کردن پورت، مسیر یا دامنه لینک کاربران عوض می‌شود: سابسکریپشن را به‌روز کنند.',
  cdnTest: 'تست', ct_agent: 'ایجنت نود', ct_node_xray: 'Xray روی نود', ct_port_on_node: 'پورت روی نود', ct_from_outside: 'پورت از بیرون (از سرور ایران)', ct_DNS: 'دامنه در Cloudflare (ابر نارنجی)', ct_via_Cloudflare: 'از Cloudflare تا نود', ct_warp: 'WARP روی نود (IPv4)', ct_relay: 'رله آپلود روی همین سرور',
  upTitle: 'آپلود از همین سرور (برای کاربران بدون IPv6)', upOn: 'لینک‌هایی هم بساز که آپلود از همین سرور (با IPv6 به نود) برود و دانلود از Cloudflare بیاید', upPort: 'پورت آپلود (اینجا و روی نود؛ خالی = خودکار)', upHint: 'با اینترنت فقط IPv4 هم کار می‌کند. این سرور فقط تکه کوچک آپلود را می‌برد. لینک‌ها کنار لینک‌های معمولی CDN اضافه می‌شوند با علامت ⬆IR. ایجنت نود خودش به 0.5.5 به‌روز می‌شود.', upPill: '⬆ از ایران', ct_upload_door: 'در آپلود روی نود (از همین سرور)',
  cdnNeedNode: 'اینباند CDN روی نود اجرا می‌شود: نود خروجی را انتخاب کنید.', cdnPill: 'CDN · روی نود', cdnEdit: 'تنظیمات CDN', cdnNewCert: 'گواهی جدید (خالی = همان قبلی)', save: 'ذخیره',
  cdnTr: 'نوع اتصال', cdnTrHint: 'XHTTP سریع‌تر و جدیدتر است و فقط با آن می‌شود آپلود را از همین سرور فرستاد. WebSocket با برنامه‌های قدیمی‌تر هم کار می‌کند. ایجنت نود برای WebSocket خودش به 0.5.12 به‌روز می‌شود.',
  upOnly: 'فقط همین لینک‌ها در سابسکریپشن باشند (لینک‌های معمولی CDN نمایش داده نشوند)', upWsNo: 'آپلود از همین سرور فقط با XHTTP کار می‌کند.',
  opAddrsT: 'آدرس‌ها برای هر اپراتور', opAddrsHint: 'همه آدرس‌ها استفاده می‌شوند. فهرست بالا برای همه است؛ کنارش هر کاربر فهرست اپراتور خودش (در تنظیمات کاربر) را می‌گیرد، یا با «همه اپراتورها» (پیش‌فرض) فهرست همه اپراتورها را. لینک‌های هر فهرست اسم کوتاه اپراتور را دارند (MCI، MTN، TCI …). هر خط یک آی‌پی، حداکثر ۲۰ در هر خانه.', opAddrsShow: 'اپراتورها',
  cOp: 'اپراتور (برای آدرس‌های CDN)', cOpAll: 'همه اپراتورها (پیش‌فرض)', cOpMain: 'فقط فهرست اصلی اینباند',
  cAll: 'لینک کشورها با همه آدرس‌ها ساخته شود (نه فقط اولی؛ سابسکریپشن بلندتر می‌شود)',
});
function exitOptions(sel) {
  return `<option value="">${t('direct')}</option>` + S.nodes.map(n => `<option value="${n.id}" ${n.id === sel ? 'selected' : ''}>${esc(n.name)}${n.state === 'ready' ? '' : ' (' + esc(n.state) + ')'}</option>`).join('');
}
function egOptions(v) {
  v = v || 'warp';
  return [['warp', 'egWarp'], ['warpall', 'egAll'], ['v6', 'egV6']].map(([k, l]) => `<option value="${k}" ${v === k ? 'selected' : ''}>${t(l)}</option>`).join('');
}

function renderInbounds() {
  const el = $('#inboundList');
  el.innerHTML = S.inbounds.length ? S.inbounds.map(ib => {
    const missing = ib.exit && !S.nodes.find(n => n.id === ib.exit);
    const v6 = ib.egress === 'v6', all = ib.egress === 'warpall';
    const eg = ib.exit && !missing ? `<span class="pill ${v6 ? 'warn' : ''}">${v6 ? t('bV6') : all ? t('bAll') : t('bWarp')}</span>${ib.googleWarp && !all ? `<span class="pill">${t('bG')}</span>` : ''}` : '';
    const egSel = ib.exit && !missing ? `<label style="min-width:170px"><span>${t('egress')}</span><select data-a="egress">${egOptions(ib.egress)}</select></label>${all ? '' : `<label class="switch" title="${esc(t('gWarpHint'))}"><input type="checkbox" data-a="gwarp" ${ib.googleWarp ? 'checked' : ''}><span>${t('gWarp')}</span></label>`}` : '';
    return `<div class="card" data-id="${ib.id}"><div class="ib-head"><div class="ib-title"><span class="dot ${ib.enabled ? '' : 'gray'}"></span><b>${esc(ib.remark)}</b>
      <span class="pill">${esc(ib.protocol)}</span><span class="pill gray" dir="ltr">${esc(ib.network)} · ${esc(ib.security)}</span><span class="pill gray" dir="ltr">:${ib.port}</span>${ib.direct ? `<span class="pill">${t('ddPill')}</span>` : ib.onNode ? `<span class="pill">${t('cdnPill')}</span>${ib.upPort ? `<span class="pill" dir="ltr">${t('upPill')} :${ib.upPort}</span>` : ''}` : ''}${eg}${missing ? `<span class="pill bad">${t('missingNode')}</span>` : ''}</div>
      <div class="actions"><label class="switch"><input type="checkbox" data-a="en" ${ib.enabled ? 'checked' : ''}><span>${t('enabled')}</span></label>
      <label style="min-width:170px"><span>${t('exit')}</span><select data-a="exit">${ib.onNode ? exitOptions(ib.exit).replace(/^<option value="">[^<]*<\/option>/, '') : exitOptions(ib.exit)}</select></label>${egSel}
      <button class="btn small" data-a="edit">${t('ibEdit')}</button>${ib.onNode ? `<button class="btn small" data-a="test">${t('cdnTest')}</button>` : ''}<button class="btn small danger" data-a="del">${t('del')}</button></div></div>
      <p class="muted mono">${ib.sni ? 'SNI ' + esc(ib.sni) + ' · ' : ''}${ib.path ? 'path ' + esc(ib.path) + ' · ' : ''}${ib.onNode && !ib.direct && ib.cdnAddrs && ib.cdnAddrs.length ? esc(ib.cdnAddrs.join(', ')) + ' · ' : ''}${ib.clients} ${t('clients')}</p></div>`;
  }).join('') : `<div class="card empty">${t('noInbounds')}</div>`;
  el.querySelectorAll('[data-a]').forEach(b => {
    const id = b.closest('[data-id]').dataset.id;
    if (b.dataset.a === 'edit') { b.onclick = () => editInbound(S.inbounds.find(x => x.id === id)); return; }
    if (b.dataset.a === 'test') { b.onclick = () => testCDN(S.inbounds.find(x => x.id === id), b); return; }
    const h = async () => {
      try {
        if (b.dataset.a === 'en') await api('inbounds/' + id, { method: 'PUT', body: { enabled: b.checked } });
        if (b.dataset.a === 'exit') await api('inbounds/' + id, { method: 'PUT', body: { exit: b.value } });
        if (b.dataset.a === 'egress') await api('inbounds/' + id, { method: 'PUT', body: { egress: b.value } });
        if (b.dataset.a === 'gwarp') await api('inbounds/' + id, { method: 'PUT', body: { googleWarp: b.checked } });
        if (b.dataset.a === 'del') { if (!ask(t('confirmDel'))) return; await api('inbounds/' + id, { method: 'DELETE' }); }
        toast('OK');
      } catch (e) { toast(e.message, 6000); }
      load();
    };
    if (b.tagName === 'BUTTON') b.onclick = h; else b.onchange = h;
  });
}
function clientOptsForm(ib) {
  if (ib.security === 'none') return '';
  const o = ib.client || {}, xh = ib.network === 'xhttp', tls = ib.security === 'tls', ws = ib.network === 'ws';
  const sel = (name, vals, cur) => `<select name="${name}" dir="ltr"><option value="">${t('coDef')}</option>${vals.map(v => `<option ${v === cur ? 'selected' : ''}>${v}</option>`).join('')}</select>`;
  return `<h4 class="full" style="margin:10px 0 0">${t('coTitle')}</h4><p class="muted full">${t('coHint')}</p>
    <label><span>${t('coFP')}</span>${sel('co_fp', ['chrome', 'firefox', 'safari', 'edge', 'randomized', 'ios', 'android', '360', 'qq'], o.fp)}</label>
    ${tls && !ws ? `<label><span>${t('coALPN')}</span>${sel('co_alpn', ['h2', 'http/1.1', 'h2,http/1.1', 'h3', 'h3,h2,http/1.1'], o.alpn)}</label>` : ''}
    ${ws ? `<p class="muted full">${t('coWS')}</p>` : ''}
    ${xh ? `<label><span>${t('coMode')}</span>${sel('co_mode', ['auto', 'packet-up', 'stream-up', 'stream-one'], o.mode)}</label>
    <label><span>${t('coXmux')}</span><input name="co_xmux" value="${esc(o.xmux || '')}" placeholder="4-6" dir="ltr"></label>` : ''}
    ${ib.direct ? '' : `<label><span>${t('coLinkPort')}</span><input name="co_port" type="number" min="1" max="65535" value="${o.linkPort || ''}" placeholder="${ib.port}" dir="ltr" ${ib.onNode && !ib.direct ? 'list="cfports2"' : ''}></label>
    ${ib.onNode && !ib.direct ? '<datalist id="cfports2"><option value="443"><option value="2053"><option value="2083"><option value="2087"><option value="2096"><option value="8443"></datalist>' : ''}
    <p class="muted full">${t('coLinkPortHint')}</p>`}<p class="muted full">${t('coFrag')}</p>`;
}
function editInbound(ib) {
  const cdn = ib.onNode && !ib.direct, hasPath = ib.network !== 'tcp';
  const m = modal(`<h3>${t('ibEdit')} — ${esc(ib.remark)}</h3><form class="form" id="ef">
    <label><span>${t('name')}</span><input name="remark" value="${esc(ib.remark)}"></label>
    <label><span>${cdn ? t('cdnPortFix') : t('portFix')}</span><input name="port" type="number" min="1" max="65535" value="${ib.port}" dir="ltr" ${cdn ? 'list="cfports"' : ''}></label>
    ${cdn ? '<datalist id="cfports"><option value="443"><option value="2053"><option value="2083"><option value="2087"><option value="2096"><option value="8443"></datalist>' : ''}
    ${ib.direct ? `<label><span>Reality SNI</span><input name="sni" value="${esc(ib.sni || '')}" dir="ltr"></label>` : ''}
    ${hasPath ? `<label><span>${t('pathFix')}</span><input name="path" value="${esc(ib.path || '')}" dir="ltr"></label>` : ''}
    ${cdn ? `<label><span>${t('cdnDomain')}</span><input name="sni" value="${esc(ib.sni || '')}" dir="ltr"></label>
    <label><span>${t('cdnTr')}</span><select name="transport"><option value="xhttp"${ib.network === 'xhttp' ? ' selected' : ''}>XHTTP + TLS</option><option value="ws"${ib.network === 'ws' ? ' selected' : ''}>WebSocket + TLS</option></select></label>
    <p class="muted full">${t('cdnTrHint')}</p>
    <label class="full"><span>${t('cdnAddrs')}</span><textarea class="ports" name="addrs" rows="4">${esc((ib.cdnAddrs || []).join('\n'))}</textarea></label>
    ${opAddrsForm(ib)}
    <label class="switch full"><input type="checkbox" name="countryAll" ${ib.countryAll ? 'checked' : ''}><span>${t('cAll')}</span></label>
    <p class="muted full">${t('cdnNewCert')}</p>
    <label class="full"><span>${t('cdnCert')}</span><textarea class="ports" name="cert" rows="3" placeholder="-----BEGIN CERTIFICATE-----"></textarea></label>
    <label class="full"><span>${t('cdnKey')}</span><textarea class="ports" name="key" rows="3" placeholder="-----BEGIN PRIVATE KEY-----"></textarea></label>
    <h4 class="full" style="margin:10px 0 0">${t('upTitle')}</h4>
    <label class="switch full"><input type="checkbox" name="upIran" ${ib.upPort ? 'checked' : ''}><span>${t('upOn')}</span></label>
    <label class="switch full upo"><input type="checkbox" name="upOnly" ${ib.upOnly ? 'checked' : ''}><span>${t('upOnly')}</span></label>
    <p class="muted full upws">${t('upWsNo')}</p>
    <label><span>${t('upPort')}</span><input name="upPort" type="number" min="1" max="65535" value="${ib.upPort || ''}" dir="ltr"></label>
    <label><span>Reality SNI</span><input name="upSNI" value="${esc(ib.upSNI || '')}" placeholder="addons.mozilla.org" dir="ltr"></label>
    <p class="muted full">${t('upHint')}</p>` : ''}
    ${clientOptsForm(ib)}
    <p class="muted full">${t('editLinks')}</p>
    <p class="err full" id="efErr"></p>
    <div class="actions full"><button type="button" class="btn" id="efx">${t('cancel')}</button><button class="btn primary">${t('save')}</button></div></form>`);
  m.querySelector('#efx').onclick = closeModal;
  if (cdn) {
    const tr = m.querySelector('[name=transport]'), up = m.querySelector('[name=upIran]'), uo = m.querySelector('[name=upOnly]');
    const sync = () => {
      const ws = tr.value === 'ws';
      if (ws) up.checked = false;
      up.disabled = ws; m.querySelector('.upws').classList.toggle('hidden', !ws);
      m.querySelector('.upo').classList.toggle('hidden', ws || !up.checked); if (ws || !up.checked) uo.checked = false;
    };
    tr.onchange = up.onchange = sync; sync();
    m.querySelectorAll('[data-pick]').forEach(b => b.onclick = () => pickFromBank(ib, b.dataset.pick, m.querySelector('[name=op_' + b.dataset.pick + ']')));
  }
  m.querySelector('#ef').onsubmit = async e => {
    e.preventDefault(); const f = new FormData(e.target); const btn = e.target.querySelector('.primary'); btn.disabled = true;
    const body = { remark: f.get('remark'), port: +f.get('port') || ib.port };
    if (hasPath) body.path = f.get('path');
    if (ib.direct) body.sni = f.get('sni');
    if (cdn) {
      const opAddrs = {}; Object.keys(OPFA).forEach(k => { opAddrs[k] = f.get('op_' + k) || ''; });
      Object.assign(body, { sni: f.get('sni'), cdnAddrs: f.get('addrs'), cert: f.get('cert'), key: f.get('key'), upIran: !!f.get('upIran'), upPort: +f.get('upPort') || 0, upSNI: f.get('upSNI') || '',
        transport: f.get('transport'), upOnly: !!f.get('upOnly'), opAddrs, countryAll: !!f.get('countryAll') });
    }
    if (ib.security !== 'none') body.client = { fp: f.get('co_fp') || '', alpn: f.get('co_alpn') || '', mode: f.get('co_mode') || '', xmux: (f.get('co_xmux') || '').trim(), linkPort: +f.get('co_port') || 0 };
    try { const r = await api('inbounds/' + ib.id, { method: 'PUT', body }); closeModal(); toast(r.warning || 'OK', r.warning ? 8000 : 2200); load(); }
    catch (er) { m.querySelector('#efErr').textContent = er.message; btn.disabled = false; }
  };
}
async function testCDN(ib, btn) {
  btn.disabled = true; const old = btn.textContent; btn.textContent = '…';
  try {
    const r = await api('inbounds/' + ib.id + '/test', { method: 'POST' });
    const m = modal(`<h3>${t('cdnTest')} — ${esc(ib.remark)}</h3><div class="form">${r.map(c => `<p class="full"><b>${c.ok ? '✅' : '❌'} ${esc(t('ct_' + c.name.replace(/ /g, '_')))}</b><br><span class="muted mono" dir="ltr">${esc(c.info)}</span></p>`).join('')}
      <div class="actions full"><button type="button" class="btn primary" id="ctx">OK</button></div></div>`);
    m.querySelector('#ctx').onclick = closeModal;
  } catch (e) { toast(e.message, 6000); }
  btn.disabled = false; btn.textContent = old;
}
$('#addInboundBtn').onclick = () => {
  const hasCert = S.status && S.status.hasCert;
  const m = modal(`<h3>${t('quick')}</h3><form class="form" id="if">
    <label class="full"><span>${t('preset')}</span><select name="preset">${PRESETS.map(([v, l]) => `<option value="${v}" ${!hasCert && ['ws-tls', 'xhttp-tls', 'trojan'].includes(v) ? 'disabled' : ''}>${l}${!hasCert && ['ws-tls', 'xhttp-tls', 'trojan'].includes(v) ? ' — ' + t('needSSL') : ''}</option>`).join('')}</select></label>
    <label><span>${t('name')}</span><input name="remark"></label>
    <label><span>${t('port')}</span><input name="port" type="number" min="1" max="65535"></label>
    <label class="rsni"><span>Reality SNI</span><input name="sni" placeholder="addons.mozilla.org" dir="ltr"></label>
    <label class="rpath hidden"><span>${t('path')}</span><input name="path" dir="ltr"></label>
    <p class="cdn hidden full muted">${t('cdnHint')}</p>
    <p class="ddh hidden full muted">${t('ddHint')}</p>
    <label class="cdn hidden"><span>${t('cdnTr')}</span><select name="transport"><option value="xhttp">XHTTP + TLS</option><option value="ws">WebSocket + TLS</option></select></label>
    <label class="cdn hidden"><span>${t('cdnDomain')}</span><input name="domain" placeholder="cdn.example.com" dir="ltr"></label>
    <p class="cdn hidden full muted">${t('cdnTrHint')}</p>
    <label class="cdn hidden full"><span>${t('cdnAddrs')}</span><textarea class="ports" name="addrs" rows="3" placeholder="104.16.0.1"></textarea></label>
    <div class="cdn hidden full">${opAddrsForm({})}</div>
    <label class="cdn hidden switch full"><input type="checkbox" name="countryAll"><span>${t('cAll')}</span></label>
    <label class="cdn hidden full"><span>${t('cdnCert')}</span><textarea class="ports" name="cert" rows="3" placeholder="-----BEGIN CERTIFICATE-----"></textarea></label>
    <label class="cdn hidden full"><span>${t('cdnKey')}</span><textarea class="ports" name="key" rows="3" placeholder="-----BEGIN PRIVATE KEY-----"></textarea></label>
    <label><span>${t('exit')}</span><select name="exit">${exitOptions(S.nodes.find(n => n.state === 'ready')?.id || '')}</select></label>
    <label class="egsel"><span>${t('egress')}</span><select name="egress">${egOptions('warp')}</select></label>
    <label class="switch full egsel" title="${esc(t('gWarpHint'))}"><input type="checkbox" name="googleWarp"><span>${t('gWarp')}</span></label>
    <label class="switch full"><input type="checkbox" name="addAll" checked><span>${t('addAll')}</span></label>
    <p class="err full" id="ifErr"></p>
    <div class="actions full"><button type="button" class="btn" id="ifx">${t('cancel')}</button><button class="btn primary">${t('create')}</button></div></form>`);
  const sel = m.querySelector('[name=preset]');
  const portIn = m.querySelector('[name=port]'), portLbl = portIn.previousElementSibling;
  const upd = () => {
    const cdn = sel.value === 'cdn', dd = sel.value === 'direct', onNode = cdn || dd;
    m.querySelector('.rsni').classList.toggle('hidden', !['reality', 'direct'].includes(sel.value)); m.querySelector('.rpath').classList.toggle('hidden', !['ws-tls', 'xhttp-tls', 'vmess', 'cdn', 'direct'].includes(sel.value));
    m.querySelector('.ddh').classList.toggle('hidden', !dd);
    m.querySelectorAll('.cdn').forEach(x => x.classList.toggle('hidden', !cdn));
    portLbl.textContent = cdn ? t('cdnPort') : t('port'); portIn.placeholder = cdn ? 'auto' : '';
    const d = m.querySelector('[name=exit] option[value=""]'); if (d) d.disabled = onNode;
    if (onNode && !m.querySelector('[name=exit]').value) { const o = m.querySelector('[name=exit] option:not([value=""])'); if (o) { m.querySelector('[name=exit]').value = o.value; updEg(); } }
  };
  const exitSel = m.querySelector('[name=exit]');
  function updEg() { m.querySelectorAll('.egsel').forEach(e => e.classList.toggle('hidden', !exitSel.value)); }
  exitSel.onchange = updEg; updEg();
  sel.onchange = upd; upd();
  m.querySelector('#ifx').onclick = closeModal;
  const newIb = { get port() { return +portIn.value || 0; } };
  m.querySelectorAll('[data-pick]').forEach(b => b.onclick = () => pickFromBank(newIb, b.dataset.pick, m.querySelector('[name=op_' + b.dataset.pick + ']')));
  m.querySelector('#if').onsubmit = async e => {
    e.preventDefault(); const f = new FormData(e.target);
    try {
      const cdn = f.get('preset') === 'cdn';
      if (cdn && !f.get('exit')) throw new Error(t('cdnNeedNode'));
      if (f.get('preset') === 'direct' && !f.get('exit')) throw new Error(t('ddNeedNode'));
      const r = await api('inbounds', { method: 'POST', body: { preset: f.get('preset'), remark: f.get('remark'), port: +f.get('port') || 0, sni: cdn ? f.get('domain') : f.get('sni'), path: f.get('path'), exit: f.get('exit'), egress: f.get('egress') || 'warp', googleWarp: !!f.get('googleWarp') && f.get('egress') !== 'warpall', addAll: !!f.get('addAll'), cdnAddrs: cdn ? f.get('addrs') : '', cert: cdn ? f.get('cert') : '', key: cdn ? f.get('key') : '', transport: cdn ? f.get('transport') : '', countryAll: cdn && !!f.get('countryAll'),
        opAddrs: cdn ? Object.fromEntries(Object.keys(OPFA).map(k => [k, f.get('op_' + k) || ''])) : null } });
      closeModal(); if (r.warning) toast(r.warning, 6000); load();
    } catch (er) { m.querySelector('#ifErr').textContent = er.message; }
  };
};

// ---------- clients ----------
// Since 0.4.0 the list is grouped: your own clients first, then a folder
// for the clients SubMaster made (owner "submaster") and one for its free
// trials (names sm-t-…). Inside the two folders clients are sorted by
// state: active, ending soon (3 days or 10% left), paused, ended. A name
// search and a month filter (created or expiry month; Persian calendar in
// Persian) work across all of them. Folders remember open/closed.
Object.assign(T.en, {
  cfMine: 'Your clients', cfSM: 'SubMaster', cfTrial: 'Free trials', cfActive: 'Active', cfSoon: 'Ending soon', cfPaused: 'Paused', cfEnded: 'Ended',
  cfSearch: 'Search name', cfAllMonths: 'All months', cfByCreated: 'Created in', cfByExpiry: 'Expires in', cfNone: 'Nothing matches.',
  cfSMName: 'Managed by SubMaster: the name stays as it is.', cfCount: 'clients'
});
Object.assign(T.fa, {
  cfMine: 'کاربران خودتان', cfSM: 'ساب‌مستر', cfTrial: 'تست رایگان', cfActive: 'فعال', cfSoon: 'نزدیک تمام شدن', cfPaused: 'متوقف', cfEnded: 'تمام‌شده',
  cfSearch: 'جستجوی نام', cfAllMonths: 'همه ماه‌ها', cfByCreated: 'ساخته‌شده در', cfByExpiry: 'انقضا در', cfNone: 'موردی پیدا نشد.',
  cfSMName: 'این کاربر را ساب‌مستر مدیریت می‌کند؛ نامش قابل تغییر نیست.', cfCount: 'کاربر'
});
const CF = { q: '', month: '', by: localStorage.getItem('sixray-cf-by') || 'created', open: JSON.parse(localStorage.getItem('sixray-cf-open') || '{}') };
const cfFolder = c => c.owner === 'submaster' ? (/^sm-t-/i.test(c.name) ? 'trial' : 'sm') : 'mine';
function cfState(c) {
  if (!c.enabled) return 'paused';
  if (c.reason) return 'ended';
  const now = Date.now() / 1000, used = c.up + c.down;
  if ((c.expiry && c.expiry - now < 3 * 86400) || (c.limitBytes && c.limitBytes - used < c.limitBytes * 0.1)) return 'soon';
  return 'active';
}
// month key of a unix time: YYYY-MM, Persian (Jalali) when the panel is in Persian
function cfMonth(ts) {
  if (!ts) return '';
  const d = new Date(ts * 1000);
  if (lang !== 'fa') return d.toISOString().slice(0, 7);
  const p = new Intl.DateTimeFormat('en-u-ca-persian-nu-latn', { year: 'numeric', month: 'numeric' }).formatToParts(d);
  const y = p.find(x => x.type === 'year').value, m = p.find(x => x.type === 'month').value;
  return y + '-' + String(m).padStart(2, '0');
}
function cfMonthName(k) {
  if (lang !== 'fa') { const [y, m] = k.split('-'); return new Date(Date.UTC(+y, +m - 1, 15)).toLocaleDateString('en', { month: 'long', year: 'numeric', timeZone: 'UTC' }); }
  const names = ['فروردین', 'اردیبهشت', 'خرداد', 'تیر', 'مرداد', 'شهریور', 'مهر', 'آبان', 'آذر', 'دی', 'بهمن', 'اسفند'];
  const [y, m] = k.split('-'); return names[+m - 1] + ' ' + y;
}
const cfMonthOf = c => cfMonth(CF.by === 'expiry' ? c.expiry : c.created);
function clientRow(c) {
  const used = c.up + c.down, pct = c.limitBytes ? Math.min(100, used / c.limitBytes * 100) : 0;
  const st = cfState(c);
  const stp = !c.enabled ? `<span class="pill gray">${t('off')}</span>` : c.reason ? `<span class="pill bad">${t(c.reason)}</span>` : st === 'soon' ? `<span class="pill warn">${t('cfSoon')}</span>` : `<span class="pill ok">${t('active')}</span>`;
  return `<div class="client" data-id="${c.id}"><div><div class="name">${esc(c.name)} ${stp}</div><div class="muted small">${c.inbounds.length} ${t('inbounds')}${c.op ? ' · ' + esc(c.op === 'main' ? t('cOpMain') : opName(c.op)) : ''}</div></div>
    <div><div class="muted small">${t('used')}: ${fmtB(used)} / ${c.limitBytes ? fmtB(c.limitBytes) : t('unlimited')}</div>${c.limitBytes ? `<div class="bar"><i style="width:${pct}%"></i></div>` : ''}</div>
    <div class="muted small">${t('expires')}: ${date(c.expiry)}</div>
    <div class="actions"><button class="btn small primary" data-a="links">${t('links')}</button><button class="btn small" data-a="edit">${t('edit')}</button>
    <button class="btn small" data-a="tog">${c.enabled ? t('disable') : t('enable')}</button><button class="btn small" data-a="reset">${t('resetTraffic')}</button>
    <button class="btn small danger" data-a="del">${t('del')}</button></div></div>`;
}
function renderClientTools() {
  const box = $('#clientTools'); if (!box) return;
  const months = [...new Set(S.clients.map(cfMonthOf).filter(Boolean))].sort().reverse();
  if (CF.month && !months.includes(CF.month)) CF.month = '';
  // the list reloads every 10 s: keep the search box (focus, cursor) and
  // only redraw the controls when the language or the months change
  const sig = lang + '|' + CF.by + '|' + months.join(',');
  if (box.dataset.sig === sig) return;
  box.dataset.sig = sig;
  box.innerHTML = `<input id="cfQ" type="search" dir="auto" placeholder="${t('cfSearch')}" value="${esc(CF.q)}">
    <select id="cfBy"><option value="created" ${CF.by === 'created' ? 'selected' : ''}>${t('cfByCreated')}</option><option value="expiry" ${CF.by === 'expiry' ? 'selected' : ''}>${t('cfByExpiry')}</option></select>
    <select id="cfMonth"><option value="">${t('cfAllMonths')}</option>${months.map(m => `<option value="${m}" ${m === CF.month ? 'selected' : ''}>${cfMonthName(m)}</option>`).join('')}</select>`;
  const q = box.querySelector('#cfQ');
  q.oninput = () => { CF.q = q.value; renderClientList(); };
  box.querySelector('#cfBy').onchange = e => { CF.by = e.target.value; CF.month = ''; localStorage.setItem('sixray-cf-by', CF.by); renderClientTools(); renderClientList(); };
  box.querySelector('#cfMonth').onchange = e => { CF.month = e.target.value; renderClientList(); };
}
function renderClients() { renderClientTools(); renderClientList(); }
function renderClientList() {
  const el = $('#clientList');
  if (!S.clients.length) { el.innerHTML = `<div class="empty">${t('noClients')}</div>`; return; }
  const q = CF.q.trim().toLowerCase(), filtering = !!(q || CF.month);
  const list = S.clients.filter(c => (!q || c.name.toLowerCase().includes(q) || (c.note || '').toLowerCase().includes(q)) && (!CF.month || cfMonthOf(c) === CF.month));
  const by = { mine: [], sm: [], trial: [] };
  list.forEach(c => by[cfFolder(c)].push(c));
  const order = ['active', 'soon', 'paused', 'ended'], label = { active: '🟢 ' + t('cfActive'), soon: '🟡 ' + t('cfSoon'), paused: '⏸ ' + t('cfPaused'), ended: '🔴 ' + t('cfEnded') };
  const folder = (key, icon, title, cs) => {
    if (!cs.length) return '';
    const used = cs.reduce((n, c) => n + c.up + c.down, 0), groups = {};
    cs.forEach(c => (groups[cfState(c)] = groups[cfState(c)] || []).push(c));
    const open = filtering || CF.open[key];
    return `<details class="cfold" data-fold="${key}" ${open ? 'open' : ''}><summary><span class="cfname">${icon} ${title}</span><span class="pill gray">${cs.length} ${t('cfCount')}</span><span class="muted small">${fmtB(used)}</span></summary>
      ${order.filter(k => groups[k]).map(k => `<div class="cfgroup"><div class="cfgh">${label[k]} <span class="muted">(${groups[k].length})</span></div>${groups[k].map(clientRow).join('')}</div>`).join('')}</details>`;
  };
  const hasSM = by.sm.length || by.trial.length || S.clients.some(c => c.owner === 'submaster');
  let html = '';
  if (by.mine.length) html += (hasSM ? `<div class="cfgh cfmine">👤 ${t('cfMine')} <span class="muted">(${by.mine.length})</span></div>` : '') + by.mine.map(clientRow).join('');
  html += folder('sm', '📦', t('cfSM'), by.sm) + folder('trial', '🧪', t('cfTrial'), by.trial);
  el.innerHTML = html || `<div class="empty">${t('cfNone')}</div>`;
  el.querySelectorAll('details[data-fold]').forEach(d => d.ontoggle = () => {
    if (filtering) return; // opened by a search: not remembered
    CF.open[d.dataset.fold] = d.open; localStorage.setItem('sixray-cf-open', JSON.stringify(CF.open));
  });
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
    <label class="full"><span>${t('name')}</span><input name="name" required pattern="[A-Za-z0-9._@\\-]{1,32}" dir="ltr" value="${esc(c ? c.name : '')}" ${c && c.owner === 'submaster' ? 'readonly' : ''}>${c && c.owner === 'submaster' ? `<small class="muted">${t('cfSMName')}</small>` : ''}</label>
    <label><span>${t('days')}</span><input name="days" type="number" min="0" value="${edit ? daysLeft : 30}"></label>
    <label><span>${t('limitGb')}</span><input name="gb" type="number" min="0" step="0.1" value="${edit ? +(c.limitBytes / 1073741824).toFixed(2) : 0}"></label>
    <label class="full"><span>${t('cOp')}</span><select name="op"><option value="">${t('cOpAll')}</option><option value="main"${c && c.op === 'main' ? ' selected' : ''}>${t('cOpMain')}</option>${Object.keys(OPFA).map(k => `<option value="${k}"${c && c.op === k ? ' selected' : ''}>${esc(opName(k))}</option>`).join('')}</select></label>
    <div class="checks">${S.inbounds.map(ib => `<label class="switch"><input type="checkbox" name="ib" value="${ib.id}" ${(!edit || c.inbounds.includes(ib.id)) ? 'checked' : ''}><span>${esc(ib.remark)} <span class="muted">:${ib.port}</span></span></label>`).join('')}</div>
    <p class="err full" id="cfErr"></p>
    <div class="actions full"><button type="button" class="btn" id="cfx">${t('cancel')}</button><button class="btn primary">${edit ? t('save') : t('create')}</button></div></form>`);
  m.querySelector('#cfx').onclick = closeModal;
  m.querySelector('#cf').onsubmit = async e => {
    e.preventDefault(); const f = new FormData(e.target);
    const body = { name: f.get('name'), days: +f.get('days') || 0, limitGb: +f.get('gb') || 0, inbounds: f.getAll('ib'), op: f.get('op') || '' };
    if (edit && body.days === daysLeft) delete body.days;
    try { const r = await api(edit ? 'clients/' + c.id : 'clients', { method: edit ? 'PUT' : 'POST', body }); closeModal(); if (r.warning) toast(r.warning, 6000); load(); }
    catch (er) { m.querySelector('#cfErr').textContent = er.message; }
  };
}
$('#addClientBtn').onclick = () => clientForm(null);


applyLang();
api('status').then(s => { S.status = s; start(); }).catch(() => showLogin());

// ---------- SubMaster node (v0.3.0) ----------
Object.assign(T.en, {
  smT: 'SubMaster', smHint: 'Connect this panel to SubMaster as a node. SubMaster may only make clients named sm-… on the inbounds you tick here (with their country links); it cannot see or change anything else. SubMaster can be on this server or another one.',
  smCode: 'Pairing code from SubMaster (Nodes → Add)', smOn: 'Connected to SubMaster', smOff: 'Off', smConnected: 'Connected', smNotConn: 'Not connected', smShared: 'Inbounds SubMaster may use',
  smNoIb: 'No enabled inbounds yet.', smSave: 'Save', smForget: 'Remove code', smForgetQ: 'Remove the code? SubMaster loses this node; its sm- clients stay here.', smClients: 'sm- clients', smLast: 'Last command', smTarget: 'SubMaster', smChange: 'Change code', smLink: 'Turn on'
});
Object.assign(T.fa, {
  smT: 'ساب‌مستر', smHint: 'اتصال این پنل به ساب‌مستر به‌عنوان نود. ساب‌مستر فقط می‌تواند کلاینت‌هایی با نام sm-… روی اینباندهایی که اینجا تیک می‌زنید بسازد (با لینک کشورها)؛ هیچ چیز دیگری را نمی‌بیند و تغییر نمی‌دهد. ساب‌مستر می‌تواند روی همین سرور یا سرور دیگری باشد.',
  smCode: 'کد اتصال از ساب‌مستر (نودها ← افزودن)', smOn: 'اتصال به ساب‌مستر', smOff: 'خاموش', smConnected: 'وصل است', smNotConn: 'وصل نیست', smShared: 'اینباندهایی که ساب‌مستر می‌تواند استفاده کند',
  smNoIb: 'هنوز اینباند فعالی نیست.', smSave: 'ذخیره', smForget: 'حذف کد', smForgetQ: 'کد حذف شود؟ ساب‌مستر این نود را از دست می‌دهد؛ کلاینت‌های sm- اینجا می‌مانند.', smClients: 'کلاینت‌های sm-', smLast: 'آخرین دستور', smTarget: 'ساب‌مستر', smChange: 'تغییر کد', smLink: 'روشن کردن'
});
var SM = null, smEditing = false, smDirty = false; // var: render() may run before this line
async function loadSM(force) { try { SM = await api('smnode'); renderSM(force); } catch (e) { if (e.message !== 'login') console.warn(e); } }
function renderSM(force) {
  if (!SM || !$('#smBody')) return;
  const st = SM.status || {};
  $('#smPill').innerHTML = !SM.paired ? '' : !SM.on ? `<span class="pill gray">${t('smOff')}</span>` : st.connected ? `<span class="pill ok">${t('smConnected')}</span>` : `<span class="pill bad">${t('smNotConn')}</span>`;
  const body = $('#smBody');
  if (!force && (smDirty || body.contains(document.activeElement))) return; // keep what the admin is typing / ticking
  const ibs = SM.inbounds || [];
  const codeBox = !SM.paired || smEditing
    ? `<label><span>${t('smCode')}</span><input id="smCode" dir="ltr" autocomplete="off" placeholder="smn1.…"></label>`
    : `<p class="muted small">${t('smTarget')}: <bdi dir="ltr">${esc(SM.target)}</bdi> · ${t('smClients')}: ${SM.clients}${st.lastCmd ? ' · ' + t('smLast') + ': <bdi dir="ltr">' + esc(st.lastCmd) + '</bdi> ' + ago(st.cmdAt) : ''}</p>${SM.on && !st.connected && st.lastErr ? `<p class="err small">${esc(st.lastErr)}</p>` : ''}`;
  body.innerHTML = `${codeBox}
    ${SM.paired && !smEditing ? `<label class="pitem"><input type="checkbox" id="smOn"${SM.on ? ' checked' : ''}> <span>${t('smOn')}</span></label>` : ''}
    <h4 class="small" style="margin:12px 0 6px">${t('smShared')}</h4>
    <div class="stack" style="gap:4px">${ibs.length ? ibs.map(i => `<label class="pitem"><input type="checkbox" class="smIb" value="${esc(i.id)}"${i.shared ? ' checked' : ''}> <span>${esc(i.name)} <bdi dir="ltr" class="muted small">${esc(i.protocol)} ${i.port} ${esc(i.network)}/${esc(i.security)}</bdi>${i.exit ? ' <span class="pill gray">' + esc(i.exit) + '</span>' : ''}</span></label>`).join('') : `<p class="muted small">${t('smNoIb')}</p>`}</div>
    <div class="actions" style="margin-top:12px"><button class="btn primary" id="smSave">${t('smSave')}</button>${SM.paired ? `<button class="btn ghost" id="smChg">${smEditing ? t('cancel') : t('smChange')}</button><button class="btn ghost danger" id="smDel">${t('smForget')}</button>` : ''}</div>`;
  smEditing = !!body.querySelector('#smCode') && SM.paired;
  body.oninput = body.onchange = () => { smDirty = true; };
  body.querySelector('#smSave').onclick = async () => {
    const b = { shared: [...body.querySelectorAll('.smIb:checked')].map(x => x.value) };
    const c = body.querySelector('#smCode'); if (c && c.value.trim()) b.code = c.value.trim();
    const on = body.querySelector('#smOn'); if (on) b.on = on.checked;
    try { SM = await api('smnode', { method: 'POST', body: b }); smEditing = false; smDirty = false; toast('✓'); renderSM(true); setTimeout(loadSM, 3000); } catch (er) { toast(er.message, 4500); }
  };
  const chg = body.querySelector('#smChg'); if (chg) chg.onclick = () => { smEditing = !smEditing; smDirty = false; renderSM(true); };
  const del = body.querySelector('#smDel'); if (del) del.onclick = async () => { if (!ask(t('smForgetQ'))) return; try { SM = await api('smnode', { method: 'POST', body: { code: '' } }); smEditing = false; smDirty = false; renderSM(true); } catch (er) { toast(er.message); } };
}
setInterval(() => { if (view === 'dash' && document.visibilityState === 'visible' && !$('#app').classList.contains('hidden')) loadSM(); }, 10000);

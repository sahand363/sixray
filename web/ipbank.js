'use strict';
// Clean IP bank page (since 0.5.9). Uses app.js helpers (t, T, api, esc, modal, toast, copy, ago).

Object.assign(T.en, {
  ipbank: 'Clean IPs', ibHint: 'Cloudflare IPs that work well from inside Iran, per operator and port, best first. They come from SixSpeed runs of people you gave a token, or you paste them here. A run behind a VPN is refused; a run on a weak line does not move the scores; an IP is switched off by itself only after it fails to connect in 3 runs on 2 different days (a pinned IP never is).',
  ibAll: 'All operators', ibAllPorts: 'All ports', ibImport: 'Paste results', ibTokens: 'Tokens', ibNewToken: 'New token', ibRuns: 'Recent runs',
  ibIP: 'IP', ibPort: 'Port', ibSpeed: 'Speed', ibPing: 'Ping', ibScore: 'Score', ibTests: 'Tests', ibLast: 'Last worked', ibBy: 'From',
  ibUse: 'Use', ibPin: 'Pin', ibApprove: 'Approve', ibRevive: 'Turn back on', ibEmpty: 'No IPs yet. Paste SixSpeed results or give someone a token.',
  stOk: 'ok', stOff: 'off', stPending: 'waiting for confirmation', stAuto: 'stopped working',
  ibOp: 'Operator', ibDefPort: 'Port for lines without one', ibText: 'SixSpeed results.txt / found-ips.txt, or one IP per line (ip or ip:port)',
  ibTokName: 'Name (e.g. Ali – Irancell)', ibTrust: 'Trust', trTrusted: 'Trusted: results count at once', trNew: 'New: new IPs wait until someone else confirms them',
  ibDaily: 'Uploads per day', ibMax: 'IPs per upload', ibRetest: 'May read the bank\'s best IPs to test them again', ibRevoke: 'Revoke', ibUnrevoke: 'Allow again', ibNewKey: 'New key',
  ibTokHint: 'Give this line to the person. They paste it once in SixSpeed. It can only send test results; it cannot open the panel.',
  ibUploads: 'uploads', ibUseful: 'useful', ibRevoked: 'revoked', ibNoTok: 'No tokens yet.', ibNoRuns: 'No runs yet.',
  ibWeak: 'weak line', ibSusp: 'suspicious (VPN?)', ibAdded: 'new', ibNewPath: 'New upload address', ibNewPathQ: 'Every token stops working until you hand it out again. Continue?',
  ibDelSel: 'Delete', ibNote: 'Note', ibPanel: 'panel', ibUrl: 'Upload address',
  ibCfg: 'Settings', ibSugg: 'Best client settings per operator', ibSuggHint: 'What most of each operator\'s best IPs worked with in SixSpeed (IPs waiting for confirmation, switched off, and runs that looked like a VPN do not count). Apply puts them in the client settings of an inbound: only the links change, users update their subscription.',
  ibNoSugg: 'No settings yet: they come with uploads from SixSpeed 0.6.1 or newer.', ibApply: 'Apply to inbound', ibApplyTo: 'Inbound', ibAgree: 'of', ibNoIb: 'No inbound with this transport', ibApplied: 'Settings applied. Users update their subscription.',
  ibFragNote: 'Fragment cannot go in a link: set it in the client app', ibAnyHost: 'any domain', ibApplyQ: 'This replaces the inbound\'s client settings (the link port stays). Continue?',
  ibSus: 'Maybe clean', ibSusHint: 'IPs that answered SixSpeed\'s TLS check but did not pass the tunnel test (or were not speed-tested). They are never used in links. SixSpeed\'s "Retest bank" tries them again: one working test moves an IP to the list above, failing in 4 runs on 2 different days deletes it.',
  ibSusNone: 'No maybe-clean IPs yet (they come from SixSpeed 0.6.4 or newer).', ibSeen: 'Seen', ibFailsN: 'Failed', ibDelOp: 'Delete this list', ibMore: 'more',
  ibToIb: 'Add to inbound', ibToIbHint: 'The selected IPs go into this operator\'s list of a CDN inbound. Clients set to this operator or to "All operators" (the default) get a link for each. At most 20 per operator.',
  ibAppend: 'Add to the list there', ibReplace: 'Replace the list there', ibNoCDN: 'No CDN inbound yet.', ibAddedTo: 'Added. Clients of this operator update their subscription.',
  ibPick: 'Pick from the clean IP bank', ibAllPortsToo: 'Show other ports too', ibNoneFor: 'No working IP for this operator in the bank.', ibAdd: 'Add', ibLines: 'IPs', ibChooseOp: 'Choose an operator above first (not "All")'
});
Object.assign(T.fa, {
  ipbank: 'آی‌پی تمیز', ibHint: 'آی‌پی‌های کلادفلری که از داخل ایران خوب کار می‌کنند، برای هر اپراتور و پورت، بهترین در بالا. از تست‌های SixSpeed کسانی که به آن‌ها توکن داده‌اید می‌آیند، یا خودتان اینجا می‌چسبانید. تست پشت VPN قبول نمی‌شود؛ تست با اینترنت ضعیف امتیازها را جابه‌جا نمی‌کند؛ آی‌پی فقط وقتی خودکار خاموش می‌شود که در ۳ تست در ۲ روز مختلف اصلاً وصل نشود (آی‌پی سنجاق‌شده هیچ‌وقت).',
  ibAll: 'همه اپراتورها', ibAllPorts: 'همه پورت‌ها', ibImport: 'چسباندن نتیجه', ibTokens: 'توکن‌ها', ibNewToken: 'توکن جدید', ibRuns: 'تست‌های اخیر',
  ibIP: 'آی‌پی', ibPort: 'پورت', ibSpeed: 'سرعت', ibPing: 'پینگ', ibScore: 'امتیاز', ibTests: 'تست', ibLast: 'آخرین بار سالم', ibBy: 'از طرف',
  ibUse: 'استفاده', ibPin: 'سنجاق', ibApprove: 'تأیید', ibRevive: 'روشن کردن دوباره', ibEmpty: 'هنوز آی‌پی نیست. نتیجه‌ی SixSpeed را بچسبانید یا به کسی توکن بدهید.',
  stOk: 'سالم', stOff: 'خاموش', stPending: 'منتظر تأیید', stAuto: 'از کار افتاده',
  ibOp: 'اپراتور', ibDefPort: 'پورت برای خط‌های بدون پورت', ibText: 'فایل results.txt یا found-ips.txt برنامه SixSpeed، یا هر خط یک آی‌پی (ip یا ip:port)',
  ibTokName: 'نام (مثلاً علی – ایرانسل)', ibTrust: 'اعتماد', trTrusted: 'مورد اعتماد: نتیجه فوراً حساب می‌شود', trNew: 'تازه‌وارد: آی‌پی جدید تا تأیید یک نفر دیگر منتظر می‌ماند',
  ibDaily: 'ارسال در روز', ibMax: 'آی‌پی در هر ارسال', ibRetest: 'اجازه دیدن بهترین آی‌پی‌های بانک برای تست دوباره', ibRevoke: 'باطل کردن', ibUnrevoke: 'اجازه دوباره', ibNewKey: 'کلید جدید',
  ibTokHint: 'این خط را به آن شخص بدهید تا یک بار در SixSpeed بچسباند. فقط می‌تواند نتیجه تست بفرستد و به پنل دسترسی ندارد.',
  ibUploads: 'ارسال', ibUseful: 'مفید', ibRevoked: 'باطل شده', ibNoTok: 'هنوز توکنی نیست.', ibNoRuns: 'هنوز تستی نرسیده.',
  ibWeak: 'اینترنت ضعیف', ibSusp: 'مشکوک (VPN؟)', ibAdded: 'جدید', ibNewPath: 'آدرس آپلود جدید', ibNewPathQ: 'همه توکن‌ها تا وقتی دوباره بدهید کار نمی‌کنند. ادامه؟',
  ibDelSel: 'حذف', ibNote: 'یادداشت', ibPanel: 'پنل', ibUrl: 'آدرس آپلود',
  ibCfg: 'تنظیمات', ibSugg: 'بهترین تنظیمات کلاینت برای هر اپراتور', ibSuggHint: 'تنظیماتی که بیشتر آی‌پی‌های برتر هر اپراتور در SixSpeed با آن خوب کار کرده‌اند (آی‌پی منتظر تأیید، خاموش و تست‌های مشکوک به VPN حساب نمی‌شوند). «اعمال» آن‌ها را در تنظیمات کلاینت یک اینباند می‌گذارد: فقط لینک‌ها عوض می‌شوند و کاربران سابسکریپشن را به‌روز می‌کنند.',
  ibNoSugg: 'هنوز تنظیماتی نرسیده: با ارسال‌های SixSpeed نسخه 0.6.1 یا جدیدتر می‌آید.', ibApply: 'اعمال روی اینباند', ibApplyTo: 'اینباند', ibAgree: 'از', ibNoIb: 'اینباندی با این نوع اتصال نیست', ibApplied: 'تنظیمات اعمال شد. کاربران سابسکریپشن را به‌روز کنند.',
  ibFragNote: 'Fragment در لینک جا نمی‌شود: در برنامه کاربر تنظیمش کنید', ibAnyHost: 'هر دامنه', ibApplyQ: 'تنظیمات کلاینت این اینباند عوض می‌شود (پورت لینک همان می‌ماند). ادامه؟',
  ibSus: 'مشکوک به سالم', ibSusHint: 'آی‌پی‌هایی که به بررسی TLS برنامه SixSpeed جواب دادند ولی از تست تونل رد نشدند (یا تست سرعت نشدند). هیچ‌وقت در لینک‌ها نمی‌آیند. «تست دوباره بانک» در SixSpeed دوباره امتحانشان می‌کند: با یک تست موفق به فهرست بالا می‌روند و اگر در ۴ تست در ۲ روز مختلف رد شوند پاک می‌شوند.',
  ibSusNone: 'هنوز آی‌پی مشکوک به سالم نیست (از SixSpeed نسخه 0.6.4 به بعد می‌آید).', ibSeen: 'دیده شده', ibFailsN: 'رد شده', ibDelOp: 'پاک کردن این فهرست', ibMore: 'تای دیگر',
  ibToIb: 'افزودن به اینباند', ibToIbHint: 'آی‌پی‌های انتخاب‌شده به فهرست این اپراتور در یک اینباند CDN می‌روند. کاربرانی که اپراتورشان همین است یا «همه اپراتورها» (پیش‌فرض)، برای هر کدام یک لینک می‌گیرند. حداکثر ۲۰ برای هر اپراتور.',
  ibAppend: 'به فهرست آنجا اضافه شود', ibReplace: 'جای فهرست آنجا بنشیند', ibNoCDN: 'هنوز اینباند CDN ندارید.', ibAddedTo: 'اضافه شد. کاربران این اپراتور سابسکریپشن را به‌روز کنند.',
  ibPick: 'انتخاب از مخزن آی‌پی تمیز', ibAllPortsToo: 'پورت‌های دیگر هم نشان داده شود', ibNoneFor: 'برای این اپراتور آی‌پی سالمی در مخزن نیست.', ibAdd: 'افزودن', ibLines: 'آی‌پی', ibChooseOp: 'اول بالای جدول یک اپراتور انتخاب کنید (نه «همه»)'
});

const OPFA = { mci: 'همراه اول', irancell: 'ایرانسل', tci: 'مخابرات', rightel: 'رایتل', shatel: 'شاتل', asiatech: 'آسیاتک', respina: 'رسپینا', mobinnet: 'مبین‌نت', afranet: 'افرانت', parsonline: 'پارس‌آنلاین', hiweb: 'های‌وب', other: 'سایر شبکه‌های ایران' };
let IB = null, ibAt = 0, ibLang = '', ibOpSel = '', ibPortSel = 0, ibShowTok = new Set();
const opName = k => lang === 'fa' ? (OPFA[k] || k) : ((IB && IB.ops.find(o => o.key === k) || {}).name || k);
const stTxt = s => ({ ok: t('stOk'), off: t('stOff'), pending: t('stPending'), 'auto-off': t('stAuto') }[s] || s);
const stCls = s => ({ ok: 'ok', off: 'gray', pending: 'warn', 'auto-off': 'bad' }[s] || 'gray');

// called on every render of the page: data again after 60 s, drawn again only when it changed
function ibOnShow() {
  if (!IB || Date.now() - ibAt > 60000) { ibAt = Date.now(); loadIB(); }
  else if (ibLang !== lang || !$('#ibBody').children.length) renderIB();
}
async function loadIB() {
  try { IB = await api('ipbank'); ibAt = Date.now(); renderIB(); } catch (e) { if (e.message !== 'login') toast(e.message); }
}
async function ibDo(path, method, body) {
  try { IB = await api(path, { method, body }); renderIB(); return true; } catch (e) { toast(e.message, 6000); return false; }
}

function renderIB() {
  const el = $('#ibBody');
  if (!el) return;
  if (!IB) { el.innerHTML = '<div class="card empty">…</div>'; return; }
  ibLang = lang;
  const counts = {}; IB.entries.forEach(e => { counts[e.op] = (counts[e.op] || 0) + 1; });
  const ports = [...new Set(IB.entries.map(e => e.port))].sort((a, b) => a - b);
  const list = IB.entries.filter(e => (!ibOpSel || e.op === ibOpSel) && (!ibPortSel || e.port === ibPortSel));
  const opBtns = [['', t('ibAll') + ' (' + IB.entries.length + ')'], ...IB.ops.filter(o => counts[o.key]).map(o => [o.key, opName(o.key) + ' (' + counts[o.key] + ')'])]
    .map(([k, l]) => `<button class="btn small${ibOpSel === k ? ' primary' : ''}" data-op="${k}">${esc(l)}</button>`).join(' ');
  const portSel = `<select id="ibPort"><option value="0">${t('ibAllPorts')}</option>${ports.map(p => `<option value="${p}"${p === ibPortSel ? ' selected' : ''}>${p}</option>`).join('')}</select>`;
  const rows = list.map((e, i) => `<tr data-k="${esc(e.key)}">
    <td><input type="checkbox" data-sel></td>
    <td class="mono">${i + 1}. ${esc(e.ip)}${e.note ? `<div class="muted small">${esc(e.note)}</div>` : ''}</td>
    <td>${e.port}</td><td>${esc(opName(e.op))}</td>
    <td>${e.mbps ? e.mbps.toFixed(1) + ' Mbps' : '—'}</td><td>${e.pingMs ? Math.round(e.pingMs) + ' ms' : '—'}</td>
    <td>${e.score.toFixed(0)}</td><td>${e.runs}${e.fails ? ` <span class="pill bad">✕${e.fails}</span>` : ''}</td>
    <td class="small mono">${cfgTxt(e.cfg) || '—'}</td>
    <td>${e.lastOk ? ago(e.lastOk) : '—'}</td><td>${esc(e.byName === 'panel' ? t('ibPanel') : e.byName || '—')}</td>
    <td><span class="pill ${stCls(e.status)}">${esc(stTxt(e.status))}</span></td>
    <td><label class="selall"><input type="checkbox" data-f="enabled"${e.enabled ? ' checked' : ''}>${t('ibUse')}</label></td>
    <td><label class="selall"><input type="checkbox" data-f="pinned"${e.pinned ? ' checked' : ''}>📌</label></td>
    <td class="nowrap">${e.pending ? `<button class="btn small" data-x="approve">${t('ibApprove')}</button>` : ''}${e.autoOff && !e.pinned ? `<button class="btn small" data-x="revive">${t('ibRevive')}</button>` : ''}<button class="btn small ghost" data-x="note">✎</button></td>
  </tr>`).join('');
  const toks = IB.contribs.length ? IB.contribs.map(c => `<div class="ibtok" data-c="${esc(c.id)}">
      <div class="row-between"><b>${esc(c.name)}</b><span>${c.revoked ? `<span class="pill bad">${t('ibRevoked')}</span>` : `<span class="pill ${c.trust === 'trusted' ? 'ok' : 'warn'}">${c.trust === 'trusted' ? t('trTrusted').split(':')[0] : t('trNew').split(':')[0]}</span>`}
      <span class="muted small">${c.uploads} ${t('ibUploads')} · ${c.useful} ${t('ibUseful')}${c.lastUse ? ' · ' + ago(c.lastUse) + (c.lastOp ? ' · ' + esc(opName(c.lastOp)) : '') : ''}</span></span></div>
      ${ibShowTok.has(c.id) ? `<div class="copy"><input readonly value="${esc(c.token)}"><button class="btn small" data-t2="copy">${t('copy')}</button></div><p class="muted small">${t('ibTokHint')}</p>` : ''}
      <div class="actions"><button class="btn small" data-t2="show">${ibShowTok.has(c.id) ? t('hide') : t('show')}</button><button class="btn small" data-t2="edit">${t('edit')}</button>
      <button class="btn small" data-t2="revoke">${c.revoked ? t('ibUnrevoke') : t('ibRevoke')}</button><button class="btn small" data-t2="newkey">${t('ibNewKey')}</button><button class="btn small danger" data-t2="del">${t('del')}</button></div>
    </div>`).join('') : `<p class="muted">${t('ibNoTok')}</p>`;
  const runs = IB.sessions.length ? IB.sessions.map(s => `<div class="ibrun"><span>${ago(s.at)}</span> · <b>${esc(IB.names[s.by] === 'panel' ? t('ibPanel') : IB.names[s.by] || s.by)}</b> · ${esc(opName(s.op))} · ${s.count} ${t('ibTests')}${s.added ? ' · ' + s.added + ' ' + t('ibAdded') : ''}${s.suspects ? ' · ' + s.suspects + ' ' + t('ibSus') : ''}${s.scanned ? ' · ' + s.passed + '/' + s.scanned : ''}${s.weak ? ` <span class="pill warn">${t('ibWeak')}</span>` : ''}${s.susp ? ` <span class="pill bad">${t('ibSusp')}</span>` : ''}</div>`).join('') : `<p class="muted">${t('ibNoRuns')}</p>`;
  el.innerHTML = `<div class="card"><div class="inrow ibops">${opBtns} ${portSel}</div>
      ${list.length ? `<div class="ibscroll"><table class="ibt"><thead><tr><th><input type="checkbox" id="ibAllSel"></th><th>${t('ibIP')}</th><th>${t('ibPort')}</th><th>${t('ibOp')}</th><th>${t('ibSpeed')}</th><th>${t('ibPing')}</th><th>${t('ibScore')}</th><th>${t('ibTests')}</th><th>${t('ibCfg')}</th><th>${t('ibLast')}</th><th>${t('ibBy')}</th><th>${t('state')}</th><th></th><th></th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
      <div class="actions"><button class="btn small primary" id="ibToIb">${t('ibToIb')}</button><button class="btn small danger" id="ibDel">${t('ibDelSel')}</button></div>` : `<p class="muted">${t('ibEmpty')}</p>`}</div>
    <div class="card">${susHTML()}</div>
    <div class="card"><h3>${t('ibSugg')}</h3><p class="muted small">${t('ibSuggHint')}</p>${suggHTML()}</div>
    <div class="card"><div class="row-between"><h3>${t('ibTokens')}</h3><span class="inrow"><button class="btn small" id="ibNewPath">${t('ibNewPath')}</button><button class="btn small primary" id="ibNewTok">${t('ibNewToken')}</button></span></div>
      <p class="muted small">${t('ibUrl')}: <span class="mono">${esc(IB.uploadUrl)}</span></p>${toks}</div>
    <div class="card"><h3>${t('ibRuns')}</h3>${runs}</div>`;

  el.querySelectorAll('[data-op]').forEach(b => b.onclick = () => { ibOpSel = b.dataset.op; renderIB(); });
  $('#ibPort').onchange = e => { ibPortSel = +e.target.value; renderIB(); };
  const all = $('#ibAllSel'); if (all) all.onchange = () => el.querySelectorAll('[data-sel]').forEach(x => x.checked = all.checked);
  const del = $('#ibDel'); if (del) del.onclick = () => {
    const keys = [...el.querySelectorAll('[data-sel]:checked')].map(x => x.closest('tr').dataset.k);
    if (keys.length && ask(t('confirmDel'))) ibDo('ipbank/entries/delete', 'POST', { keys });
  };
  const ti = $('#ibToIb'); if (ti) ti.onclick = () => {
    const keys = [...el.querySelectorAll('[data-sel]:checked')].map(x => x.closest('tr').dataset.k);
    if (keys.length) toInboundForm(IB.entries.filter(e => keys.includes(e.key)));
  };
  el.querySelectorAll('tr[data-k] [data-f]').forEach(x => x.onchange = () => ibDo('ipbank/entries', 'PUT', { keys: [x.closest('tr').dataset.k], [x.dataset.f]: x.checked }));
  el.querySelectorAll('tr[data-k] [data-x]').forEach(x => x.onclick = () => {
    const k = x.closest('tr').dataset.k, e = IB.entries.find(y => y.key === k);
    if (x.dataset.x === 'approve') ibDo('ipbank/entries', 'PUT', { keys: [k], approve: true });
    if (x.dataset.x === 'revive') ibDo('ipbank/entries', 'PUT', { keys: [k], revive: true });
    if (x.dataset.x === 'note') { const n = prompt(t('ibNote'), e.note || ''); if (n !== null) ibDo('ipbank/entries', 'PUT', { keys: [k], note: n }); }
  });
  el.querySelectorAll('.ibsug [data-apply]').forEach(b => b.onclick = () => applySugg(+b.dataset.apply, b.closest('.ibsug').querySelector('select')));
  const sa = $('#ibSusAll'); if (sa) sa.onchange = () => el.querySelectorAll('[data-ssel]').forEach(x => x.checked = sa.checked);
  const sd = $('#ibSusDel'); if (sd) sd.onclick = () => {
    const keys = [...el.querySelectorAll('[data-ssel]:checked')].map(x => x.closest('tr').dataset.sk);
    if (keys.length && ask(t('confirmDel'))) ibDo('ipbank/suspects/delete', 'POST', { keys });
  };
  const so = $('#ibSusDelOp'); if (so) so.onclick = () => { if (ask(t('confirmDel'))) ibDo('ipbank/suspects/delete', 'POST', ibOpSel ? { op: ibOpSel } : { all: true }); };
  $('#ibNewTok').onclick = () => tokenForm(null);
  $('#ibNewPath').onclick = () => { if (ask(t('ibNewPathQ'))) ibDo('ipbank/newpath', 'POST', {}); };
  el.querySelectorAll('.ibtok [data-t2]').forEach(b => b.onclick = async () => {
    const id = b.closest('[data-c]').dataset.c, c = IB.contribs.find(x => x.id === id), a = b.dataset.t2;
    if (a === 'copy') return copy(c.token);
    if (a === 'show') { ibShowTok.has(id) ? ibShowTok.delete(id) : ibShowTok.add(id); return renderIB(); }
    if (a === 'edit') return tokenForm(c);
    if (a === 'revoke') return ibDo('ipbank/contribs/' + id, 'PUT', { revoked: !c.revoked });
    if (a === 'newkey') { if (ask(t('ibNewKey') + '?')) { await ibDo('ipbank/contribs/' + id, 'PUT', { newKey: true }); ibShowTok.add(id); renderIB(); } return; }
    if (a === 'del' && ask(t('confirmDel'))) ibDo('ipbank/contribs/' + id, 'DELETE');
  });
}

// the "maybe clean" list of the chosen operator (since 0.5.11)
function susHTML() {
  const cnt = IB.suspectCounts || {}, all = IB.suspects || [];
  const total = Object.values(cnt).reduce((a, b) => a + b, 0);
  const counts = Object.keys(cnt).sort((a, b) => cnt[b] - cnt[a]).map(k => `${esc(opName(k))}: ${cnt[k]}`).join(' · ');
  const list = all.filter(x => (!ibOpSel || x.op === ibOpSel) && (!ibPortSel || x.port === ibPortSel));
  const n = ibOpSel ? (cnt[ibOpSel] || 0) : total, shown = list.slice(0, 100);
  const head = `<div class="row-between"><h3>${t('ibSus')} (${n})</h3>${n ? `<span class="inrow"><button class="btn small danger" id="ibSusDel">${t('ibDelSel')}</button><button class="btn small" id="ibSusDelOp">${t('ibDelOp')}</button></span>` : ''}</div>
    <p class="muted small">${t('ibSusHint')}</p>${counts ? `<p class="small">${counts}</p>` : ''}`;
  if (!list.length) return head + `<p class="muted">${t('ibSusNone')}</p>`;
  return head + `<div class="ibscroll"><table class="ibt"><thead><tr><th><input type="checkbox" id="ibSusAll"></th><th>${t('ibIP')}</th><th>${t('ibPort')}</th><th>${t('ibOp')}</th><th>${t('ibSeen')}</th><th>${t('ibFailsN')}</th><th>${t('ibLast')}</th><th>${t('ibBy')}</th></tr></thead><tbody>
    ${shown.map(x => `<tr data-sk="${esc(x.key)}"><td><input type="checkbox" data-ssel></td><td class="mono">${esc(x.ip)}</td><td>${x.port}</td><td>${esc(opName(x.op))}</td><td>${x.seen}</td><td>${x.failN ? `<span class="pill warn">${x.failN}/4</span>` : '0'}</td><td>${ago(x.lastSeen)}</td><td>${esc(x.by === 'admin' ? t('ibPanel') : IB.names[x.by] || x.by)}</td></tr>`).join('')}
    </tbody></table></div>${list.length > shown.length ? `<p class="muted small">+${list.length - shown.length} ${t('ibMore')}</p>` : ''}`;
}

// settings as short text: fp · mode · alpn · xmux · frag
function cfgTxt(c) {
  if (!c) return '';
  const f = c.frag ? 'frag ' + [c.frag.packets, c.frag.length, c.frag.interval].join(',') : '';
  return [c.fp, c.mode, c.alpn, c.xmux ? 'xmux ' + c.xmux : '', f].filter(Boolean).map(esc).join(' · ');
}
// inbounds the settings of a suggestion fit: same transport, same domain when known
function suggInbounds(s) {
  return (S.inbounds || []).filter(ib => ib.security !== 'none' && ib.network === s.net && (!s.host || !ib.sni || ib.sni.toLowerCase() === s.host));
}
function suggHTML() {
  const list = (IB.suggest || []).filter(s => !ibOpSel || s.op === ibOpSel);
  if (!list.length) return `<p class="muted">${t('ibNoSugg')}</p>`;
  return list.map(s => {
    const i = IB.suggest.indexOf(s), c = s.cfg, a = s.agree, n = s.ips;
    const part = (lbl, v, k) => v ? `<span><b>${lbl}</b> <span class="mono">${esc(v)}</span> <span class="muted small">(${a[k]} ${t('ibAgree')} ${n})</span></span>` : '';
    const fr = c.frag ? [c.frag.packets, c.frag.length, c.frag.interval].join(',') : '';
    const ibs = suggInbounds(s);
    return `<div class="ibsug"><div class="row-between"><b>${esc(opName(s.op))} · ${esc(s.net || '—')} · <span class="mono">${esc(s.host || t('ibAnyHost'))}</span></b><span class="muted small">${n} IP · ${s.mbps.toFixed(1)} Mbps</span></div>
      <div class="inrow ibcfg">${part('fp', c.fp, 'fp')}${part('mode', c.mode, 'mode')}${part('alpn', c.alpn, 'alpn')}${part('xmux', c.xmux, 'xmux')}${part('fragment', fr, 'frag')}</div>
      ${fr ? `<p class="muted small">${t('ibFragNote')}: <span class="mono">${esc(fr)}</span></p>` : ''}
      ${ibs.length ? `<div class="inrow"><select>${ibs.map(ib => `<option value="${esc(ib.id)}">${esc(ib.remark || ib.tag)} · ${ib.port}${ib.sni ? ' · ' + esc(ib.sni) : ''}</option>`).join('')}</select><button class="btn small primary" data-apply="${i}">${t('ibApply')}</button></div>` : `<p class="muted small">${t('ibNoIb')}</p>`}
    </div>`;
  }).join('');
}
async function applySugg(i, sel) {
  const s = IB.suggest[i], ib = sel && (S.inbounds || []).find(x => x.id === sel.value);
  if (!s || !ib || !ask(t('ibApplyQ'))) return;
  const o = ib.client || {}, c = s.cfg;
  const mode = s.net === 'xhttp' ? (c.mode || '') : (o.mode || '');
  const client = { fp: c.fp || o.fp || '', alpn: ib.network === 'xhttp' || ib.network === 'tcp' ? (c.alpn || '') : (o.alpn || ''), mode, xmux: s.net === 'xhttp' ? (c.xmux || '') : (o.xmux || ''), linkPort: o.linkPort || 0 };
  try { const r = await api('inbounds/' + ib.id, { method: 'PUT', body: { client } }); toast(r.warning || t('ibApplied'), r.warning ? 8000 : 3000); load(); }
  catch (e) { toast(e.message, 6000); }
}

function tokenForm(c) {
  const m = modal(`<h3>${c ? t('edit') : t('ibNewToken')}</h3><form id="tokF" class="form">
    <label><span>${t('ibTokName')}</span><input name="name" maxlength="40" required value="${esc(c ? c.name : '')}"></label>
    <label><span>${t('ibTrust')}</span><select name="trust"><option value="new">${t('trNew')}</option><option value="trusted"${c && c.trust === 'trusted' ? ' selected' : ''}>${t('trTrusted')}</option></select></label>
    <label><span>${t('ibDaily')}</span><input name="daily" type="number" min="1" max="500" value="${c ? c.dailyLimit : 20}"></label>
    <label><span>${t('ibMax')}</span><input name="max" type="number" min="1" max="200" value="${c ? c.maxIps : 30}"></label>
    <label class="pitem"><input type="checkbox" name="retest"${c && c.canRetest ? ' checked' : ''}><span>${t('ibRetest')}</span></label>
    <div class="actions"><button type="button" class="btn" id="tokX">${t('cancel')}</button><button class="btn primary">${c ? t('save') : t('create')}</button></div></form>`);
  m.querySelector('#tokX').onclick = closeModal;
  m.querySelector('#tokF').onsubmit = async e => {
    e.preventDefault(); const f = new FormData(e.target);
    const body = { name: f.get('name'), trust: f.get('trust'), dailyLimit: +f.get('daily'), maxIps: +f.get('max'), canRetest: !!f.get('retest') };
    const before = new Set(IB.contribs.map(x => x.id));
    if (await ibDo(c ? 'ipbank/contribs/' + c.id : 'ipbank/contribs', c ? 'PUT' : 'POST', body)) {
      closeModal();
      if (!c) { const n = IB.contribs.find(x => !before.has(x.id)); if (n) { ibShowTok.add(n.id); renderIB(); } }
    }
  };
}

function importForm() {
  const ops = (IB ? IB.ops : []).map(o => `<option value="${o.key}">${esc(opName(o.key))}</option>`).join('');
  const m = modal(`<h3>${t('ibImport')}</h3><form id="impF" class="form">
    <label><span>${t('ibOp')}</span><select name="op">${ops}</select></label>
    <label><span>${t('ibDefPort')}</span><input name="port" type="number" min="1" max="65535" value="443"></label>
    <label class="full"><span>${t('ibText')}</span><textarea name="text" rows="14" class="mono ibpaste" required></textarea><small class="muted" id="impN">0 ${t('ibLines')} (≤ 200)</small></label>
    <div class="actions"><button type="button" class="btn" id="impX">${t('cancel')}</button><button class="btn primary">${t('save')}</button></div></form>`);
  m.querySelector('#impX').onclick = closeModal;
  const ta = m.querySelector('[name=text]');
  ta.oninput = () => { const n = (ta.value.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/gm) || []).length; m.querySelector('#impN').textContent = n + ' ' + t('ibLines') + ' (≤ 200)'; };
  m.querySelector('#impF').onsubmit = async e => {
    e.preventDefault(); const f = new FormData(e.target);
    if (await ibDo('ipbank/import', 'POST', { op: f.get('op'), port: +f.get('port') || 443, text: f.get('text') })) closeModal();
  };
}
{ const b = document.getElementById('ibImportBtn'); if (b) b.onclick = importForm; }

// ---------- bank IPs into CDN inbounds (since 0.5.12) ----------
const cdnInbounds = () => (S.inbounds || []).filter(ib => ib.onNode && !ib.direct);
const ibLinkPort = ib => (ib.client && ib.client.linkPort) || ib.port;
function mergeAddrs(old, add, replace) {
  const out = replace ? [] : [...old];
  add.forEach(a => { if (!out.includes(a)) out.push(a); });
  return out.slice(0, 20);
}
// from the bank page: the selected IPs into one operator's list of an inbound
function toInboundForm(sel) {
  const ibs = cdnInbounds();
  if (!ibs.length) return toast(t('ibNoCDN'), 5000);
  const ops = [...new Set(sel.map(e => e.op))];
  if (ops.length !== 1) return toast(t('ibChooseOp'), 5000);
  const op = ops[0];
  const m = modal(`<h3>${t('ibToIb')} — ${esc(opName(op))}</h3><form class="form" id="tiF">
    <p class="muted full">${t('ibToIbHint')}</p>
    <p class="full mono small">${sel.map(e => esc(e.ip) + ':' + e.port).join(', ')}</p>
    <label class="full"><span>${t('ibApplyTo')}</span><select name="ib">${ibs.map(ib => `<option value="${ib.id}">${esc(ib.remark)} · ${esc(ib.network)} :${ibLinkPort(ib)}</option>`).join('')}</select></label>
    <label class="switch full"><input type="radio" name="how" value="add" checked><span>${t('ibAppend')}</span></label>
    <label class="switch full"><input type="radio" name="how" value="replace"><span>${t('ibReplace')}</span></label>
    <p class="err full" id="tiErr"></p>
    <div class="actions full"><button type="button" class="btn" id="tiX">${t('cancel')}</button><button class="btn primary">${t('save')}</button></div></form>`);
  m.querySelector('#tiX').onclick = closeModal;
  m.querySelector('#tiF').onsubmit = async e => {
    e.preventDefault(); const f = new FormData(e.target);
    const ib = ibs.find(x => x.id === f.get('ib'));
    const list = mergeAddrs((ib.opAddrs || {})[op] || [], sel.map(e => e.ip), f.get('how') === 'replace');
    try { const r = await api('inbounds/' + ib.id, { method: 'PUT', body: { opAddrs: { [op]: list.join('\n') } } }); closeModal(); toast(r.warning || t('ibAddedTo'), r.warning ? 8000 : 3500); load(); }
    catch (er) { m.querySelector('#tiErr').textContent = er.message; }
  };
}
// from an inbound's form: tick bank IPs of one operator into a textarea
async function pickFromBank(ib, op, ta) {
  try { if (!IB) { IB = await api('ipbank'); ibAt = Date.now(); } } catch (e) { return toast(e.message, 5000); }
  const port = ibLinkPort(ib);
  const good = IB.entries.filter(e => e.op === op && e.status === 'ok');
  const draw = allPorts => {
    const list = good.filter(e => allPorts || !port || e.port === port).slice(0, 60);
    return list.length ? list.map(e => `<label class="pitem"><input type="checkbox" value="${esc(e.ip)}"> <span class="mono">${esc(e.ip)}:${e.port}</span> <span class="muted small">${e.mbps ? e.mbps.toFixed(1) + ' Mbps' : ''}${e.pingMs ? ' · ' + Math.round(e.pingMs) + ' ms' : ''} · ${e.score.toFixed(0)}</span></label>`).join('') : `<p class="muted">${t('ibNoneFor')}</p>`;
  };
  const box = document.createElement('div');
  box.className = 'modal';
  box.innerHTML = `<div class="card modal-card"><h3>${t('ibPick')} — ${esc(opName(op))}</h3>
    <label class="switch"><input type="checkbox" id="pkAll"><span>${t('ibAllPortsToo')}</span></label>
    <div class="stack ibpick" id="pkList">${draw(false)}</div>
    <div class="actions"><button type="button" class="btn" id="pkX">${t('cancel')}</button><button type="button" class="btn primary" id="pkOk">${t('ibAdd')}</button></div></div>`;
  document.body.appendChild(box);
  box.querySelector('#pkAll').onchange = e => { box.querySelector('#pkList').innerHTML = draw(e.target.checked); };
  box.querySelector('#pkX').onclick = () => box.remove();
  box.querySelector('#pkOk').onclick = () => {
    const add = [...box.querySelectorAll('#pkList input:checked')].map(x => x.value);
    const old = ta.value.split(/[\s,]+/).filter(Boolean);
    ta.value = mergeAddrs(old, add, false).join('\n');
    box.remove();
  };
}
// the per-operator address boxes in a CDN inbound's form
function opAddrsForm(ib) {
  const keys = Object.keys(OPFA), have = ib.opAddrs || {};
  return `<h4 class="full" style="margin:10px 0 0">${t('opAddrsT')}</h4><p class="muted full">${t('opAddrsHint')}</p>
    <details class="full"${Object.keys(have).length ? ' open' : ''}><summary>${t('opAddrsShow')} (${Object.keys(have).length})</summary>
    ${keys.map(k => `<div class="opaddr"><div class="row-between"><b>${esc(opName(k))}</b><button type="button" class="btn small" data-pick="${k}">${t('ibPick')}</button></div>
      <textarea class="ports" name="op_${k}" rows="2" dir="ltr">${esc((have[k] || []).join('\n'))}</textarea></div>`).join('')}</details>`;
}

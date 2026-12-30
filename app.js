/* EWROS MVP — local-first personal & business operating system.
   All data stays on this device (IndexedDB). No network calls, no accounts, no API keys. */
'use strict';
(() => {

// ---------- Constants ----------
const SCHEMA = 1;
const BRANCHES = ['Founder/Family','Rich AB Music','Publishing','Everyday Clothes','Every Hour','Every Source','Creator Commerce','Finance'];
const STATUSES = ['proposed','active','blocked','waiting','completed','paused','expired'];
const OPEN_STATUSES = ['proposed','active','blocked','waiting'];
const STAGES = ['Lead','Evaluate','Apply','Follow up','Accepted','Rejected','Deliver','Paid'];
const EVIDENCE_STAGES = ['Follow up','Accepted','Rejected','Deliver','Paid'];
const STAGE_HINT = {
  'Lead':'Found it. Nothing applied for yet.',
  'Evaluate':'Deciding if it is worth pursuing.',
  'Apply':'Preparing the application. Not submitted yet.',
  'Follow up':'Submitted — needs proof of submission.',
  'Accepted':'They said yes — needs proof.',
  'Rejected':'They said no — note how you know.',
  'Deliver':'Doing the work — needs proof of acceptance/contract.',
  'Paid':'Money received — needs proof of payment.'
};
const PRIVACY = [
  ['private','Private','Personal. Only you, on this device. Default.'],
  ['internal','Internal','Business work you might discuss with your team later.'],
  ['open','Open','Safe to share publicly (e.g. a released song).'],
  ['restricted','Restricted','Court, child, health, unemployment, bank, debt or credit matters. Store only a short reference here — keep the real documents elsewhere for now.']
];
const RISKS = ['none','low','medium','high'];
const STALE_DAYS = 14;
const SOON_DAYS = 7;
const AUTOLOCK_MS = 5 * 60 * 1000;
const FIELD_LABELS = {type:'Type',branch:'Branch',title:'Title / objective',owner:'Owner',status:'Status',stage:'Stage',source:'Source',lastConfirmed:'Last confirmed',due:'Due date',nextAction:'Next action',dependency:'Depends on',evidence:'Evidence',budget:'Budget impact',risk:'Risk',privacy:'Privacy',approval:'Needs founder approval',deletedAt:'Deleted'};

// ---------- Utils ----------
const $ = (s, r = document) => r.querySelector(s);
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const uid = () => (crypto.randomUUID ? crypto.randomUUID() : 'id-' + Date.now().toString(36) + Math.random().toString(36).slice(2));
const etDate = (d = new Date()) => new Intl.DateTimeFormat('en-CA', {timeZone:'America/New_York', year:'numeric', month:'2-digit', day:'2-digit'}).format(d);
const today = () => etDate();
const dayNum = (s) => { const [y,m,d] = s.split('-').map(Number); return Date.UTC(y, m-1, d) / 864e5; };
const daysFromToday = (s) => dayNum(s) - dayNum(today());
const isDate = (s) => /^\d{4}-\d{2}-\d{2}$/.test(s) && !isNaN(dayNum(s));
const fmtDay = (s) => { if (!s) return ''; const [y,m,d] = s.split('-').map(Number); return new Date(Date.UTC(y,m-1,d,12)).toLocaleDateString('en-US',{month:'short',day:'numeric',year: y === Number(today().slice(0,4)) ? undefined : 'numeric', timeZone:'UTC'}); };
const fmtStamp = (iso) => new Date(iso).toLocaleString('en-US',{timeZone:'America/New_York',month:'short',day:'numeric',hour:'numeric',minute:'2-digit'}) + ' ET';
const longToday = () => new Date().toLocaleDateString('en-US',{timeZone:'America/New_York',weekday:'long',month:'long',day:'numeric',year:'numeric'});
const cap = (s) => s ? s[0].toUpperCase() + s.slice(1) : s;
const money = (n) => (n < 0 ? '−$' : '+$') + Math.abs(n).toLocaleString('en-US',{maximumFractionDigits:2});

// ---------- Storage (IndexedDB → localStorage → memory) ----------
const store = {
  mode: 'memory', db: null, mem: null,
  async init() {
    try {
      this.db = await new Promise((res, rej) => {
        const r = indexedDB.open('ewros', 1);
        r.onupgradeneeded = () => r.result.createObjectStore('kv');
        r.onsuccess = () => res(r.result);
        r.onerror = () => rej(r.error);
        setTimeout(() => rej(new Error('timeout')), 4000);
      });
      // round-trip test
      await this._put('__probe', 1); await this._get('__probe');
      this.mode = 'idb'; return;
    } catch (e) { this.db = null; }
    try { localStorage.setItem('__ewros_probe','1'); localStorage.removeItem('__ewros_probe'); this.mode = 'local'; return; } catch (e) {}
    this.mode = 'memory';
  },
  _tx(m) { return this.db.transaction('kv', m).objectStore('kv'); },
  _get(k) { return new Promise((res, rej) => { const r = this._tx('readonly').get(k); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }); },
  _put(k, v) { return new Promise((res, rej) => { const t = this.db.transaction('kv','readwrite'); t.objectStore('kv').put(v, k); t.oncomplete = () => res(); t.onerror = () => rej(t.error); t.onabort = () => rej(t.error); }); },
  async get(k) {
    if (this.mode === 'idb') return this._get(k);
    if (this.mode === 'local') { const v = localStorage.getItem('ewros:' + k); return v ? JSON.parse(v) : undefined; }
    return this.mem?.[k];
  },
  async put(k, v) {
    if (this.mode === 'idb') return this._put(k, v);
    if (this.mode === 'local') { localStorage.setItem('ewros:' + k, JSON.stringify(v)); return; }
    (this.mem ||= {})[k] = structuredClone(v);
  }
};

// ---------- Optional passcode encryption (AES-GCM, key from PBKDF2) ----------
const vault = {
  key: null, salt: null, iter: 310000,
  b64(buf) { let s = ''; new Uint8Array(buf).forEach(b => s += String.fromCharCode(b)); return btoa(s); },
  unb64(s) { return Uint8Array.from(atob(s), c => c.charCodeAt(0)); },
  async derive(pass, salt, iter) {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({name:'PBKDF2', salt, iterations:iter, hash:'SHA-256'}, base, {name:'AES-GCM', length:256}, false, ['encrypt','decrypt']);
  },
  async seal(obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({name:'AES-GCM', iv}, this.key, new TextEncoder().encode(JSON.stringify(obj)));
    return {v:SCHEMA, enc:true, salt:this.b64(this.salt), iter:this.iter, iv:this.b64(iv), ct:this.b64(ct)};
  },
  async open(rec, pass) {
    const salt = this.unb64(rec.salt);
    const key = await this.derive(pass, salt, rec.iter);
    const pt = await crypto.subtle.decrypt({name:'AES-GCM', iv:this.unb64(rec.iv)}, key, this.unb64(rec.ct));
    this.key = key; this.salt = salt; this.iter = rec.iter;
    return JSON.parse(new TextDecoder().decode(pt));
  },
  async set(pass) { this.salt = crypto.getRandomValues(new Uint8Array(16)); this.key = await this.derive(pass, this.salt, this.iter); },
  clear() { this.key = null; this.salt = null; }
};

// ---------- State ----------
let S = null;               // {schema, items, log, meta}
let undoStack = [];
let ui = { tab:'today', q:'', type:'all', branch:'all', status:'open', reveal:new Set(), hiddenAt:0 };
const blank = () => ({schema:SCHEMA, items:[], log:[], meta:{createdAt:new Date().toISOString(), lastExport:null, sampleLoaded:false, locked:false}});

async function save() {
  const rec = S.meta.locked && vault.key ? await vault.seal(S) : {v:SCHEMA, enc:false, data:S};
  try { await store.put('state', rec); flashSaved(); }
  catch (e) { toast('Could not save on this device. Export a backup now.'); console.error(e); }
}
function flashSaved() {
  const el = $('#save-state');
  el.textContent = store.mode === 'memory' ? 'Not saved — preview only' : 'Saved on this device';
}

function snapshot(label) { undoStack.push({label, data:JSON.stringify({items:S.items, log:S.log, meta:S.meta})}); if (undoStack.length > 30) undoStack.shift(); }
function addLog(action, item, changes = [], note = '') {
  S.log.unshift({id:uid(), at:new Date().toISOString(), action, itemId:item?.id || null, itemTitle:item ? item.title : '', privacy:item?.privacy || 'private', changes, note});
  if (S.log.length > 5000) S.log.length = 5000;
}
async function commit(label, fn, {undo = true} = {}) {
  snapshot(label);
  fn();
  await save();
  render();
  if (undo) toast(label, 'Undo', undoLast);
}
async function undoLast() {
  const last = undoStack.pop();
  if (!last) { toast('Nothing to undo'); return; }
  const d = JSON.parse(last.data);
  S.items = d.items; S.log = d.log; S.meta = {...d.meta, locked:S.meta.locked};
  addLog('restored', null, [], 'Undid: ' + last.label);
  await save(); closeSheet(); render(); toast('Undone: ' + last.label);
}

// ---------- Item model ----------
function newItem(type) {
  const t = today();
  return {id:uid(), type, branch:'', title:'', owner:'Founder', status:'proposed', stage: type === 'opportunity' ? 'Lead' : null,
    source:'', lastConfirmed:t, due:'', nextAction:'', dependency:'', evidence:'', budget:null, risk:'none', privacy:'private', approval:false,
    sample:false, createdAt:new Date().toISOString(), updatedAt:new Date().toISOString(), deletedAt:null};
}
function validate(it, prev) {
  const e = {};
  const title = (it.title || '').trim();
  if (!title) e.title = 'Give it a title.';
  else if (title.length < 3) e.title = 'Use at least 3 characters.';
  else if (title.length > 140) e.title = 'Keep it under 140 characters.';
  if (!BRANCHES.includes(it.branch)) e.branch = 'Pick a branch.';
  if (!STATUSES.includes(it.status)) e.status = 'Pick a status.';
  if (it.due && !isDate(it.due)) e.due = 'Use a real date.';
  if (it.lastConfirmed && !isDate(it.lastConfirmed)) e.lastConfirmed = 'Use a real date.';
  if (it.lastConfirmed && isDate(it.lastConfirmed) && daysFromToday(it.lastConfirmed) > 0) e.lastConfirmed = 'Can’t be in the future.';
  if ((it.nextAction || '').length > 280) e.nextAction = 'Keep it under 280 characters.';
  if (it.budget !== null && it.budget !== '' && !Number.isFinite(Number(it.budget))) e.budget = 'Numbers only, e.g. -250 or 1200.';
  const evid = (it.evidence || '').trim();
  if (it.status === 'completed' && !evid) e.evidence = 'Completed needs evidence: what proves it’s done?';
  if (it.type === 'opportunity') {
    if (!STAGES.includes(it.stage)) e.stage = 'Pick a stage.';
    if (!prev && it.stage !== 'Lead') e.stage = 'New opportunities start at Lead.';
    const advanced = prev && it.stage !== prev.stage && EVIDENCE_STAGES.includes(it.stage);
    if (advanced && (!evid || evid === (prev.evidence || '').trim())) e.evidence = `Moving to “${it.stage}” needs new evidence (e.g. confirmation email, receipt).`;
    if (it.status === 'completed' && !['Paid','Rejected'].includes(it.stage)) e.status = 'An opportunity is completed only when it is Paid or Rejected.';
  }
  return e;
}
function diff(a, b) {
  const out = [];
  for (const k of Object.keys(FIELD_LABELS)) {
    const x = a[k] ?? '', y = b[k] ?? '';
    if (String(x) !== String(y)) out.push({field:k, from:x, to:y});
  }
  return out;
}
function live() { return S.items.filter(i => !i.deletedAt); }
function attention(it) {
  const r = [];
  if (!OPEN_STATUSES.includes(it.status)) return r;
  if (it.due) { const d = daysFromToday(it.due); if (d < 0) r.push(['overdue', `Overdue ${-d}d`, 0]); else if (d <= SOON_DAYS) r.push(['soon', d === 0 ? 'Due today' : `Due in ${d}d`, 1]); }
  if (it.approval) r.push(['approval', 'Needs your approval', 2]);
  if (it.status === 'blocked') r.push(['blocked', 'Blocked', 3]);
  if (it.status === 'waiting') r.push(['waiting', 'Waiting', 5]);
  if (!it.nextAction?.trim() && it.status !== 'waiting') r.push(['nonext', 'No next action', 4]);
  if (it.lastConfirmed && daysFromToday(it.lastConfirmed) < -STALE_DAYS) r.push(['stale', `Not confirmed in ${-daysFromToday(it.lastConfirmed)}d`, 6]);
  return r;
}
const score = (it) => Math.min(...attention(it).map(x => x[2]), 99);
const isMasked = (it) => it.privacy === 'restricted' && !ui.reveal.has(it.id);
const shownTitle = (it) => isMasked(it) ? 'Restricted item — tap to view' : it.title;

// ---------- Rendering ----------
function render() {
  document.querySelectorAll('.tab').forEach(b => b.setAttribute('aria-current', b.dataset.tab === ui.tab ? 'page' : 'false'));
  const v = $('#view');
  v.innerHTML = ({today:viewToday, items:viewItems, pipeline:viewPipeline, log:viewLog, settings:viewSettings})[ui.tab]();
  banner();
}
function banner() {
  const b = $('#banner');
  if (store.mode === 'memory') { b.hidden = false; b.textContent = 'This window can’t save to the device, so changes disappear when you close it. To keep data, open EWROS from its own link and add it to your Home Screen, or use Settings → Back up now.'; }
  else b.hidden = true;
}
function badges(it) {
  const out = [`<span class="badge s-${it.status}">${cap(it.status)}</span>`];
  if (it.type === 'opportunity') out.push(`<span class="badge">${esc(it.stage)}</span>`);
  if (it.due) { const d = daysFromToday(it.due); const cls = OPEN_STATUSES.includes(it.status) ? (d < 0 ? 'due-over' : d <= SOON_DAYS ? 'due-soon' : '') : ''; out.push(`<span class="badge ${cls}">Due ${esc(fmtDay(it.due))}</span>`); }
  if (it.approval && OPEN_STATUSES.includes(it.status)) out.push(`<span class="badge approval">Approval</span>`);
  if (it.privacy === 'restricted') out.push(`<span class="badge p-restricted">Restricted</span>`);
  if (it.sample) out.push(`<span class="badge sample">Sample</span>`);
  return out.join('');
}
function card(it, why = '') {
  const masked = isMasked(it);
  return `<button class="card" type="button" data-open="${it.id}">
    <div class="card-top"><div><div class="type-chip ${it.type === 'opportunity' ? 'opp' : ''}">${it.type === 'opportunity' ? 'Opportunity' : 'Task'} · ${esc(it.branch)}</div>
    <div class="card-title">${esc(shownTitle(it))}</div></div>${why ? `<span class="why">${esc(why)}</span>` : ''}</div>
    ${!masked && it.nextAction ? `<div class="card-next"><b>Next:</b> ${esc(it.nextAction)}</div>` : ''}
    <div class="meta">${badges(it)}</div></button>`;
}
function emptyState(title, body, btn = '') { return `<div class="empty"><h3>${esc(title)}</h3><p>${esc(body)}</p>${btn}</div>`; }

function viewToday() {
  const items = live();
  const open = items.filter(i => OPEN_STATUSES.includes(i.status));
  const cnt = (k) => open.filter(i => attention(i).some(a => a[0] === k)).length;
  const att = open.filter(i => attention(i).length).sort((a, b) => score(a) - score(b) || (a.due || '9999').localeCompare(b.due || '9999'));
  let h = `<h1>Today</h1><p class="sub">${esc(longToday())} · ${open.length} open item${open.length === 1 ? '' : 's'}</p>`;
  if (!items.length) {
    return h + emptyState('Nothing here yet', 'Capture your first task or opportunity with the red + button. Or load fictional sample data to explore — you can delete it in one tap.',
      `<div class="row"><button class="btn primary" data-action="capture">Capture something</button><button class="btn" data-action="load-sample">Load sample data</button></div>`);
  }
  h += `<div class="stats">
    <button class="stat hot" data-goto="overdue"><b>${cnt('overdue')}</b><span>Overdue</span></button>
    <button class="stat warn" data-goto="soon"><b>${cnt('soon')}</b><span>Due in ${SOON_DAYS} days</span></button>
    <button class="stat" data-goto="approval"><b>${cnt('approval')}</b><span>Need your approval</span></button>
    <button class="stat" data-goto="blocked"><b>${open.filter(i => i.status === 'blocked' || i.status === 'waiting').length}</b><span>Blocked or waiting</span></button>
    <button class="stat" data-goto="stale"><b>${cnt('stale')}</b><span>Not confirmed ${STALE_DAYS}d+</span></button></div>`;
  h += `<h2>Needs attention</h2>`;
  h += att.length ? `<div class="list">${att.slice(0, 12).map(i => card(i, attention(i).sort((a,b)=>a[2]-b[2])[0][1])).join('')}</div>` + (att.length > 12 ? `<p class="faint">+ ${att.length - 12} more in Work</p>` : '')
    : emptyState('All clear', 'Nothing is overdue, blocked, waiting on you or out of date.');
  if (backupDue()) h += `<div class="panel backup-nudge"><div class="spread"><div><h3>Back up your data</h3><p>${S.meta.lastExport ? 'Last backup ' + esc(fmtStamp(S.meta.lastExport)) : 'You haven’t made a backup yet'}. Your data lives only on this device.</p></div></div><button class="btn small" data-action="export">Back up now</button></div>`;
  const opps = open.filter(i => i.type === 'opportunity');
  if (opps.length) {
    h += `<h2>Pipeline</h2><div class="branches">${STAGES.filter(s => !['Rejected'].includes(s)).map(s => `<button class="branch" data-tab-go="pipeline"><b>${esc(s)}</b><span>${opps.filter(o => o.stage === s).length} open</span></button>`).join('')}</div>`;
  }
  h += `<h2>By branch</h2><div class="branches">${BRANCHES.map(b => { const n = open.filter(i => i.branch === b).length; const a = open.filter(i => i.branch === b && attention(i).some(x => x[2] <= 3)).length; return `<button class="branch" data-branch-go="${esc(b)}"><b>${esc(b)}</b><span>${n} open${a ? ` · ${a} urgent` : ''}</span></button>`; }).join('')}</div>`;
  return h;
}
function backupDue() { if (!live().some(i => !i.sample)) return false; if (!S.meta.lastExport) return true; return (Date.now() - new Date(S.meta.lastExport)) > 7 * 864e5; }

function filtered() {
  const q = ui.q.trim().toLowerCase();
  return live().filter(i =>
    (ui.type === 'all' || i.type === ui.type) &&
    (ui.branch === 'all' || i.branch === ui.branch) &&
    (ui.status === 'all' ? true : ui.status === 'open' ? OPEN_STATUSES.includes(i.status) : ui.status.startsWith('att:') ? attention(i).some(a => a[0] === ui.status.slice(4)) : i.status === ui.status) &&
    (!q || (!isMasked(i) && [i.title, i.nextAction, i.source, i.dependency, i.evidence, i.owner].join(' ').toLowerCase().includes(q)))
  ).sort((a, b) => score(a) - score(b) || (a.due || '9999').localeCompare(b.due || '9999') || b.updatedAt.localeCompare(a.updatedAt));
}
function viewItems() {
  const list = filtered();
  const attNames = {overdue:'Overdue', soon:'Due soon', approval:'Needs approval', blocked:'Blocked', stale:'Not confirmed recently'};
  let h = `<h1>Work</h1><p class="sub">Every task and opportunity, by branch and status.</p>
  <input class="search" type="search" placeholder="Search titles, next actions, sources…" value="${esc(ui.q)}" data-input="q" aria-label="Search">
  <div class="chips" role="group" aria-label="Type">${[['all','All'],['task','Tasks'],['opportunity','Opportunities']].map(([k,l]) => `<button class="chip" data-type="${k}" aria-pressed="${ui.type === k}">${l}</button>`).join('')}</div>
  <div class="filters">
    <select data-select="branch" aria-label="Branch"><option value="all">All branches</option>${BRANCHES.map(b => `<option ${ui.branch === b ? 'selected' : ''}>${esc(b)}</option>`).join('')}</select>
    <select data-select="status" aria-label="Status"><option value="open" ${ui.status === 'open' ? 'selected' : ''}>Open (not done)</option><option value="all" ${ui.status === 'all' ? 'selected' : ''}>All statuses</option>
      ${STATUSES.map(s => `<option value="${s}" ${ui.status === s ? 'selected' : ''}>${cap(s)}</option>`).join('')}
      ${Object.entries(attNames).map(([k,l]) => `<option value="att:${k}" ${ui.status === 'att:' + k ? 'selected' : ''}>${l}</option>`).join('')}</select>
  </div>`;
  if (!live().length) return h + emptyState('No work captured yet', 'Tap the red + to capture a task or opportunity.', `<button class="btn primary" data-action="capture">Capture something</button>`);
  h += list.length ? `<p class="faint" aria-live="polite">${list.length} shown</p><div class="list">${list.map(i => card(i)).join('')}</div>`
    : emptyState('Nothing matches', 'Try another branch or status, or clear the search.', `<button class="btn" data-action="clear-filters">Clear filters</button>`);
  return h;
}
function viewPipeline() {
  const opps = live().filter(i => i.type === 'opportunity');
  let h = `<h1>Pipeline</h1><p class="sub">Lead → Evaluate → Apply → Follow up → Accepted/Rejected → Deliver → Paid</p>
  <p class="stage-hint">An opportunity can’t skip ahead to submitted, accepted, delivered or paid without evidence.</p>`;
  if (!opps.length) return h + emptyState('No opportunities yet', 'Capture a gig, grant, placement or deal you found. It starts at Lead.', `<button class="btn primary" data-action="capture-opp">Capture opportunity</button>`);
  h += `<div class="board">${STAGES.map(s => { const col = opps.filter(o => o.stage === s); return `<section class="col" aria-label="${esc(s)}"><div class="col-head"><h3>${esc(s)}</h3><span>${col.length}</span></div>
    <div class="list">${col.length ? col.map(o => card(o)).join('') : `<div class="empty-col">${esc(STAGE_HINT[s])}</div>`}</div></section>`; }).join('')}</div>`;
  return h;
}
function changeText(c) {
  const v = (x) => x === '' || x === null ? '—' : x === true ? 'Yes' : x === false ? 'No' : (c.field === 'due' || c.field === 'lastConfirmed') && isDate(String(x)) ? fmtDay(x) : String(x).length > 80 ? String(x).slice(0, 80) + '…' : x;
  return `${FIELD_LABELS[c.field] || c.field}: ${esc(v(c.from))} → ${esc(v(c.to))}`;
}
function logRow(l) {
  const masked = l.privacy === 'restricted' && !ui.reveal.has(l.itemId);
  const what = {created:'Created',updated:'Updated',deleted:'Moved to trash',restored:'Restored',imported:'Imported',purged:'Deleted forever',confirmed:'Confirmed still accurate'}[l.action] || cap(l.action);
  return `<div class="log-item"><span class="log-dot ${l.action}"></span><div><div class="log-title">${what}${l.itemTitle ? ': ' + esc(masked ? 'Restricted item' : l.itemTitle) : ''}</div>
    <div class="log-when">${esc(fmtStamp(l.at))}${l.note ? ' · ' + esc(l.note) : ''}</div>
    ${!masked && l.changes?.length ? `<ul class="log-changes">${l.changes.map(c => `<li>${changeText(c)}</li>`).join('')}</ul>` : ''}</div></div>`;
}
function viewLog() {
  let h = `<h1>Record</h1><p class="sub">Every change, newest first. Nothing is edited silently.</p>
  <div class="row"><button class="btn small" data-action="undo" ${undoStack.length ? '' : 'disabled'}>Undo last change</button></div>`;
  if (!S.log.length) return h + emptyState('No changes yet', 'When you create, edit or delete something, it shows up here.');
  return h + `<div>${S.log.slice(0, 300).map(logRow).join('')}</div>`;
}
function viewSettings() {
  const trash = S.items.filter(i => i.deletedAt);
  const sample = S.items.filter(i => i.sample).length;
  const modeText = {idb:'This device (browser database)', local:'This device (basic browser storage)', memory:'Not saving — preview window'}[store.mode];
  return `<h1>Settings</h1><p class="sub">Backups, privacy and recovery.</p>
  <div class="panel"><h3>Backup & export</h3>
    <p>Your data is stored only on this device. Make a backup file regularly and keep it somewhere safe you control. A backup file is not encrypted — treat it like a private document.</p>
    <dl class="kv"><dt>Stored in</dt><dd>${esc(modeText)}</dd><dt>Protected from cleanup</dt><dd id="persist-state">Checking…</dd><dt>Last backup</dt><dd>${S.meta.lastExport ? esc(fmtStamp(S.meta.lastExport)) : 'Never'}</dd><dt>Items</dt><dd>${live().length} active · ${trash.length} in trash</dd></dl>
    <div class="row"><button class="btn primary" data-action="export">Back up now (.json)</button><button class="btn" data-action="export-csv">Export spreadsheet (.csv)</button><button class="btn" data-action="import">Restore from backup</button></div>
    <input id="import-file" type="file" accept="application/json,.json" hidden>
  </div>
  <div class="panel"><h3>Passcode lock</h3>
    <p>${S.meta.locked ? 'On. Your saved data is encrypted on this device with your passcode. If you forget it, the only way back in is a backup file.' : 'Off. Turn this on to encrypt your saved data with a passcode. Your phone’s own lock still applies either way.'}</p>
    <div class="row">${S.meta.locked ? `<button class="btn" data-action="lock-change">Change passcode</button><button class="btn danger" data-action="lock-off">Turn off</button>` : `<button class="btn" data-action="lock-on">Set a passcode</button>`}</div>
  </div>
  <div class="panel"><h3>Sample data</h3>
    <p>${sample ? `${sample} fictional sample item${sample === 1 ? '' : 's'} loaded. They’re marked “Sample”.` : 'Fictional examples to explore the app. No real personal information.'}</p>
    <div class="row">${sample ? `<button class="btn danger" data-action="clear-sample">Delete all sample data</button>` : `<button class="btn" data-action="load-sample">Load sample data</button>`}</div>
  </div>
  <div class="panel"><h3>Trash</h3>
    ${trash.length ? `<p>Deleted items stay here until you delete them forever.</p><div class="list">${trash.map(i => `<div class="card"><div class="card-title">${esc(shownTitle(i))}</div><div class="meta"><span class="badge">${esc(i.branch)}</span><span class="badge">Deleted ${esc(fmtStamp(i.deletedAt))}</span></div><div class="row"><button class="btn small" data-restore="${i.id}">Restore</button><button class="btn small danger" data-purge="${i.id}">Delete forever</button></div></div>`).join('')}</div>` : '<p>Empty. Anything you delete lands here first, so you can bring it back.</p>'}
  </div>
  <div class="panel"><h3>Privacy levels</h3><ul class="levels">${PRIVACY.map(([k,l,d]) => `<li><b>${l}.</b> <span class="muted">${esc(d)}</span></li>`).join('')}</ul></div>
  <div class="panel"><h3>About this version</h3><p>EWROS MVP 0.1 · Works offline · No accounts, no tracking, no data leaves this device unless you export it. Connections to email, calendar or banking are not built and won’t be added without your approval.</p>
    <div class="row"><button class="btn danger" data-action="erase">Erase everything on this device</button></div></div>`;
}

// ---------- Sheets ----------
function openSheet(html, onMount) {
  const w = $('#sheet-wrap'), s = $('#sheet');
  s.innerHTML = html; w.hidden = false; document.body.style.overflow = 'hidden';
  onMount?.(s);
  const f = s.querySelector('[autofocus]') || s.querySelector('input,select,textarea,button');
  setTimeout(() => f?.focus(), 30);
}
function closeSheet() { $('#sheet-wrap').hidden = true; $('#sheet').innerHTML = ''; document.body.style.overflow = ''; }
function confirmSheet(title, body, okLabel, onOk, danger = true) {
  openSheet(`<div class="sheet-head"><h2 id="sheet-title">${esc(title)}</h2></div><p class="muted">${esc(body)}</p>
    <div class="row end"><button class="btn ghost" data-close>Cancel</button><button class="btn ${danger ? 'danger' : 'primary'}" id="ok-btn">${esc(okLabel)}</button></div>`,
    s => s.querySelector('#ok-btn').onclick = async () => { closeSheet(); await onOk(); });
}
const opt = (arr, cur, lab = (x) => x) => arr.map(v => `<option value="${esc(v)}" ${v === cur ? 'selected' : ''}>${esc(lab(v))}</option>`).join('');
function field(name, label, inner, {req = false, hint = ''} = {}) {
  return `<label class="field"><span>${label}${req ? ' <i class="req">*</i>' : ''}</span>${inner}${hint ? `<small class="hint">${hint}</small>` : ''}<small class="ferr" data-err="${name}"></small></label>`;
}
function formFields(it, isNew) {
  const opp = it.type === 'opportunity';
  const core = `
    ${field('title', opp ? 'Opportunity' : 'Title / objective', `<input name="title" maxlength="140" value="${esc(it.title)}" ${isNew ? 'autofocus' : ''} placeholder="${opp ? 'e.g. Fictional Fest open call' : 'e.g. Draft liner notes'}">`, {req:true})}
    <div class="grid2">
      ${field('branch', 'Branch', `<select name="branch"><option value="">Choose…</option>${opt(BRANCHES, it.branch)}</select>`, {req:true})}
      ${isNew && opp ? field('stage', 'Stage', `<select name="stage" disabled><option>Lead</option></select>`, {hint:'New opportunities start at Lead.'})
        : opp ? field('stage', 'Stage', `<select name="stage">${opt(STAGES, it.stage)}</select>`) : field('status', 'Status', `<select name="status">${opt(STATUSES, it.status, cap)}</select>`, {req:true})}
    </div>
    ${field('nextAction', 'Next action', `<input name="nextAction" maxlength="280" value="${esc(it.nextAction)}" placeholder="The very next physical step">`)}
    ${field('due', 'Due date (optional)', `<input name="due" type="date" value="${esc(it.due)}">`)}`;
  const more = `
    ${opp ? field('status', 'Status', `<select name="status">${opt(STATUSES, it.status, cap)}</select>`, {req:true}) : ''}
    <div class="grid2">
      ${field('owner', 'Owner', `<input name="owner" maxlength="60" value="${esc(it.owner)}">`)}
      ${field('source', 'Source', `<input name="source" maxlength="120" value="${esc(it.source)}" placeholder="Where it came from" list="sources">`)}
    </div>
    <datalist id="sources"><option>Self</option><option>Email</option><option>Phone call</option><option>Meeting</option><option>Website</option><option>Referral</option><option>Social media</option></datalist>
    ${field('dependency', 'Depends on', `<input name="dependency" maxlength="200" value="${esc(it.dependency)}" placeholder="What has to happen first">`)}
    ${field('evidence', 'Evidence', `<textarea name="evidence" maxlength="2000" placeholder="Proof: confirmation number, receipt, link, who confirmed and when">${esc(it.evidence)}</textarea>`, {hint:'Required to mark completed or to move an opportunity past Apply.'})}
    <div class="grid2">
      ${field('budget', 'Budget impact (USD)', `<input name="budget" inputmode="decimal" value="${it.budget ?? ''}" placeholder="-250 or 1200">`)}
      ${field('risk', 'Risk', `<select name="risk">${opt(RISKS, it.risk, cap)}</select>`)}
    </div>
    <div class="grid2">
      ${field('privacy', 'Privacy', `<select name="privacy">${PRIVACY.map(([k,l]) => `<option value="${k}" ${it.privacy === k ? 'selected' : ''}>${l}</option>`).join('')}</select>`)}
      ${field('lastConfirmed', 'Last confirmed', `<input name="lastConfirmed" type="date" value="${esc(it.lastConfirmed)}">`)}
    </div>
    <div class="warnbox" data-restricted-note ${it.privacy === 'restricted' ? '' : 'hidden'}>Restricted: write only a short reference here (e.g. “Paperwork — see folder A”). Keep court, child, health, unemployment, bank, debt and credit details out of EWROS until secure storage is set up.</div>
    <label class="check"><input type="checkbox" name="approval" ${it.approval ? 'checked' : ''}><span>Needs founder approval before anyone acts on it</span></label>`;
  return {core, more};
}
function readForm(form, base) {
  const fd = new FormData(form); const it = {...base};
  for (const k of ['title','branch','status','stage','nextAction','due','owner','source','dependency','evidence','risk','privacy','lastConfirmed']) if (fd.has(k)) it[k] = String(fd.get(k)).trim();
  if (form.querySelector('[name=stage][disabled]')) it.stage = 'Lead';
  const b = String(fd.get('budget') ?? '').trim(); it.budget = b === '' ? null : (Number.isFinite(Number(b)) ? Number(b) : b);
  it.approval = !!fd.get('approval');
  return it;
}
function showErrors(form, errs) {
  form.querySelectorAll('[data-err]').forEach(el => { el.textContent = errs[el.dataset.err] || ''; });
  form.querySelectorAll('input,select,textarea').forEach(el => el.setAttribute('aria-invalid', errs[el.name] ? 'true' : 'false'));
  const first = Object.keys(errs)[0];
  if (first) { const el = form.querySelector(`[name="${first}"]`); if (el) { const d = el.closest('details'); if (d) d.open = true; el.focus(); } }
}
function wireForm(s) {
  const p = s.querySelector('[name=privacy]'); const note = s.querySelector('[data-restricted-note]');
  p?.addEventListener('change', () => { note.hidden = p.value !== 'restricted'; });
}

function openCapture(type = 'task') {
  const it = newItem(type);
  const {core, more} = formFields(it, true);
  openSheet(`<div class="sheet-head"><h2 id="sheet-title">Quick capture</h2><button class="btn ghost small" data-close>Close</button></div>
    <div class="seg" role="group" aria-label="What are you capturing"><button type="button" data-cap="task" aria-pressed="${type === 'task'}">Task</button><button type="button" data-cap="opportunity" aria-pressed="${type === 'opportunity'}">Opportunity</button></div>
    <form id="item-form" class="form" novalidate>${core}<details class="more"><summary>More details</summary><div class="form">${more}</div></details>
    <div class="row end"><button class="btn primary" type="submit">Save</button></div></form>`, s => {
      wireForm(s);
      s.querySelectorAll('[data-cap]').forEach(b => b.onclick = () => { const f = readForm(s.querySelector('#item-form'), it); openCapture(b.dataset.cap); const nf = $('#item-form'); for (const k of ['title','branch','nextAction','due']) if (nf.elements[k] && f[k]) nf.elements[k].value = f[k]; });
      s.querySelector('#item-form').onsubmit = async (ev) => {
        ev.preventDefault();
        const n = readForm(ev.target, it);
        const errs = validate(n, null);
        if (Object.keys(errs).length) return showErrors(ev.target, errs);
        n.createdAt = n.updatedAt = new Date().toISOString();
        closeSheet();
        await commit(`Captured “${n.privacy === 'restricted' ? 'Restricted item' : n.title}”`, () => { S.items.push(n); addLog('created', n, [], `${cap(n.type)} · ${n.branch}${n.type === 'opportunity' ? ' · Lead' : ''}`); });
      };
    });
}

function openItem(id) {
  const it = S.items.find(i => i.id === id); if (!it) return;
  if (isMasked(it)) {
    return confirmSheet('Restricted item', 'This item is marked Restricted. Show it on screen now? Make sure no one is looking over your shoulder.', 'Show it', () => { ui.reveal.add(id); render(); openItem(id); }, false);
  }
  const {core, more} = formFields(it, false);
  const hist = S.log.filter(l => l.itemId === id);
  const nextStage = it.type === 'opportunity' ? STAGES[STAGES.indexOf(it.stage) + 1] : null;
  const canAdvance = nextStage && !['Rejected','Paid'].includes(it.stage) && !(it.stage === 'Accepted' && false);
  openSheet(`<div class="sheet-head"><div><div class="type-chip ${it.type === 'opportunity' ? 'opp' : ''}">${it.type === 'opportunity' ? 'Opportunity' : 'Task'}${it.sample ? ' · Sample' : ''}</div><h2 id="sheet-title">${esc(it.title)}</h2></div><button class="btn ghost small" data-close>Close</button></div>
    <div class="quick-status">
      ${it.type === 'opportunity' && canAdvance ? `<button class="btn small primary" data-advance="${it.id}">Move to ${esc(it.stage === 'Follow up' ? 'Accepted' : it.stage === 'Accepted' ? 'Deliver' : nextStage)}</button>` : ''}
      ${it.type === 'opportunity' && it.stage === 'Follow up' ? `<button class="btn small" data-reject="${it.id}">Mark rejected</button>` : ''}
      ${it.type === 'task' && it.status !== 'completed' ? `<button class="btn small primary" data-done="${it.id}">Mark completed</button>` : ''}
      <button class="btn small" data-confirm="${it.id}">Still accurate (${esc(fmtDay(today()))})</button>
    </div>
    <form id="item-form" class="form" novalidate>${core}<details class="more" ${it.type === 'opportunity' ? 'open' : ''}><summary>All fields</summary><div class="form">${more}</div></details>
      <div class="spread"><button class="btn danger small" type="button" data-delete="${it.id}">Delete</button><button class="btn primary" type="submit">Save changes</button></div></form>
    <div class="history"><h3>History</h3>${hist.length ? hist.map(logRow).join('') : '<p class="faint">No changes recorded.</p>'}</div>`, s => {
      wireForm(s);
      s.querySelector('#item-form').onsubmit = async (ev) => {
        ev.preventDefault();
        const n = readForm(ev.target, it);
        const errs = validate(n, it);
        if (Object.keys(errs).length) return showErrors(ev.target, errs);
        const ch = diff(it, n);
        if (!ch.length) { closeSheet(); toast('No changes'); return; }
        if (!ch.some(c => c.field === 'lastConfirmed')) { const lc = {field:'lastConfirmed', from:it.lastConfirmed, to:today()}; if (lc.from !== lc.to) { ch.push(lc); n.lastConfirmed = today(); } }
        n.updatedAt = new Date().toISOString();
        closeSheet();
        await commit(`Updated “${n.privacy === 'restricted' ? 'Restricted item' : n.title}”`, () => { Object.assign(it, n); addLog('updated', it, ch); });
      };
    });
}

function evidenceSheet(it, toStage, toStatus) {
  const label = toStage ? `Move to ${toStage}` : 'Mark completed';
  openSheet(`<div class="sheet-head"><h2 id="sheet-title">${esc(label)}</h2><button class="btn ghost small" data-close>Cancel</button></div>
    <p class="muted">${toStage ? esc(STAGE_HINT[toStage]) : 'Completed means done and provable.'} What’s the proof?</p>
    <form id="ev-form" class="form" novalidate>${field('ev', 'Evidence', `<textarea name="ev" maxlength="1000" autofocus placeholder="e.g. Confirmation #A-1234 emailed Nov 20; receipt saved in folder"></textarea>`, {req:true})}
    <div class="row end"><button class="btn primary" type="submit">${esc(label)}</button></div></form>`, s => {
      s.querySelector('#ev-form').onsubmit = async (e) => {
        e.preventDefault();
        const ev = String(new FormData(e.target).get('ev')).trim();
        if (ev.length < 4) return showErrors(e.target, {ev:'Describe the proof in a few words.'});
        const n = {...it, evidence: (it.evidence ? it.evidence + '\n' : '') + `[${today()}${toStage ? ' → ' + toStage : ' → completed'}] ${ev}`, lastConfirmed:today(), updatedAt:new Date().toISOString()};
        if (toStage) n.stage = toStage;
        if (toStatus) n.status = toStatus;
        if (toStage && !toStatus && n.status === 'proposed') n.status = 'active';
        const errs = validate(n, it);
        if (Object.keys(errs).length) { toast(Object.values(errs)[0]); return; }
        const ch = diff(it, n);
        closeSheet();
        await commit(`${label}: “${it.privacy === 'restricted' ? 'Restricted item' : it.title}”`, () => { Object.assign(it, n); addLog('updated', it, ch); });
      };
    });
}
async function advance(it) {
  const order = {'Lead':'Evaluate','Evaluate':'Apply','Apply':'Follow up','Follow up':'Accepted','Accepted':'Deliver','Deliver':'Paid'};
  const to = order[it.stage]; if (!to) return;
  if (EVIDENCE_STAGES.includes(to)) return evidenceSheet(it, to, to === 'Paid' ? 'completed' : null);
  const n = {...it, stage:to, status: it.status === 'proposed' ? 'active' : it.status, lastConfirmed:today(), updatedAt:new Date().toISOString()};
  const ch = diff(it, n);
  closeSheet();
  await commit(`Moved to ${to}`, () => { Object.assign(it, n); addLog('updated', it, ch); });
}

// ---------- Backup / restore ----------
function download(name, text, mime) {
  try {
    const url = URL.createObjectURL(new Blob([text], {type:mime}));
    const a = document.createElement('a'); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    return true;
  } catch (e) { return false; }
}
async function doExport() {
  const payload = {app:'EWROS', schema:SCHEMA, exportedAt:new Date().toISOString(), timezone:'America/New_York', items:S.items, log:S.log};
  const text = JSON.stringify(payload, null, 2);
  const name = `ewros-backup-${today()}.json`;
  download(name, text, 'application/json');
  S.meta.lastExport = new Date().toISOString(); addLog('updated', null, [], 'Backup file created: ' + name);
  await save(); render();
  openSheet(`<div class="sheet-head"><h2 id="sheet-title">Backup created</h2><button class="btn ghost small" data-close>Done</button></div>
    <p class="muted">The file <b>${esc(name)}</b> should be in your Downloads (on iPhone: the Files app → Downloads). Move it somewhere safe you control. If no file appeared, copy the text below into a private note or file named ${esc(name)}.</p>
    <textarea class="json-out" readonly aria-label="Backup data">${esc(text)}</textarea>
    <div class="row end"><button class="btn" id="copy-json">Copy text</button></div>`, s => {
      s.querySelector('#copy-json').onclick = async () => { const ta = s.querySelector('textarea'); ta.select(); try { await navigator.clipboard.writeText(ta.value); toast('Copied'); } catch { document.execCommand?.('copy'); toast('Selected — use Copy from your keyboard menu'); } };
    });
}
function doCSV() {
  const cols = ['type','branch','title','owner','status','stage','source','lastConfirmed','due','nextAction','dependency','evidence','budget','risk','privacy','approval','createdAt','updatedAt'];
  const q = (v) => { const s = String(v ?? ''); return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
  const rows = [cols.join(',')].concat(live().map(i => cols.map(c => q(i.privacy === 'restricted' && ['title','nextAction','evidence','dependency'].includes(c) ? '[restricted]' : i[c])).join(',')));
  download(`ewros-items-${today()}.csv`, rows.join('\n'), 'text/csv');
  toast('Spreadsheet file created (restricted details hidden)');
}
function validBackup(d) {
  if (!d || d.app !== 'EWROS' || !Array.isArray(d.items) || !Array.isArray(d.log)) return 'This isn’t an EWROS backup file.';
  if (d.schema > SCHEMA) return 'This backup is from a newer version of EWROS.';
  for (const i of d.items) if (!i.id || typeof i.title !== 'string' || !['task','opportunity'].includes(i.type)) return 'The backup has an item that can’t be read.';
  return '';
}
function doImport(file) {
  const r = new FileReader();
  r.onload = () => {
    let d; try { d = JSON.parse(r.result); } catch { toast('That file isn’t valid JSON.'); return; }
    const bad = validBackup(d); if (bad) { toast(bad); return; }
    confirmSheet('Restore this backup?', `It has ${d.items.filter(i => !i.deletedAt).length} items from ${fmtStamp(d.exportedAt)}. It will replace what’s on this device now. You can undo right after.`, 'Replace with backup', async () => {
      await commit('Restored backup', () => { S.items = d.items; S.log = d.log; addLog('imported', null, [], `Restored backup from ${fmtStamp(d.exportedAt)}`); });
    });
  };
  r.readAsText(file);
}

// ---------- Sample data (fictional only) ----------
function sampleItems() {
  const t = today(); const add = (n) => { const d = new Date(Date.UTC(...t.split('-').map((v,i) => i === 1 ? v - 1 : +v)) + n * 864e5); return d.toISOString().slice(0, 10); };
  const mk = (o) => ({...newItem(o.type || 'task'), ...o, sample:true});
  return [
    mk({branch:'Rich AB Music', title:'Finish mix notes for demo track “Paper Moon”', status:'active', nextAction:'Listen once on phone speakers and write 3 notes', due:add(2), source:'Self', risk:'low'}),
    mk({branch:'Publishing', title:'Register sample song with fictional rights society', status:'blocked', nextAction:'Find the writer split sheet', dependency:'Co-writer signs split sheet', due:add(-1), source:'Self', risk:'medium', approval:true}),
    mk({type:'opportunity', branch:'Rich AB Music', title:'Fictional Fest 2027 open call', stage:'Lead', status:'proposed', nextAction:'Read the submission rules', due:add(10), source:'Website', risk:'low'}),
    mk({type:'opportunity', branch:'Creator Commerce', title:'Demo brand collab — Acme Sneakers (fictional)', stage:'Evaluate', status:'active', nextAction:'Decide if the rate is worth it', budget:800, source:'Email', approval:true}),
    mk({type:'opportunity', branch:'Publishing', title:'Sample sync placement — Example Studios', stage:'Follow up', status:'waiting', nextAction:'Follow up if no reply by Friday', evidence:'[sample] Submitted via example form, confirmation #DEMO-001', due:add(4), source:'Referral'}),
    mk({branch:'Everyday Clothes', title:'Pick fabric for demo hoodie sample', status:'proposed', nextAction:'', source:'Self', lastConfirmed:add(-20)}),
    mk({branch:'Every Source', title:'Write one-page concept summary (test)', status:'active', nextAction:'Outline 5 bullet points', due:add(6), source:'Self', privacy:'internal'}),
    mk({branch:'Finance', title:'Sample: set monthly budget review time', status:'waiting', nextAction:'Wait for test invoice total', budget:-120, source:'Self', privacy:'private'}),
    mk({branch:'Founder/Family', title:'Sample: plan a rest day', status:'active', nextAction:'Block out a Sunday', due:add(0), source:'Self'}),
    mk({branch:'Every Hour', title:'Test task: sketch weekly time blocks', status:'completed', evidence:'[sample] Sketch saved as test file', source:'Self'})
  ];
}
async function loadSample() {
  await commit('Loaded sample data', () => { const items = sampleItems(); S.items.push(...items); S.meta.sampleLoaded = true; items.forEach(i => addLog('created', i, [], 'Sample data')); });
}
async function clearSample() {
  confirmSheet('Delete all sample data?', 'This removes every item marked “Sample” and its history. Your own items are not touched.', 'Delete sample data', async () => {
    await commit('Deleted sample data', () => { const ids = new Set(S.items.filter(i => i.sample).map(i => i.id)); S.items = S.items.filter(i => !i.sample); S.log = S.log.filter(l => !ids.has(l.itemId)); addLog('purged', null, [], `Removed ${ids.size} sample items`); });
  });
}

// ---------- Passcode lock ----------
function passSheet(title, onSet) {
  openSheet(`<div class="sheet-head"><h2 id="sheet-title">${esc(title)}</h2><button class="btn ghost small" data-close>Cancel</button></div>
    <p class="muted">At least 6 characters. Write it down somewhere safe — there is no reset. If you lose it, you’ll need a backup file.</p>
    <form id="pass-form" class="form" novalidate>
      ${field('p1', 'New passcode', `<input name="p1" type="password" minlength="6" autocomplete="new-password" autofocus>`, {req:true})}
      ${field('p2', 'Type it again', `<input name="p2" type="password" minlength="6" autocomplete="new-password">`, {req:true})}
      <div class="row end"><button class="btn primary" type="submit">Save passcode</button></div></form>`, s => {
      s.querySelector('#pass-form').onsubmit = async (e) => {
        e.preventDefault(); const f = new FormData(e.target); const a = String(f.get('p1')), b = String(f.get('p2'));
        if (a.length < 6) return showErrors(e.target, {p1:'Use at least 6 characters.'});
        if (a !== b) return showErrors(e.target, {p2:'They don’t match.'});
        await onSet(a); closeSheet();
      };
    });
}
async function lockOn() { passSheet('Set a passcode', async (p) => { await vault.set(p); S.meta.locked = true; addLog('updated', null, [], 'Passcode lock turned on'); await save(); render(); toast('Passcode lock is on'); $('#lock-now').hidden = false; }); }
async function lockChange() { passSheet('Change passcode', async (p) => { await vault.set(p); addLog('updated', null, [], 'Passcode changed'); await save(); toast('Passcode changed'); }); }
async function lockOff() { confirmSheet('Turn off passcode lock?', 'Your data will be saved on this device without encryption. Your phone’s own lock still applies.', 'Turn off', async () => { S.meta.locked = false; vault.clear(); addLog('updated', null, [], 'Passcode lock turned off'); await save(); render(); $('#lock-now').hidden = true; toast('Passcode lock is off'); }); }
function lockNow() { if (!S?.meta.locked) return; S = null; vault.clear(); undoStack = []; ui.reveal.clear(); closeSheet(); $('#app').hidden = true; $('#lock').hidden = false; $('#lock-pass').value = ''; $('#lock-err').textContent = ''; setTimeout(() => $('#lock-pass').focus(), 30); }

// ---------- Toast ----------
let toastTimer;
function toast(msg, actionLabel, action) {
  const t = $('#toast'); clearTimeout(toastTimer);
  t.innerHTML = `<span>${esc(msg)}</span>${actionLabel ? `<button type="button">${esc(actionLabel)}</button>` : ''}`;
  t.classList.toggle('noaction', !actionLabel); t.hidden = false;
  if (actionLabel) t.querySelector('button').onclick = () => { t.hidden = true; action(); };
  toastTimer = setTimeout(() => t.hidden = true, actionLabel ? 6000 : 3000);
}

// ---------- Events ----------
document.addEventListener('click', async (e) => {
  const el = e.target.closest('button,[data-close]'); if (!el) return;
  if (el.hasAttribute('data-close')) return closeSheet();
  const d = el.dataset;
  if (d.tab) { ui.tab = d.tab; render(); window.scrollTo(0, 0); return; }
  if (d.tabGo) { ui.tab = d.tabGo; render(); window.scrollTo(0, 0); return; }
  if (d.branchGo) { Object.assign(ui, {tab:'items', branch:d.branchGo, status:'open', type:'all', q:''}); render(); window.scrollTo(0, 0); return; }
  if (d.goto) { Object.assign(ui, {tab:'items', branch:'all', type:'all', q:'', status: d.goto === 'blocked' ? 'att:blocked' : 'att:' + d.goto}); if (d.goto === 'blocked') ui.status = 'blocked'; render(); window.scrollTo(0, 0); return; }
  if (d.open) return openItem(d.open);
  if (d.type) { ui.type = d.type; render(); return; }
  if (d.advance) return advance(S.items.find(i => i.id === d.advance));
  if (d.reject) return evidenceSheet(S.items.find(i => i.id === d.reject), 'Rejected', 'completed');
  if (d.done) return evidenceSheet(S.items.find(i => i.id === d.done), null, 'completed');
  if (d.confirm) { const it = S.items.find(i => i.id === d.confirm); closeSheet(); return commit('Confirmed still accurate', () => { const from = it.lastConfirmed; it.lastConfirmed = today(); it.updatedAt = new Date().toISOString(); addLog('confirmed', it, from !== it.lastConfirmed ? [{field:'lastConfirmed', from, to:it.lastConfirmed}] : []); }); }
  if (d.delete) { const it = S.items.find(i => i.id === d.delete); closeSheet(); return commit(`Moved to trash`, () => { it.deletedAt = new Date().toISOString(); addLog('deleted', it); }); }
  if (d.restore) { const it = S.items.find(i => i.id === d.restore); return commit('Restored from trash', () => { it.deletedAt = null; addLog('restored', it); }); }
  if (d.purge) { const it = S.items.find(i => i.id === d.purge); return confirmSheet('Delete forever?', 'This can be undone only right now, or from a backup file.', 'Delete forever', () => commit('Deleted forever', () => { S.items = S.items.filter(i => i.id !== it.id); addLog('purged', it); })); }
  switch (d.action) {
    case 'capture': return openCapture('task');
    case 'capture-opp': return openCapture('opportunity');
    case 'load-sample': return loadSample();
    case 'clear-sample': return clearSample();
    case 'export': return doExport();
    case 'export-csv': return doCSV();
    case 'import': return $('#import-file').click();
    case 'undo': return undoLast();
    case 'clear-filters': Object.assign(ui, {q:'', type:'all', branch:'all', status:'open'}); return render();
    case 'lock-on': return lockOn();
    case 'lock-change': return lockChange();
    case 'lock-off': return lockOff();
    case 'erase': return confirmSheet('Erase everything?', 'This deletes all EWROS data on this device, including history. Make a backup first if you might need it. This cannot be undone.', 'Erase everything', async () => { S = blank(); undoStack = []; vault.clear(); await save(); $('#lock-now').hidden = true; render(); toast('Everything on this device was erased'); });
  }
});
$('#capture-btn').onclick = () => openCapture(ui.tab === 'pipeline' ? 'opportunity' : 'task');
$('#lock-now').onclick = lockNow;
document.addEventListener('input', (e) => { if (e.target.dataset.input === 'q') { ui.q = e.target.value; const pos = e.target.selectionStart; render(); const s = $('.search'); s.focus(); s.setSelectionRange(pos, pos); } });
document.addEventListener('change', (e) => {
  if (e.target.dataset.select) { ui[e.target.dataset.select] = e.target.value; render(); }
  if (e.target.id === 'import-file' && e.target.files[0]) { doImport(e.target.files[0]); e.target.value = ''; }
});
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('#sheet-wrap').hidden) closeSheet(); });
document.addEventListener('visibilitychange', () => {
  if (document.hidden) ui.hiddenAt = Date.now();
  else if (S?.meta.locked && ui.hiddenAt && Date.now() - ui.hiddenAt > AUTOLOCK_MS) lockNow();
});
$('#lock-form').onsubmit = async (e) => {
  e.preventDefault();
  const rec = await store.get('state');
  try { const data = await vault.open(rec, $('#lock-pass').value); S = data; $('#lock').hidden = true; startApp(); }
  catch { $('#lock-err').textContent = 'That passcode didn’t work.'; }
};

// ---------- Boot ----------
async function persistStatus() {
  const el = $('#persist-state'); if (!el) return;
  try {
    if (!navigator.storage?.persist) { el.textContent = 'Not supported in this browser'; return; }
    let p = await navigator.storage.persisted();
    if (!p) p = await navigator.storage.persist();
    el.textContent = p ? 'Yes' : 'Not yet — add EWROS to your Home Screen and keep backups';
  } catch { el.textContent = 'Unknown'; }
}
function startApp() {
  $('#app').hidden = false;
  $('#lock-now').hidden = !S.meta.locked;
  flashSaved(); render();
  const obs = new MutationObserver(() => persistStatus()); obs.observe($('#view'), {childList:true});
}
async function boot() {
  await store.init();
  let rec; try { rec = await store.get('state'); } catch { rec = undefined; }
  if (rec?.enc) { $('#lock').hidden = false; setTimeout(() => $('#lock-pass').focus(), 30); }
  else { S = rec?.data || blank(); if (!rec) await save(); startApp(); }
  if ('serviceWorker' in navigator && location.protocol === 'https:' ) {
    try { await navigator.serviceWorker.register('sw.js'); } catch (e) { /* preview frames may block this; app still works online */ }
  }
}
window.__ewros = { get state() { return S; }, store };
boot();
})();

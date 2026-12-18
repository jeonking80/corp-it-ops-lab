// CORP IT Ops Portal — 공통 모듈: API 클라이언트, 모드 배지, 확인 모달, SSE 작업 콘솔, 토스트
// 모든 화면 데이터는 백엔드(ops-portal/backend) 응답만 사용합니다. 하드코딩 운영 데이터 없음.

export const OPNSENSE_URL = 'https://192.168.1.1';
export const KUMA_URL = 'http://10.10.10.15:3001';

const listeners = new Set();
export const state = {
  mode: null, // 'live' | 'replay'
  health: null,
  openapi: null,
};

/* ---------------- 유틸 ---------------- */
export function esc(value) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function $(selector, root = document) { return root.querySelector(selector); }
export function $all(selector, root = document) { return Array.from(root.querySelectorAll(selector)); }

export function fmtTime(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString('ko-KR', { hour12: false });
}

export function fmtNum(n, digits = 1) {
  if (n === null || n === undefined || Number.isNaN(Number(n))) return '-';
  return Number(n).toLocaleString('ko-KR', { maximumFractionDigits: digits });
}

export function fmtBytes(bytes) {
  if (bytes === null || bytes === undefined) return '-';
  const units = ['B', 'KB', 'MB', 'GB'];
  let v = Number(bytes);
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

export function fmtDuration(sec) {
  if (sec === null || sec === undefined) return '-';
  const s = Number(sec);
  if (s < 60) return `${s.toFixed(1)}초`;
  const m = Math.floor(s / 60);
  const r = s - m * 60;
  return `${m}분 ${r.toFixed(1)}초`;
}

export function statusPill(text, kind) {
  return `<span class="pill ${kind}">${esc(text)}</span>`;
}

export function loadingHtml(text = '백엔드 응답을 기다리는 중…') {
  return `<div class="loading"><span class="spinner"></span>${esc(text)}</div>`;
}

export function errorHtml(err) {
  const status = err && err.status ? `HTTP ${err.status} · ` : '';
  return `<div class="notice crit">${esc(status)}${esc(err && err.message ? err.message : String(err))}</div>`;
}

/* ---------------- 모드 배지 ---------------- */
export function onModeChange(fn) { listeners.add(fn); return () => listeners.delete(fn); }

export function setMode(mode) {
  if (mode !== 'live' && mode !== 'replay') return;
  if (state.mode === mode) return;
  state.mode = mode;
  listeners.forEach((fn) => fn(mode));
}

export function renderModeBadge(el) {
  const paint = () => {
    el.classList.remove('live', 'replay');
    if (state.mode === 'live') {
      el.classList.add('live');
      el.innerHTML = '<span class="dot"></span>LIVE HYPER-V (실시간 제어)';
      el.title = '백엔드가 Hyper-V PowerShell Direct / SSH로 실제 VM을 제어하는 모드입니다.';
    } else if (state.mode === 'replay') {
      el.classList.add('replay');
      el.innerHTML = '<span class="dot"></span>EVIDENCE REPLAY (증적 재생 모드)';
      el.title = '저장소에 커밋된 실기 증적(JSON/로그)을 재생하는 모드입니다. 변경 작업은 시뮬레이션됩니다.';
    } else {
      el.innerHTML = '<span class="dot"></span>모드 확인 중…';
    }
  };
  paint();
  onModeChange(paint);
}

/* ---------------- API 클라이언트 ---------------- */
export class ApiError extends Error {
  constructor(status, message, body) {
    super(message);
    this.status = status;
    this.body = body;
  }
}

async function request(method, path, { body, confirm = false } = {}) {
  const headers = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (confirm) headers['X-Confirm-Action'] = 'YES';
  let res;
  try {
    res = await fetch(path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  } catch (e) {
    throw new ApiError(0, `백엔드(${location.origin})에 연결할 수 없습니다: ${e.message}`);
  }
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!res.ok) {
    let detail = data && data.detail !== undefined ? data.detail : data;
    if (Array.isArray(detail)) {
      detail = detail.map((d) => `${(d.loc || []).join('.')}: ${d.msg}`).join(' / ');
    }
    throw new ApiError(res.status, typeof detail === 'string' ? detail : JSON.stringify(detail), data);
  }
  if (data && typeof data === 'object' && !Array.isArray(data) && data.mode) setMode(data.mode);
  return data;
}

export const api = {
  get: (path) => request('GET', path),
  post: (path, body, opts = {}) => request('POST', path, { body, ...opts }),
};

export async function loadHealth() {
  try {
    state.health = await api.get('/api/health');
    setMode(state.health.mode);
  } catch (e) {
    state.health = { status: 'error', error: e.message };
  }
  return state.health;
}

export async function loadOpenApi() {
  if (state.openapi) return state.openapi;
  try { state.openapi = await api.get('/openapi.json'); } catch { state.openapi = null; }
  return state.openapi;
}

export function schemaDefault(schemaName, prop) {
  const s = state.openapi && state.openapi.components && state.openapi.components.schemas
    ? state.openapi.components.schemas[schemaName] : null;
  if (!s || !s.properties || !s.properties[prop]) return undefined;
  return s.properties[prop].default;
}

export function schemaEnum(schemaName, prop) {
  const schemas = state.openapi && state.openapi.components ? state.openapi.components.schemas : null;
  if (!schemas || !schemas[schemaName]) return [];
  const p = schemas[schemaName].properties ? schemas[schemaName].properties[prop] : null;
  if (!p) return [];
  if (p.enum) return p.enum;
  if (p.$ref) {
    const ref = schemas[p.$ref.split('/').pop()];
    return ref && ref.enum ? ref.enum : [];
  }
  if (p.anyOf) {
    for (const a of p.anyOf) if (a.enum) return a.enum;
  }
  return [];
}

/* ---------------- 토스트 ---------------- */
export function toast(title, message = '', kind = 'info', ms = 5200) {
  const box = $('#toasts');
  if (!box) return;
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.innerHTML = `<div class="t">${esc(title)}</div>${message ? `<div class="muted">${esc(message)}</div>` : ''}`;
  box.appendChild(el);
  setTimeout(() => el.remove(), ms);
}

/* ---------------- 모달 ---------------- */
function openModal({ title, bodyHtml, footHtml, wide = false, onMount, onClose }) {
  const root = $('#modal-root');
  const wrap = document.createElement('div');
  wrap.className = 'modal-backdrop';
  wrap.innerHTML = `
    <div class="modal ${wide ? 'wide' : ''}" role="dialog" aria-modal="true" aria-label="${esc(title)}">
      <div class="modal-head"><h3>${esc(title)}</h3><button class="btn ghost sm" data-close aria-label="닫기">✕</button></div>
      <div class="modal-body">${bodyHtml}</div>
      ${footHtml ? `<div class="modal-foot">${footHtml}</div>` : ''}
    </div>`;
  root.appendChild(wrap);
  const close = () => {
    wrap.remove();
    document.removeEventListener('keydown', onKey);
    if (onClose) onClose();
  };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  document.addEventListener('keydown', onKey);
  wrap.addEventListener('click', (e) => { if (e.target === wrap) close(); });
  $all('[data-close]', wrap).forEach((b) => b.addEventListener('click', close));
  if (onMount) onMount(wrap, close);
  return close;
}

/**
 * 위험/변경 작업 확인 모달. 확인 시 true를 반환하며, 호출 측은 X-Confirm-Action: YES 헤더로 요청합니다.
 * @param {{title:string, target:string, method:string, path:string, payload?:object, impact:string, danger?:boolean}} opts
 */
export function confirmAction(opts) {
  return new Promise((resolve) => {
    let decided = false;
    const modeNote = state.mode === 'live'
      ? '<div class="danger-strip"><strong>LIVE HYPER-V 모드</strong> — 실제 VM·서비스에 즉시 반영됩니다.</div>'
      : '<div class="notice info">EVIDENCE REPLAY 모드 — 백엔드가 실기 증적으로 결과를 재생하며 실제 VM은 바뀌지 않습니다.</div>';
    openModal({
      title: opts.title,
      onClose: () => { if (!decided) { decided = true; resolve(false); } },
      bodyHtml: `
        ${modeNote}
        <dl class="kv">
          <dt>대상</dt><dd><strong>${esc(opts.target)}</strong></dd>
          <dt>요청</dt><dd><code>${esc(opts.method)} ${esc(opts.path)}</code></dd>
          ${opts.payload ? `<dt>본문</dt><dd><code>${esc(JSON.stringify(opts.payload))}</code></dd>` : ''}
          <dt>영향</dt><dd>${esc(opts.impact)}</dd>
        </dl>
        <div class="header-note">확인 시 요청 헤더에 <code>X-Confirm-Action: YES</code>를 포함해 전송합니다.</div>`,
      footHtml: `
        <button class="btn ghost" data-cancel>취소</button>
        <button class="btn ${opts.danger === false ? 'primary' : 'danger'}" data-ok>확인하고 실행</button>`,
      onMount: (wrap, closeFn) => {
        $('[data-cancel]', wrap).addEventListener('click', () => { decided = true; closeFn(); resolve(false); });
        const ok = $('[data-ok]', wrap);
        ok.addEventListener('click', () => { decided = true; closeFn(); resolve(true); });
        ok.focus();
      },
    });
  });
}

export function showModal(title, bodyHtml, { wide = true } = {}) {
  return openModal({ title, bodyHtml, wide });
}

/* ---------------- SSE 작업 콘솔 ---------------- */
const jobs = new Map(); // jobId -> {summary, lines, status, es, listeners}
let activeJobId = null;

function drawerEls() {
  return {
    drawer: $('#drawer'),
    tabs: $('#drawer-tabs'),
    log: $('#drawer-log'),
    side: $('#drawer-side'),
    count: $('#drawer-count'),
  };
}

export function setDrawerOpen(open) {
  const { drawer } = drawerEls();
  drawer.classList.toggle('open', open);
  $('#app').classList.toggle('drawer-open', open);
  $('#drawer-toggle').textContent = open ? '접기 ▾' : '펼치기 ▴';
}

function lineClass(line) {
  if (/\[(ERROR|FAIL)|error|failed|실패/i.test(line)) return 'l-err';
  if (/\[(OK|PASS|DONE)\]|succeeded|SUCCESS|Completed/i.test(line)) return 'l-ok';
  if (/^\[(SYSTEM|REPLAY)\]|^\[\d{2}:\d{2}:\d{2}\] \[REPLAY\]/.test(line)) return 'l-sys';
  return '';
}

function renderTabs() {
  const { tabs, count } = drawerEls();
  const items = Array.from(jobs.values()).slice(-8);
  tabs.innerHTML = items.map((j) => `
    <button class="dtab ${j.summary.jobId === activeJobId ? 'active' : ''}" data-job="${esc(j.summary.jobId)}">
      <span class="s-${esc(j.status)}">●</span> ${esc(j.summary.operation)}
    </button>`).join('');
  $all('.dtab', tabs).forEach((b) => b.addEventListener('click', (e) => {
    e.stopPropagation();
    activeJobId = b.dataset.job;
    renderTabs();
    renderLog();
    setDrawerOpen(true);
  }));
  const running = Array.from(jobs.values()).filter((j) => j.status === 'running' || j.status === 'queued').length;
  count.textContent = running ? `실행 중 ${running}건` : `${jobs.size}건`;
}

function renderLog() {
  const { log } = drawerEls();
  const j = jobs.get(activeJobId);
  if (!j) { log.innerHTML = '<div class="muted">실행된 비동기 작업이 없습니다. 백업·DR·AD 실행 시 SSE 스트림이 여기에 표시됩니다.</div>'; return; }
  log.innerHTML = j.lines.map((l) => `<div class="${lineClass(l)}">${esc(l)}</div>`).join('');
  log.scrollTop = log.scrollHeight;
}

export async function refreshJobHistory() {
  const { side } = drawerEls();
  try {
    const list = await api.get('/api/jobs');
    side.innerHTML = `<h5>GET /api/jobs (최근 작업)</h5>
      <div class="job-hist">${list.length ? list.slice(0, 20).map((j) => `
        <div class="item" data-job="${esc(j.jobId)}" title="${esc(j.startedAt)}">
          <span>${esc(j.operation)}</span><span class="s-${esc(j.status)}">${esc(j.status)}</span>
        </div>`).join('') : '<div class="muted">작업 이력 없음</div>'}</div>`;
    $all('.item', side).forEach((it) => it.addEventListener('click', () => attachExistingJob(it.dataset.job)));
  } catch (e) {
    side.innerHTML = errorHtml(e);
  }
}

/** 이미 실행 중이거나 끝난 작업을 GET /api/jobs/{id}로 불러와 추적 목록에 넣습니다. */
async function ensureJob(jobId) {
  if (jobs.has(jobId)) return jobs.get(jobId);
  const detail = await api.get(`/api/jobs/${encodeURIComponent(jobId)}`);
  if (jobs.has(jobId)) return jobs.get(jobId);
  const logs = [...(detail.logs || [])];
  jobs.set(jobId, { summary: detail, lines: logs, serverSeen: logs.length, status: detail.status, listeners: new Set() });
  if (detail.status === 'running' || detail.status === 'queued') streamJob(jobId);
  return jobs.get(jobId);
}

async function attachExistingJob(jobId) {
  try {
    await ensureJob(jobId);
  } catch (e) {
    toast('작업 조회 실패', e.message, 'crit');
    return;
  }
  activeJobId = jobId;
  renderTabs();
  renderLog();
  setDrawerOpen(true);
}

function streamJob(jobId) {
  const j = jobs.get(jobId);
  // 서버는 연결(재연결 포함)마다 로그를 처음부터 다시 보낸다(event id 없음).
  // j.serverSeen = 지금까지 받은 서버 로그 수. 연결마다 cursor를 0부터 세어 이미 받은 앞부분은 건너뛴다.
  if (typeof j.serverSeen !== 'number') j.serverSeen = 0;
  let cursor = 0;
  const es = new EventSource(`/api/jobs/${encodeURIComponent(jobId)}/stream`);
  j.es = es;
  es.addEventListener('open', () => { cursor = 0; });
  es.addEventListener('log', (ev) => {
    let line = ev.data;
    try { line = JSON.parse(ev.data).line; } catch { /* 원문 유지 */ }
    cursor += 1;
    if (cursor <= j.serverSeen) return;
    j.serverSeen = cursor;
    j.lines.push(line);
    j.listeners.forEach((fn) => fn({ type: 'log', line }));
    if (jobId === activeJobId) {
      const { log } = drawerEls();
      const div = document.createElement('div');
      div.className = lineClass(line);
      div.textContent = line;
      log.appendChild(div);
      log.scrollTop = log.scrollHeight;
    }
  });
  const finish = (type, ev) => {
    let payload = {};
    try { payload = JSON.parse(ev.data); } catch { payload = { error: ev && ev.data ? ev.data : '스트림 연결이 끊어졌습니다.' }; }
    es.close();
    j.status = type === 'done' ? 'succeeded' : 'failed';
    j.result = payload;
    const tail = type === 'done'
      ? `[SYSTEM] 작업 완료 (${payload.durationSec ?? '-'}s)`
      : `[SYSTEM] 작업 실패: ${payload.error || '알 수 없는 오류'}`;
    j.lines.push(tail);
    if (jobId === activeJobId) renderLog();
    renderTabs();
    refreshJobHistory();
    j.listeners.forEach((fn) => fn({ type, payload }));
    toast(type === 'done' ? '작업 완료' : '작업 실패', `${j.summary.operation}`, type === 'done' ? 'ok' : 'crit');
  };
  es.addEventListener('done', (ev) => finish('done', ev));
  es.addEventListener('error', (ev) => {
    // 서버가 보낸 event: error (data 있음) 또는 네트워크 오류
    if (ev && ev.data) { finish('error', ev); return; }
    if (es.readyState === EventSource.CLOSED && (j.status === 'running' || j.status === 'queued')) {
      finish('error', { data: JSON.stringify({ error: 'SSE 연결이 종료되었습니다.' }) });
    }
  });
}

/**
 * JobSummary를 받아 드로어에 탭을 만들고 SSE(GET /api/jobs/{id}/stream)를 연결합니다.
 * @returns {{on:(fn)=>void}} log/done/error 이벤트 구독
 */
export function trackJob(summary) {
  const j = { summary, lines: [`[SYSTEM] ${summary.operation} 시작 · jobId=${summary.jobId} · mode=${summary.mode}`], serverSeen: 0, status: summary.status, listeners: new Set() };
  jobs.set(summary.jobId, j);
  activeJobId = summary.jobId;
  renderTabs();
  renderLog();
  setDrawerOpen(true);
  streamJob(summary.jobId);
  return { on: (fn) => j.listeners.add(fn) };
}

/**
 * 다른 화면에서 시작된 작업을 드로어를 열지 않고 구독합니다(메뉴 이동 후 상태 복원용).
 * @returns {Promise<{lines:string[], status:string, on:(fn)=>void}>}
 */
export async function watchJob(jobId) {
  const j = await ensureJob(jobId);
  renderTabs();
  return { lines: [...j.lines], status: j.status, on: (fn) => j.listeners.add(fn) };
}

export function initDrawer() {
  $('#drawer-bar').addEventListener('click', () => {
    const open = !$('#drawer').classList.contains('open');
    setDrawerOpen(open);
    if (open) refreshJobHistory();
  });
  renderTabs();
  renderLog();
  refreshJobHistory();
}

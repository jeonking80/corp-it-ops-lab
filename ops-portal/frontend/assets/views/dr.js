// 메뉴 5 — DR 재해 복구 콘솔
// API: GET /api/dr/scenarios, POST /api/dr/{scenario_id}/run (+ SSE GET /api/jobs/{job_id}/stream)
import {
  $, $all, esc, api, confirmAction, trackJob, watchJob, toast, loadingHtml, errorHtml, statusPill, fmtDuration, showModal,
} from '../core.js';

/* 실행 로그 문구로 4단계 타임라인 진행 위치를 추정 (dr0x_*.log 표기 규칙 기준) */
const STAGE_PATTERNS = [
  /T0 \(Fault|FAULT INJECTED|Inject/i,
  /STAGE BACKUP|FAULT VERIFIED|RESTORE FILES|Snapshot=|VERIFYONLY|LIVE VIEW BLOCKS/i,
  /RESTORE DATABASE|icacls .*\/restore|CONFIG RESTORE|Restored|RESTORE/i,
  /AFTER RESTORE|T_end|Verification Complete/i,
];

function slaPercent(rtoSec, targetMin) {
  if (!targetMin) return 0;
  return (Number(rtoSec) / (Number(targetMin) * 60)) * 100;
}

/*
 * DR 실행 상태는 메뉴를 옮겨도 유지한다(모듈 범위).
 * 화면을 다시 그려도 실행 중인 시나리오의 재실행 버튼이 다시 열리지 않게 하기 위함.
 * active = 지금 화면에 떠 있는 DR 화면의 다시 그리기 훅(다른 메뉴에 있으면 null).
 */
const RUNS = {};
let active = null;

function detectProgress(run, line) {
  STAGE_PATTERNS.forEach((re, i) => { if (re.test(line) && i > run.stage) run.stage = i; });
  const m = line.match(/Measured RTO[:=]\s*([\d.]+\s*s?)/i);
  if (m) run.measured = m[1];
}

function startTimer(id, run) {
  clearInterval(run.timer);
  run.timer = setInterval(() => {
    run.elapsed = (Date.now() - run.start) / 1000;
    const el = active && $(`[data-timer="${id}"]`, active.view);
    if (el) el.textContent = `${run.elapsed.toFixed(1)}s`;
  }, 100);
}

/** 작업 스트림을 실행 상태에 연결. 진행 단계·측정값이 바뀔 때마다 카드를 다시 그린다. */
function followRun(id, run, handle) {
  handle.on((ev) => {
    if (ev.type === 'log') {
      run.lines.push(ev.line);
      const before = `${run.stage}|${run.measured}`;
      detectProgress(run, ev.line);
      if (active) {
        if (`${run.stage}|${run.measured}` !== before) active.repaintCard(id);
        active.paintLogIf(id);
      }
      return;
    }
    clearInterval(run.timer);
    run.timer = null;
    run.elapsed = (Date.now() - run.start) / 1000;
    run.state = ev.type === 'done' ? 'done' : 'fail';
    if (ev.type === 'done') run.stage = run.stageCount;
    if (active) {
      active.repaintCard(id);
      active.paintLogIf(id);
    }
    const target = run.targetRtoMin * 60;
    toast(`${id} ${ev.type === 'done' ? '완료' : '실패'}`,
      `경과 ${run.elapsed.toFixed(1)}s / 목표 ${run.targetRtoMin}분 ${run.elapsed <= target ? '이내' : '초과'}`,
      ev.type === 'done' ? 'ok' : 'crit', 9000);
  });
}

function newRun(sc, start) {
  return {
    state: 'running', start, elapsed: (Date.now() - start) / 1000, stage: -1, lines: [], measured: null,
    stageCount: (sc.timeline || []).length, targetRtoMin: sc.targetRtoMin, timer: null,
  };
}

function highlight(text, q) {
  const safe = esc(text);
  if (!q) return safe;
  const re = new RegExp(esc(q).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi');
  return safe.replace(re, (m) => `<mark>${m}</mark>`);
}

export async function render(view) {
  view.innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">DR 재해 복구 콘솔</h1>
        <div class="page-sub">장애 주입(T0)부터 복구·이중 검증 완료(T_end)까지 실측한 RTO/RPO를 목표 SLA와 비교하고, 실기 또는 드라이런으로 재실행합니다.</div>
      </div>
      <div class="page-actions">
        <label class="check" title="체크 시 dryRun=true로 요청합니다."><input type="checkbox" id="dr-dry" checked> 드라이런 (dryRun)</label>
        <button class="btn" id="dr-refresh">새로고침</button>
      </div>
    </div>
    <div id="dr-sum"></div>
    <div class="grid g-3 mt-16" id="dr-cards">${loadingHtml()}</div>
    <div class="card mt-16">
      <div class="card-head">
        <div><div class="card-title">원본 복구 로그 뷰어 <span class="card-api">scenario.lastRawLog</span></div>
        <div class="card-sub" id="log-sub"></div></div>
        <div class="row">
          <select id="log-sel" aria-label="시나리오"></select>
          <input type="search" id="log-q" placeholder="로그 검색 (예: RTO, SHA-256, icacls)">
          <button class="btn sm" id="log-full">전체 화면</button>
        </div>
      </div>
      <pre class="log tall" id="log-view"></pre>
    </div>`;

  const ctx = { scenarios: [], runs: RUNS };

  function paintSummary() {
    const s = ctx.scenarios;
    if (!s.length) return;
    const within = s.filter((x) => slaPercent(x.lastMeasuredRtoSec, x.targetRtoMin) <= 100).length;
    $('#dr-sum', view).innerHTML = `<div class="notice ${within === s.length ? 'ok' : 'warn'}">
      최근 실측 기준 <strong>${within}/${s.length}</strong>개 시나리오가 목표 RTO 이내입니다 —
      ${s.map((x) => `${esc(x.id)} <strong>${esc(fmtDuration(x.lastMeasuredRtoSec))}</strong> / ${esc(x.targetRtoMin)}분`).join(' · ')}</div>`;
  }

  function cardHtml(sc) {
    const pct = slaPercent(sc.lastMeasuredRtoSec, sc.targetRtoMin);
    const run = ctx.runs[sc.id] || {};
    const stage = run.stage ?? -1;
    return `
      <div class="card dr-card" data-card="${esc(sc.id)}">
        <div class="row between"><span class="dr-id">${esc(sc.id)}</span>${pct <= 100 ? statusPill('SLA 충족', 'ok') : statusPill('SLA 초과', 'crit')}</div>
        <div><div class="strong">${esc(sc.title)}</div><div class="small muted mono">${esc(sc.targets)}</div></div>
        <div class="sla-row">
          <div class="sla-box"><div class="lbl">RTO 실측 / 목표</div><div class="val">${esc(fmtDuration(sc.lastMeasuredRtoSec))}</div><div class="tiny muted">목표 ≤ ${esc(sc.targetRtoMin)}분 (${esc(sc.lastMeasuredRtoMin)}분)</div></div>
          <div class="sla-box"><div class="lbl">RPO 실측 / 목표</div><div class="val" style="font-size:15px">${esc(sc.lastMeasuredRpo)}</div><div class="tiny muted">목표 ${esc(sc.targetRpo)}</div></div>
        </div>
        <div>
          <div class="row between tiny muted"><span>목표 RTO 대비 사용률</span><span>${pct < 1 ? pct.toFixed(2) : pct.toFixed(1)}% · 여유 ${esc(fmtDuration(sc.targetRtoMin * 60 - sc.lastMeasuredRtoSec))}</span></div>
          <div class="sla-bar mt-8"><div class="fill ${pct > 100 ? 'over' : ''}" style="width:${Math.min(100, Math.max(pct, 0.6))}%"></div></div>
        </div>
        <ol class="timeline">${(sc.timeline || []).map((t, i) => `
          <li class="${stage > i ? 'done' : (stage === i ? 'active' : '')}"><span class="tdot">${i + 1}</span><span>${esc(t)}</span></li>`).join('')}</ol>
        <div class="row between" style="border-top:1px solid var(--line);padding-top:10px">
          <div><div class="tiny muted">실시간 RTO 타이머</div>
            <div class="rto-timer ${esc(run.state || '')}" data-timer="${esc(sc.id)}">${run.elapsed !== undefined ? esc(run.elapsed.toFixed(1)) : '0.0'}s</div>
            ${run.measured ? `<div class="tiny ok">로그 측정값: ${esc(run.measured)}</div>` : ''}</div>
          <div class="row">
            <button class="btn sm" data-log="${esc(sc.id)}">로그</button>
            <button class="btn danger sm" data-run="${esc(sc.id)}" ${run.state === 'running' ? 'disabled' : ''}>${run.state === 'running' ? '실행 중…' : '재실행'}</button>
          </div>
        </div>
      </div>`;
  }

  function paintCards() {
    $('#dr-cards', view).innerHTML = ctx.scenarios.map(cardHtml).join('') || '<div class="empty">시나리오 없음</div>';
    $all('[data-run]', view).forEach((b) => b.addEventListener('click', () => runScenario(b.dataset.run)));
    $all('[data-log]', view).forEach((b) => b.addEventListener('click', () => {
      $('#log-sel', view).value = b.dataset.log;
      paintLog();
      $('#log-view', view).scrollIntoView({ behavior: 'smooth', block: 'start' });
    }));
  }

  function repaintCard(id) {
    const sc = ctx.scenarios.find((x) => x.id === id);
    const old = $(`[data-card="${id}"]`, view);
    if (!sc || !old) return;
    const tmp = document.createElement('div');
    tmp.innerHTML = cardHtml(sc);
    old.replaceWith(tmp.firstElementChild);
    $(`[data-run="${id}"]`, view).addEventListener('click', () => runScenario(id));
    $(`[data-log="${id}"]`, view).addEventListener('click', () => { $('#log-sel', view).value = id; paintLog(); });
  }

  function currentLogText() {
    const id = $('#log-sel', view).value;
    const run = ctx.runs[id];
    if (run && run.lines && run.lines.length) return { text: run.lines.join('\n'), label: `최근 실행 스트림 (${run.lines.length}줄)` };
    const sc = ctx.scenarios.find((x) => x.id === id);
    return { text: sc ? sc.lastRawLog : '', label: '마지막 실측 원본 로그' };
  }

  function paintLog() {
    const { text, label } = currentLogText();
    const q = $('#log-q', view).value.trim();
    const lines = text.split('\n');
    const hits = q ? lines.filter((l) => l.toLowerCase().includes(q.toLowerCase())).length : 0;
    $('#log-sub', view).textContent = `${$('#log-sel', view).value} · ${label} · ${lines.length}줄${q ? ` · 일치 ${hits}줄` : ''}`;
    $('#log-view', view).innerHTML = highlight(text, q);
  }

  /** 다른 화면·이전 접속에서 시작돼 아직 실행 중인 DR 작업을 GET /api/jobs로 찾아 상태를 복원 */
  async function reconcileRunningJobs() {
    let list = [];
    try { list = await api.get('/api/jobs'); } catch { return; }
    const running = list.filter((j) => String(j.operation || '').startsWith('dr:') && (j.status === 'running' || j.status === 'queued'));
    await Promise.all(running.map(async (j) => {
      const id = j.operation.slice(3);
      const sc = ctx.scenarios.find((x) => x.id === id);
      if (!sc || (RUNS[id] && RUNS[id].state === 'running')) return;
      const run = newRun(sc, Date.parse(j.startedAt) || Date.now());
      RUNS[id] = run;
      try {
        const handle = await watchJob(j.jobId);
        handle.lines.forEach((l) => { run.lines.push(l); detectProgress(run, l); });
        followRun(id, run, handle);
      } catch { /* 스트림 연결 실패 시에도 재실행 버튼은 잠근 상태로 둔다 */ }
      if (run.state === 'running') startTimer(id, run);
    }));
  }

  async function load() {
    try {
      ctx.scenarios = await api.get('/api/dr/scenarios');
      await reconcileRunningJobs();
      paintSummary();
      paintCards();
      const sel = $('#log-sel', view);
      const keep = sel.value;
      sel.innerHTML = ctx.scenarios.map((s) => `<option value="${esc(s.id)}">${esc(s.id)} · ${esc(s.title)}</option>`).join('');
      if (keep) sel.value = keep;
      paintLog();
    } catch (e) {
      $('#dr-cards', view).innerHTML = `<div class="span-2">${errorHtml(e)}</div>`;
    }
  }

  async function runScenario(id) {
    const sc = ctx.scenarios.find((x) => x.id === id);
    if (RUNS[id] && RUNS[id].state === 'running') {
      toast(`${id} 실행 중`, '이전 실행이 끝난 뒤 다시 실행할 수 있습니다.', 'warn', 5000);
      return;
    }
    const dryRun = $('#dr-dry', view).checked;
    const ok = await confirmAction({
      title: `${id} ${dryRun ? '드라이런' : '실기 재현'} 실행`,
      target: sc.targets,
      method: 'POST',
      path: `/api/dr/${id}/run`,
      payload: { dryRun },
      impact: dryRun
        ? '드라이런으로 절차를 실행합니다. 결과와 로그는 작업 콘솔에 스트리밍됩니다.'
        : `${sc.timeline[0]} → 복구 → 검증까지 실제 장애를 주입하고 복구합니다. 목표 RTO ${sc.targetRtoMin}분.`,
      danger: true,
    });
    if (!ok) return;
    // 확인 창이 떠 있는 사이 같은 시나리오가 실행된 경우(다른 탭·복원된 작업) 중복 요청하지 않는다.
    await reconcileRunningJobs();
    if (RUNS[id] && RUNS[id].state === 'running') {
      repaintCard(id);
      toast(`${id} 실행 중`, '이미 실행 중인 작업이 있어 요청하지 않았습니다.', 'warn', 6000);
      return;
    }
    let job;
    try {
      job = await api.post(`/api/dr/${id}/run`, { dryRun }, { confirm: true });
    } catch (e) {
      toast(`${id} 실행 요청 실패`, e.message, 'crit', 9000);
      return;
    }
    const run = newRun(sc, Date.now());
    RUNS[id] = run;
    repaintCard(id);
    $('#log-sel', view).value = id;
    paintLog();
    startTimer(id, run);
    followRun(id, run, trackJob(job));
  }

  $('#log-sel', view).addEventListener('change', paintLog);
  $('#log-q', view).addEventListener('input', paintLog);
  $('#log-full', view).addEventListener('click', () => {
    const { text, label } = currentLogText();
    showModal(`${$('#log-sel', view).value} · ${label}`, `<pre class="log" style="max-height:68vh">${highlight(text, $('#log-q', view).value.trim())}</pre>`);
  });
  $('#dr-refresh', view).addEventListener('click', load);

  const hooks = {
    view,
    repaintCard,
    paintLogIf: (id) => { if ($('#log-sel', view).value === id) paintLog(); },
  };
  active = hooks;
  await load();
  // 화면을 떠나도 실행 중인 작업의 타이머·스트림 구독은 유지하고, 화면 훅만 해제한다.
  return () => { if (active === hooks) active = null; };
}

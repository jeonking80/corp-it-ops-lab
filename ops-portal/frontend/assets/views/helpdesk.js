// 메뉴 3 — 헬프데스크 장애 진단 · 복구 (INC-2026-001)
// API: POST /api/helpdesk/diagnose, POST /api/helpdesk/inject-fault, POST /api/helpdesk/remediate,
//      GET /api/evidence/screenshots, GET /api/evidence/screenshots/{filename}
import {
  $, $all, esc, api, confirmAction, toast, loadingHtml, errorHtml, statusPill, schemaDefault, schemaEnum, showModal,
} from '../core.js';

/* diagnose_access.ps1 종료 코드 규약 (phase1-mvp/summary.md §2.1) */
const EXIT_LEGEND = [
  { code: 0, label: '정상', kind: 'ok' },
  { code: 10, label: '원인 A · 이름 해석', kind: 'warn' },
  { code: 20, label: '원인 B · TCP 445', kind: 'warn' },
  { code: 30, label: '원인 C 후보 · 권한', kind: 'crit' },
  { code: 40, label: '기본망 · 게이트웨이', kind: 'crit' },
];

const CAUSE_INFO = {
  CauseA_DNS: { tag: '원인 A', title: '이름 해석 오류 (hosts/DNS)', desc: 'CORP-FS-01 이름이 잘못된 IP로 해석되도록 만들어 2단계 분기(종료 코드 10)를 재현합니다.' },
  CauseB_Firewall445: { tag: '원인 B', title: 'TCP 445 차단', desc: '서버 SMB 445 인바운드를 차단해 3단계 분기(종료 코드 20)를 재현합니다.' },
  CauseC_NtfsAcl: { tag: '원인 C', title: 'NTFS 권한 누락', desc: 'CAD_Release의 prod01 NTFS 읽기 ACE만 제거(SMB 공유 권한 유지)해 4단계 분기(종료 코드 30)를 재현합니다.' },
};

function exitKind(code) {
  const hit = EXIT_LEGEND.find((x) => x.code === Number(code));
  return hit ? hit.kind : 'info';
}

function stepDetail(step) {
  const d = step.Detail;
  if (d === null || d === undefined) return '';
  if (typeof d === 'string') return d;
  if (Array.isArray(d)) return d.map((x) => (typeof x === 'object' ? Object.entries(x).map(([k, v]) => `${k}=${v}`).join(' · ') : String(x))).join(' | ');
  return JSON.stringify(d);
}

export function diagnoseHtml(d, title = '진단 결과') {
  const kind = exitKind(d.exitCode);
  return `
    <div class="row" style="align-items:stretch;gap:14px">
      <div class="exit-badge ${kind}"><span class="code">${esc(d.exitCode)}</span><span class="lbl">ExitCode</span></div>
      <div style="flex:1;min-width:0">
        <div class="row"><span class="strong">${esc(title)}</span>${statusPill(d.causeCode, kind)}<span class="small muted">총 ${esc(d.totalDurationMs)}ms</span></div>
        <div class="mt-8">${esc(d.verdict)}</div>
        <div class="notice ${kind === 'ok' ? 'ok' : 'info'} mt-8"><strong>다음 조치</strong> — ${esc(d.nextAction)}</div>
      </div>
    </div>
    <div class="steps mt-12">${(d.steps || []).map((s) => `
      <div class="step">
        <span class="idx">${esc(s.Step)}</span>
        <span class="name">${esc(s.Name)}${s.Target ? `<div class="tiny muted">${esc(s.Target)}</div>` : ''}</span>
        <span>${statusPill(s.Status, s.Status === 'OK' ? 'ok' : s.Status === 'INFO' ? 'info' : s.Status === 'SKIPPED' ? 'off' : 'crit')}</span>
        <span class="detail small">${esc(stepDetail(s))}</span>
        <span class="dur small">${esc(s.DurationMs)}ms</span>
      </div>`).join('')}</div>`;
}

export async function render(view) {
  view.innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">헬프데스크 장애 진단 · 복구</h1>
        <div class="page-sub"><code>INC-2026-001</code> — CORP-PC-001 <code>prod01</code>의 <code>\\\\CORP-FS-01\\CAD_Release</code> 접근 장애를 진단 → 재현 → 최소 권한 복구 → 이중 검증</div>
      </div>
    </div>

    <div class="workflow" id="wf"></div>

    <div class="grid g-main-side mt-16">
      <div class="card">
        <div class="card-head">
          <div><div class="card-title">1. 5단계 진단 실행 <span class="card-api">POST /api/helpdesk/diagnose</span></div>
          <div class="card-sub">CORP-PC-001에서 diagnose_access.ps1 실행 (0 IP 구성 → 1 게이트웨이 → 2 이름 해석 → 3 TCP 445 → 4 공유 열람)</div></div>
        </div>
        <form id="dg-form" class="form-grid" autocomplete="off">
          <div class="field"><label for="dg-server">서버 이름</label><input type="text" id="dg-server"></div>
          <div class="field"><label for="dg-ip">기대 IP</label><input type="text" id="dg-ip"></div>
          <div class="field"><label for="dg-share">공유 이름</label><input type="text" id="dg-share"></div>
          <div class="field" style="justify-content:flex-end"><button type="submit" class="btn primary">진단 실행</button></div>
        </form>
        <div id="dg-result" class="mt-16"><div class="empty">진단을 실행하면 단계별 결과가 표시됩니다.</div></div>
      </div>
      <div class="card">
        <div class="card-head"><div class="card-title">종료 코드 분기표</div></div>
        <div class="stack" style="gap:6px">${EXIT_LEGEND.map((x) => `
          <div class="row between" style="padding:6px 0;border-bottom:1px solid var(--line)">
            <span><span class="mono strong">${x.code}</span> · ${esc(x.label)}</span>${statusPill(x.kind === 'ok' ? 'OK' : '분기', x.kind)}</div>`).join('')}
        </div>
        <div class="notice info mt-12">클라이언트 예외만으로는 SMB 공유 거부와 NTFS 거부를 구별할 수 없어, 4단계 실패는 "원인 C 후보"로 판정하고 서버 측 ACL 점검으로 넘깁니다.</div>
      </div>
    </div>

    <div class="card mt-16">
      <div class="card-head">
        <div><div class="card-title">2. 원인 주입 (장애 재현) <span class="card-api">POST /api/helpdesk/inject-fault</span></div>
        <div class="card-sub">주입 후 서버가 즉시 재진단한 결과를 돌려줍니다. 확인 모달 후 <code>X-Confirm-Action: YES</code>로 요청합니다.</div></div>
      </div>
      <div class="grid g-3" id="causes"></div>
      <div id="inject-result" class="mt-16"></div>
    </div>

    <div class="card mt-16">
      <div class="card-head">
        <div><div class="card-title">3. 최소 권한 복구 + 세션 초기화 + 이중 검증 <span class="card-api">POST /api/helpdesk/remediate</span></div>
        <div class="card-sub">누락된 권한 1건만 복구 → <code>net use * /delete /y</code> → CAD_Release 허용 / CAD_Source 차단 유지 확인</div></div>
        <div class="row">
          <select id="rm-cause" aria-label="복구할 원인"></select>
          <button class="btn danger" id="rm-run">복구 실행</button>
        </div>
      </div>
      <div id="rm-result"><div class="empty">복구를 실행하면 조치 내역과 이중 검증 결과가 표시됩니다.</div></div>
    </div>

    <div class="card mt-16">
      <div class="card-head">
        <div><div class="card-title">실기 캡처 갤러리 <span class="card-api">GET /api/evidence/screenshots</span></div>
        <div class="card-sub">이미지를 누르면 원본 크기로 확대합니다.</div></div>
        <select id="gal-cat" aria-label="분류"><option value="">전체 분류</option></select>
      </div>
      <div id="gallery">${loadingHtml()}</div>
    </div>`;

  const flow = { diagnosed: false, injected: null, remediated: false };
  const causes = schemaEnum('FaultActionRequest', 'cause');
  const causeList = causes.length ? causes : Object.keys(CAUSE_INFO);

  function paintWorkflow() {
    const steps = [
      { t: '진단', d: '5단계 분기 진단', done: flow.diagnosed },
      { t: '원인 재현', d: flow.injected ? `${(CAUSE_INFO[flow.injected] || {}).tag || flow.injected} 주입` : '원인 A/B/C 주입', done: !!flow.injected },
      { t: '최소 복구', d: '누락 권한 1건만', done: flow.remediated },
      { t: '이중 검증', d: 'Release 허용 / Source 차단', done: flow.remediated },
      { t: '증적', d: '실기 캡처·로그', done: false },
    ];
    const activeIdx = steps.findIndex((s) => !s.done);
    $('#wf', view).innerHTML = steps.map((s, i) => `
      <div class="wf-step ${s.done ? 'done' : (i === activeIdx ? 'active' : '')}">
        <div class="n">STEP ${i + 1}${s.done ? ' · 완료' : ''}</div><div class="t">${esc(s.t)}</div><div class="d">${esc(s.d)}</div>
      </div>`).join('');
  }

  /* ---------- 진단 ---------- */
  $('#dg-server', view).placeholder = schemaDefault('DiagnoseRequest', 'serverName') || '';
  $('#dg-ip', view).placeholder = schemaDefault('DiagnoseRequest', 'expectedIp') || '';
  $('#dg-share', view).placeholder = schemaDefault('DiagnoseRequest', 'shareName') || '';
  ['#dg-server', '#dg-ip', '#dg-share'].forEach((id) => { $(id, view).title = '비워 두면 API 기본값을 사용합니다.'; });

  $('#dg-form', view).addEventListener('submit', async (e) => {
    e.preventDefault();
    const body = {};
    const sv = $('#dg-server', view).value.trim();
    const ip = $('#dg-ip', view).value.trim();
    const sh = $('#dg-share', view).value.trim();
    if (sv) body.serverName = sv;
    if (ip) body.expectedIp = ip;
    if (sh) body.shareName = sh;
    const out = $('#dg-result', view);
    out.innerHTML = loadingHtml('CORP-PC-001에서 diagnose_access.ps1 실행 중…');
    try {
      const d = await api.post('/api/helpdesk/diagnose', body);
      out.innerHTML = diagnoseHtml(d);
      flow.diagnosed = true;
      paintWorkflow();
    } catch (err) { out.innerHTML = errorHtml(err); }
  });

  /* ---------- 원인 주입 ---------- */
  $('#causes', view).innerHTML = causeList.map((c) => {
    const info = CAUSE_INFO[c] || { tag: c, title: c, desc: '' };
    return `<div class="cause-card">
      <div class="code">${esc(c)}</div><h4>${esc(info.tag)} · ${esc(info.title)}</h4><p>${esc(info.desc)}</p>
      <button class="btn danger sm" data-inject="${esc(c)}">${esc(info.tag)} 주입</button></div>`;
  }).join('');
  $all('[data-inject]', view).forEach((b) => b.addEventListener('click', async () => {
    const cause = b.dataset.inject;
    const info = CAUSE_INFO[cause] || { tag: cause, desc: '' };
    const ok = await confirmAction({
      title: `장애 주입 · ${info.tag}`,
      target: 'CORP-FS-01 / CORP-PC-001',
      method: 'POST',
      path: '/api/helpdesk/inject-fault',
      payload: { cause },
      impact: `${info.desc} 주입 후 반드시 복구를 실행하세요.`,
      danger: true,
    });
    if (!ok) return;
    const out = $('#inject-result', view);
    out.innerHTML = loadingHtml('장애 주입 후 재진단 중…');
    try {
      const d = await api.post('/api/helpdesk/inject-fault', { cause }, { confirm: true });
      out.innerHTML = diagnoseHtml(d, `${info.tag} 주입 후 진단`);
      flow.injected = cause;
      flow.remediated = false;
      $('#rm-cause', view).value = cause;
      paintWorkflow();
      toast('장애 주입 완료', `${info.tag} · ExitCode ${d.exitCode}`, 'warn');
    } catch (err) { out.innerHTML = errorHtml(err); }
  }));

  /* ---------- 복구 ---------- */
  $('#rm-cause', view).innerHTML = causeList.map((c) => `<option value="${esc(c)}">${esc((CAUSE_INFO[c] || {}).tag || c)} · ${esc(c)}</option>`).join('');
  const defCause = schemaDefault('FaultActionRequest', 'cause');
  if (defCause) $('#rm-cause', view).value = defCause;
  $('#rm-run', view).addEventListener('click', async () => {
    const cause = $('#rm-cause', view).value;
    const ok = await confirmAction({
      title: '최소 권한 복구 실행',
      target: 'CORP-FS-01 / CORP-PC-001',
      method: 'POST',
      path: '/api/helpdesk/remediate',
      payload: { cause },
      impact: '해당 원인의 기준선 1건만 복구하고 SMB 세션을 초기화한 뒤 CAD_Release 허용 / CAD_Source 차단을 재검증합니다.',
      danger: true,
    });
    if (!ok) return;
    const out = $('#rm-result', view);
    out.innerHTML = loadingHtml('복구·세션 초기화·이중 검증 중…');
    try {
      const r = await api.post('/api/helpdesk/remediate', { cause }, { confirm: true });
      const dv = r.doubleVerify || {};
      out.innerHTML = `
        <div class="grid g-2">
          <div>
            <div class="strong">조치 내역 · ${esc(r.cause)}</div>
            <ol class="small mt-8" style="padding-left:18px;margin:8px 0 0">${(r.actions || []).map((a) => `<li class="mono">${esc(a)}</li>`).join('')}</ol>
          </div>
          <div>
            <div class="strong">이중 검증</div>
            <div class="row mt-8">${dv.cadReleaseAllowed ? statusPill('CAD_Release 허용', 'ok') : statusPill('CAD_Release 실패', 'crit')}
              ${dv.cadSourceBlocked ? statusPill('CAD_Source 차단 유지', 'ok') : statusPill('CAD_Source 노출', 'crit')}</div>
            <div class="small muted mt-8">${Object.entries(dv).map(([k, v]) => `${esc(k)}=${esc(v)}`).join(' · ')}</div>
          </div>
        </div>
        <div class="mt-16">${r.postDiagnose ? diagnoseHtml(r.postDiagnose, '복구 후 재진단') : ''}</div>`;
      flow.remediated = !!(dv.cadReleaseAllowed && dv.cadSourceBlocked);
      paintWorkflow();
      toast('복구 완료', `재진단 ExitCode ${r.postDiagnose ? r.postDiagnose.exitCode : '-'}`, flow.remediated ? 'ok' : 'warn');
    } catch (err) { out.innerHTML = errorHtml(err); }
  });

  /* ---------- 갤러리 ---------- */
  let shots = [];
  function paintGallery() {
    const cat = $('#gal-cat', view).value;
    const list = shots.filter((s) => !cat || s.category === cat);
    $('#gallery', view).innerHTML = `<div class="gallery">${list.map((s) => `
      <button class="shot" data-shot="${esc(s.filename)}">
        <img src="${esc(s.url)}" alt="${esc(s.title)}" loading="lazy">
        <div class="meta"><div class="cat">${esc(s.category)}</div><div class="ttl">${esc(s.title)}</div>
        <div class="tiny muted">${esc(s.caption)}</div></div>
      </button>`).join('')}</div>`;
    $all('[data-shot]', view).forEach((b) => b.addEventListener('click', () => {
      const s = shots.find((x) => x.filename === b.dataset.shot);
      showModal(s.title, `<div class="lightbox"><img src="${esc(s.url)}" alt="${esc(s.title)}"></div>
        <div class="small muted">${esc(s.caption)}</div>
        <div class="row"><span class="mono tiny">${esc(s.filename)}</span><a class="btn sm" href="${esc(s.url)}" target="_blank" rel="noopener noreferrer">원본 새 창 ↗</a></div>`);
    }));
  }
  async function loadGallery() {
    try {
      shots = await api.get('/api/evidence/screenshots');
      const cats = [...new Set(shots.map((s) => s.category))];
      $('#gal-cat', view).innerHTML = `<option value="">전체 분류 (${shots.length})</option>${cats.map((c) => `<option>${esc(c)}</option>`).join('')}`;
      paintGallery();
    } catch (e) { $('#gallery', view).innerHTML = errorHtml(e); }
  }
  $('#gal-cat', view).addEventListener('change', paintGallery);

  paintWorkflow();
  loadGallery();
}

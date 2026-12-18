// 메뉴 2 — AD 계정 · 공유 권한 · 감사
// API: GET /api/ad/directory, POST /api/ad/lifecycle/plan, POST /api/ad/lifecycle/execute,
//      GET /api/fs/acl/check, GET /api/fs/audit/hr-events
import {
  $, $all, esc, api, confirmAction, trackJob, toast, loadingHtml, errorHtml, statusPill, fmtTime,
  schemaEnum, schemaDefault,
} from '../core.js';

const ACTION_LABEL = { Onboard: '입사 (Onboard)', Transfer: '부서 전배 (Transfer)', Offboard: '퇴사 (Offboard)' };

/* SoD 정책 시험용 입력 프리셋 — 서버 sod.py가 실제로 판정합니다(결과는 서버 응답). */
const SOD_PRESETS = [
  {
    label: '특권 그룹 부여 시도',
    hint: 'Domain Admins 추가 요청',
    form: { action: 'Onboard', samAccountName: 'itops_temp', displayName: 'IT Ops Temp', department: 'IT', additionalGroups: ['Domain Admins'], currentGroups: [] },
  },
  {
    label: 'G_IT + G_Admin 동시 보유',
    hint: 'HR_Finance 격리 위반',
    form: { action: 'Transfer', samAccountName: 'it_daily', displayName: 'IT Daily Support', department: 'Admin', additionalGroups: ['G_IT'], currentGroups: ['G_IT'] },
  },
  {
    label: '보호 계정 퇴사 처리',
    hint: 'svc_backup Offboard',
    form: { action: 'Offboard', samAccountName: 'svc_backup', displayName: '', department: '', additionalGroups: [], currentGroups: [] },
  },
];

export async function render(view) {
  view.innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">AD 계정 · 공유 권한 · 감사</h1>
        <div class="page-sub"><code>corp.internal</code> 디렉터리, <code>onboard_user.ps1</code> 수명주기 프리뷰 → SoD 차단 → CORP-DC-01 실행, 7공유 ACL 점검, HR_Finance SACL 감사</div>
      </div>
      <div class="page-actions"><button class="btn" id="ad-refresh">디렉터리 새로고침</button></div>
    </div>

    <div class="grid g-main-side">
      <div class="card">
        <div class="card-head">
          <div><div class="card-title">디렉터리 <span class="card-api">GET /api/ad/directory</span></div>
          <div class="card-sub" id="dir-sub"></div></div>
        </div>
        <div id="dir">${loadingHtml()}</div>
      </div>
      <div class="card">
        <div class="card-head"><div class="card-title">도메인 기준선</div></div>
        <div id="dir-flags">${loadingHtml()}</div>
      </div>
    </div>

    <div class="grid g-2 mt-16">
      <div class="card">
        <div class="card-head">
          <div><div class="card-title">계정 수명주기 요청 <span class="card-api">POST /api/ad/lifecycle/plan</span></div>
          <div class="card-sub">프리뷰로 SoD 판정을 받은 뒤, 위반이 없을 때만 실행할 수 있습니다.</div></div>
        </div>
        <form id="lc-form" class="stack" autocomplete="off">
          <div class="form-grid">
            <div class="field"><label for="lc-action">작업</label><select id="lc-action"></select></div>
            <div class="field"><label for="lc-sam">계정명 (samAccountName)</label><input type="text" id="lc-sam" required maxlength="32" placeholder="예: sales02"></div>
            <div class="field"><label for="lc-display">표시 이름</label><input type="text" id="lc-display" placeholder="선택"></div>
            <div class="field"><label for="lc-dept">부서</label><select id="lc-dept"><option value="">(없음)</option></select></div>
            <div class="field"><label for="lc-domain">도메인</label><input type="text" id="lc-domain"></div>
            <div class="field"><label for="lc-extra">추가 그룹 직접 입력</label><input type="text" id="lc-extra" placeholder="쉼표로 구분 (예: Domain Admins)"></div>
          </div>
          <div class="field"><label>추가 그룹 (additionalGroups)</label><div id="lc-add-groups" class="row"></div></div>
          <div class="field"><label>현재 소속 그룹 (currentGroups · 전배/퇴사 시)</label><div id="lc-cur-groups" class="row"></div></div>
          <div class="field"><label>SoD 정책 시험 입력</label><div class="row" id="lc-presets"></div></div>
          <div class="row">
            <button type="submit" class="btn primary">프리뷰 (SoD 판정)</button>
            <button type="button" class="btn danger" id="lc-exec" disabled>CORP-DC-01에 실행</button>
            <span class="small muted" id="lc-hint">프리뷰 후 실행 버튼이 활성화됩니다.</span>
          </div>
        </form>
      </div>
      <div class="card">
        <div class="card-head"><div class="card-title">프리뷰 결과</div><span class="card-api" id="lc-status-api"></span></div>
        <div id="lc-result" class="small muted">왼쪽에서 요청을 입력하고 프리뷰를 누르세요.</div>
      </div>
    </div>

    <div class="card mt-16">
      <div class="card-head">
        <div><div class="card-title">7공유 ACL 점검 <span class="card-api">GET /api/fs/acl/check</span></div>
        <div class="card-sub" id="acl-sub">CORP-FS-01 SMB 공유 권한과 NTFS 권한을 기대값(expected_acl.json)과 비교합니다.</div></div>
        <button class="btn primary" id="acl-run">ACL 점검 실행</button>
      </div>
      <div id="acl"><div class="empty">점검 실행을 누르면 결과가 표시됩니다.</div></div>
    </div>

    <div class="grid g-2 mt-16">
      <div class="card">
        <div class="card-head"><div class="card-title">PC 실접근 RBAC 검증 <span class="card-api">acl.pcRbacVerification</span></div></div>
        <div id="rbac"><div class="empty">ACL 점검 실행 시 함께 표시됩니다.</div></div>
      </div>
      <div class="card">
        <div class="card-head">
          <div><div class="card-title">HR_Finance 보안 감사 이벤트 <span class="card-api">GET /api/fs/audit/hr-events</span></div>
          <div class="card-sub">4663 개체 접근 · 4670 권한 변경</div></div>
          <button class="btn sm" id="hr-run">새로고침</button>
        </div>
        <div id="hr">${loadingHtml()}</div>
      </div>
    </div>`;

  const ctx = { dir: null, plan: null, planKey: null, formReady: false };

  /* ---------- 디렉터리 ---------- */
  async function loadDirectory() {
    try {
      ctx.dir = await api.get('/api/ad/directory');
      paintDirectory();
      if (!ctx.formReady) setupForm();
    } catch (e) {
      $('#dir', view).innerHTML = errorHtml(e);
      $('#dir-flags', view).innerHTML = errorHtml(e);
      if (!ctx.formReady) setupForm();
    }
  }

  function paintDirectory() {
    const d = ctx.dir;
    const users = d.users || [];
    $('#dir-sub', view).textContent = `${d.domainName} · 사용자 ${users.length}명 · 보안 그룹 ${(d.groups || []).length}개`;
    $('#dir', view).innerHTML = `
      <div class="row">${(d.groups || []).map((g) => `<span class="chip">${esc(g)}</span>`).join('')}</div>
      <div class="table-wrap mt-12"><table>
        <thead><tr><th>계정</th><th>부서</th><th>그룹</th><th>상태</th><th></th></tr></thead>
        <tbody>${users.map((u) => `<tr>
          <td class="mono strong">${esc(u.samAccountName)}</td><td>${esc(u.department)}</td>
          <td>${(u.groups || []).map((g) => `<span class="chip">${esc(g)}</span>`).join('')}</td>
          <td>${u.enabled ? statusPill('사용', 'ok') : statusPill('비활성', 'off')}</td>
          <td class="nowrap"><button class="btn sm" data-user="${esc(u.samAccountName)}" data-act="Transfer">전배</button>
            <button class="btn sm" data-user="${esc(u.samAccountName)}" data-act="Offboard">퇴사</button></td></tr>`).join('')}</tbody>
      </table></div>`;
    $all('[data-user]', view).forEach((b) => b.addEventListener('click', () => {
      const u = users.find((x) => x.samAccountName === b.dataset.user);
      // 디렉터리 응답에 displayName이 있으면 그대로 채워, 전배 시 기존 표시 이름이 계정명으로 덮이지 않게 한다.
      fillForm({ action: b.dataset.act, samAccountName: u.samAccountName, displayName: u.displayName || '', department: '', additionalGroups: [], currentGroups: u.groups || [] });
      $('#lc-sam', view).scrollIntoView({ behavior: 'smooth', block: 'center' });
      toast('수명주기 입력 채움', `${u.samAccountName} · ${ACTION_LABEL[b.dataset.act]}`, 'info', 3000);
    }));
    const flag = (ok, t) => `<div class="row between" style="padding:6px 0;border-bottom:1px solid var(--line)"><span>${t}</span>${ok ? statusPill('정상', 'ok') : statusPill('확인 필요', 'crit')}</div>`;
    $('#dir-flags', view).innerHTML = `
      ${flag(d.sodItDailyNotDomainAdmin, 'SoD: it_daily ∉ Domain Admins')}
      ${flag(d.internalDnsResolved, '내부 DNS 해석 (corp.internal)')}
      ${flag(d.externalDnsResolved, '외부 DNS 포워딩')}
      <div class="row between" style="padding:6px 0;border-bottom:1px solid var(--line)"><span>기준 GPO</span><span class="mono small">${esc(d.baselineGpo)}</span></div>
      <div class="row between" style="padding:6px 0"><span>Pull 백업 서비스 계정</span><span class="mono small">${esc(d.serviceAccount)}</span></div>`;
  }

  /* ---------- 수명주기 폼 ---------- */
  function setupForm() {
    ctx.formReady = !!ctx.dir;
    const actions = schemaEnum('LifecyclePlanRequest', 'action');
    const actionSel = $('#lc-action', view);
    actionSel.innerHTML = (actions.length ? actions : Object.keys(ACTION_LABEL)).map((a) => `<option value="${esc(a)}">${esc(ACTION_LABEL[a] || a)}</option>`).join('');
    const groups = ctx.dir ? ctx.dir.groups || [] : [];
    const depts = groups.map((g) => g.replace(/^G_/, ''));
    $('#lc-dept', view).innerHTML = '<option value="">(없음)</option>' + depts.map((d) => `<option>${esc(d)}</option>`).join('');
    $('#lc-domain', view).value = (ctx.dir && ctx.dir.domainName) || schemaDefault('LifecyclePlanRequest', 'domainName') || '';
    const box = (id, name) => { $(id, view).innerHTML = groups.map((g) => `<label class="check"><input type="checkbox" name="${name}" value="${esc(g)}"> ${esc(g)}</label>`).join('') || '<span class="muted small">디렉터리 그룹을 불러오지 못했습니다.</span>'; };
    box('#lc-add-groups', 'add');
    box('#lc-cur-groups', 'cur');
    syncDisplayHint();
    $('#lc-presets', view).innerHTML = SOD_PRESETS.map((p, i) => `<button type="button" class="btn sm" data-preset="${i}" title="${esc(p.hint)}">${esc(p.label)}</button>`).join('');
    $all('[data-preset]', view).forEach((b) => b.addEventListener('click', () => {
      fillForm(SOD_PRESETS[Number(b.dataset.preset)].form);
      runPlan();
    }));
  }

  function fillForm(f) {
    $('#lc-action', view).value = f.action;
    $('#lc-sam', view).value = f.samAccountName || '';
    $('#lc-display', view).value = f.displayName || '';
    $('#lc-dept', view).value = f.department || '';
    const known = ctx.dir ? ctx.dir.groups || [] : [];
    $all('input[name="add"]', view).forEach((c) => { c.checked = (f.additionalGroups || []).includes(c.value); });
    $all('input[name="cur"]', view).forEach((c) => { c.checked = (f.currentGroups || []).includes(c.value); });
    $('#lc-extra', view).value = (f.additionalGroups || []).filter((g) => !known.includes(g)).join(', ');
    syncDisplayHint();
    invalidatePlan();
  }

  /* 전배(Transfer)는 onboard_user.ps1이 표시 이름을 항상 덮어쓰므로(비우면 계정명) 현재 표시 이름 입력을 요구한다. */
  function syncDisplayHint() {
    const transfer = $('#lc-action', view).value === 'Transfer';
    const input = $('#lc-display', view);
    input.placeholder = transfer ? '전배 시 필수 — 현재 표시 이름 유지' : '선택 (비우면 계정명)';
  }
  $('#lc-action', view).addEventListener('change', syncDisplayHint);

  function readForm() {
    const extra = $('#lc-extra', view).value.split(',').map((s) => s.trim()).filter(Boolean);
    return {
      action: $('#lc-action', view).value,
      samAccountName: $('#lc-sam', view).value.trim(),
      displayName: $('#lc-display', view).value.trim(),
      department: $('#lc-dept', view).value,
      additionalGroups: [...$all('input[name="add"]:checked', view).map((c) => c.value), ...extra],
      currentGroups: $all('input[name="cur"]:checked', view).map((c) => c.value),
      domainName: $('#lc-domain', view).value.trim() || 'corp.internal',
    };
  }

  function invalidatePlan() {
    ctx.plan = null;
    ctx.planKey = null;
    $('#lc-exec', view).disabled = true;
    $('#lc-hint', view).textContent = '입력이 바뀌었습니다. 다시 프리뷰하세요.';
  }
  $('#lc-form', view).addEventListener('input', invalidatePlan);
  $('#lc-form', view).addEventListener('change', invalidatePlan);

  async function runPlan() {
    const body = readForm();
    const out = $('#lc-result', view);
    if (!body.samAccountName) { out.innerHTML = '<div class="notice warn">계정명을 입력하세요.</div>'; return; }
    if (body.action === 'Transfer' && !body.displayName) {
      out.innerHTML = `<div class="notice warn"><strong>표시 이름을 입력하세요.</strong>
        <div class="mt-8">전배는 표시 이름을 함께 갱신하며, 비워 두면 계정명(<span class="mono">${esc(body.samAccountName)}</span>)으로 덮어씁니다. 현재 표시 이름을 그대로 입력하면 유지됩니다.</div></div>`;
      $('#lc-display', view).focus();
      return;
    }
    out.innerHTML = loadingHtml('SoD 정책 판정 중…');
    try {
      const plan = await api.post('/api/ad/lifecycle/plan', body);
      ctx.plan = plan;
      ctx.planKey = JSON.stringify(body);
      $('#lc-status-api', view).textContent = 'HTTP 200';
      paintPlan(plan);
      $('#lc-exec', view).disabled = !plan.compliant;
      $('#lc-hint', view).textContent = plan.compliant ? 'SoD 위반 없음 — 실행할 수 있습니다.' : 'SoD 위반 — 실행이 차단됩니다.';
    } catch (e) {
      ctx.plan = null;
      $('#lc-status-api', view).textContent = `HTTP ${e.status || '-'}`;
      $('#lc-exec', view).disabled = true;
      $('#lc-hint', view).textContent = e.status === 422 ? '정책 위반(422)으로 차단되었습니다.' : '프리뷰 실패';
      out.innerHTML = `<div class="notice crit"><strong>${e.status === 422 ? '422 정책 차단' : '요청 실패'}</strong><div class="mt-8">${esc(e.message)}</div></div>`;
    }
  }

  function paintPlan(p) {
    const out = $('#lc-result', view);
    out.innerHTML = `
      <div class="row between">
        <div class="row">${p.compliant ? statusPill('SoD 준수', 'ok') : statusPill('SoD 위반 — 실행 차단', 'crit')}
          <span class="strong">${esc(ACTION_LABEL[p.action] || p.action)}</span></div>
        <span class="mono small">${esc(p.userPrincipalName)}</span>
      </div>
      ${(p.violations || []).length ? `<div class="notice crit mt-12">${p.violations.map((v) => `<div>• ${esc(v)}</div>`).join('')}</div>` : ''}
      <dl class="kv mt-12">
        <dt>표시 이름</dt><dd>${esc(p.displayName)}</dd>
        <dt>부서 그룹</dt><dd>${esc(p.department || '-')} → <span class="mono">${esc(p.departmentGroup || '-')}</span></dd>
        <dt>계정 상태</dt><dd>${p.accountEnabled ? '사용' : '비활성화'}</dd>
        <dt>대상 OU</dt><dd class="mono small">${esc(p.targetOuDn)}</dd>
        <dt>그룹 추가</dt><dd>${(p.groupsToAdd || []).map((g) => `<span class="chip add">+ ${esc(g)}</span>`).join('') || '-'}</dd>
        <dt>그룹 회수</dt><dd>${(p.groupsToRemove || []).map((g) => `<span class="chip remove">${esc(g)}</span>`).join('') || '-'}</dd>
        <dt>최종 그룹</dt><dd>${(p.effectiveGroups || []).map((g) => `<span class="chip">${esc(g)}</span>`).join('') || '-'}</dd>
      </dl>
      <div class="table-wrap mt-12"><table>
        <thead><tr><th>허용 공유</th><th>공유 권한</th><th>NTFS</th></tr></thead>
        <tbody>${(p.allowedShares || []).map((s) => `<tr><td class="mono">${esc(s.shareName)}</td><td>${esc(s.shareAccess)}</td><td>${esc(s.ntfsRights)}</td></tr>`).join('') || '<tr><td colspan="3" class="empty">허용 공유 없음</td></tr>'}</tbody>
      </table></div>
      <div class="mt-8 small">거부 공유: ${(p.deniedShares || []).map((s) => `<span class="chip remove" style="text-decoration:none">${esc(s)}</span>`).join('') || '-'}</div>
      <div class="field mt-12"><label>실행 명령 미리보기</label><pre class="log">${esc(p.commandPreview)}</pre></div>`;
  }

  $('#lc-form', view).addEventListener('submit', (e) => { e.preventDefault(); runPlan(); });

  $('#lc-exec', view).addEventListener('click', async () => {
    const body = readForm();
    if (!ctx.plan || !ctx.plan.compliant || ctx.planKey !== JSON.stringify(body)) {
      toast('다시 프리뷰가 필요합니다', '프리뷰 이후 입력이 바뀌었습니다.', 'warn');
      invalidatePlan();
      return;
    }
    const ok = await confirmAction({
      title: 'AD 계정 수명주기 실행',
      target: `CORP-DC-01 · ${ctx.plan.userPrincipalName}`,
      method: 'POST',
      path: '/api/ad/lifecycle/execute',
      payload: body,
      impact: `${ACTION_LABEL[body.action]} — 그룹 추가 ${ctx.plan.groupsToAdd.length}건, 회수 ${ctx.plan.groupsToRemove.length}건, OU ${ctx.plan.targetOuDn}`,
      danger: true,
    });
    if (!ok) return;
    try {
      const job = await api.post('/api/ad/lifecycle/execute', body, { confirm: true });
      const t = trackJob(job);
      t.on((ev) => { if (ev.type === 'done') loadDirectory(); });
    } catch (e) {
      toast(e.status === 422 ? '422 정책 차단' : '실행 요청 실패', e.message, 'crit', 9000);
    }
  });

  /* ---------- ACL 점검 ---------- */
  async function runAcl() {
    const el = $('#acl', view);
    const btn = $('#acl-run', view);
    btn.disabled = true;
    el.innerHTML = loadingHtml('CORP-FS-01 공유·NTFS 권한 점검 중…');
    try {
      const d = await api.get('/api/fs/acl/check');
      $('#acl-sub', view).innerHTML = `전체 불일치 <strong class="${d.mismatchCount === 0 ? 'ok' : 'crit'}">${esc(d.mismatchCount)}건</strong> · 공유 ${(d.shares || []).length}개 · 점검 ${esc(fmtTime(new Date().toISOString()))}`;
      el.innerHTML = `<div class="table-wrap"><table>
        <thead><tr><th>공유</th><th>경로</th><th>상속</th><th>SMB 공유 권한</th><th>NTFS 권한 (명시 ACE)</th><th>불일치</th></tr></thead>
        <tbody>${(d.shares || []).map((s) => `<tr>
          <td class="mono strong">${esc(s.ShareName)}</td>
          <td class="mono small">${esc(s.ActualPath || s.Path)}${s.ExpectedPath && s.ExpectedPath !== s.ActualPath ? `<div class="crit">기대 ${esc(s.ExpectedPath)}</div>` : ''}</td>
          <td>${s.InheritanceEnabled ? statusPill('활성', 'warn') : statusPill('해제', 'ok')}</td>
          <td class="small">${(s.SharePermissions || []).map((p) => `<div><span class="mono">${esc(p.AccountName)}</span> · ${esc(p.AccessControlType)} ${esc(p.AccessRight)}</div>`).join('')}</td>
          <td class="small">${(s.NtfsPermissions || []).filter((p) => !p.IsInherited).map((p) => `<div><span class="mono">${esc(p.IdentityReference)}</span> · ${esc(p.FileSystemRights)}</div>`).join('')}</td>
          <td>${Number(s.MismatchCount) === 0 ? statusPill('0', 'ok') : `${statusPill(s.MismatchCount, 'crit')}<div class="small mt-8">${(s.Mismatches || []).map((m) => `<div>${esc(typeof m === 'string' ? m : JSON.stringify(m))}</div>`).join('')}</div>`}</td>
        </tr>`).join('')}</tbody></table></div>`;
      paintRbac(d.pcRbacVerification || {});
    } catch (e) {
      el.innerHTML = errorHtml(e);
    } finally {
      btn.disabled = false;
    }
  }

  function paintRbac(r) {
    const tests = r.rbacTests || [];
    $('#rbac', view).innerHTML = `
      <div class="small muted">${esc(r.host || '')} · ${esc(r.domain || '')} · GPO ${esc(r.gpoBaselineVersion || '')} ${r.gpoInGpresult ? '(gpresult 확인)' : ''} · ${esc(fmtTime(r.timestamp))}</div>
      <div class="table-wrap mt-8"><table>
        <thead><tr><th>사용자</th><th>공유</th><th>기대</th><th>실측</th><th>결과</th></tr></thead>
        <tbody>${tests.map((t) => `<tr><td class="mono small">${esc(t.user)}</td><td class="mono small">${esc(t.share)}</td>
          <td>${statusPill(t.expected, t.expected === 'ALLOW' ? 'ok' : 'off')}</td><td>${statusPill(t.actual, t.actual === 'ALLOW' ? 'ok' : 'off')}</td>
          <td>${t.pass ? statusPill('PASS', 'ok') : statusPill('FAIL', 'crit')}</td></tr>`).join('') || '<tr><td colspan="5" class="empty">검증 결과 없음</td></tr>'}</tbody>
      </table></div>`;
  }
  $('#acl-run', view).addEventListener('click', runAcl);

  /* ---------- HR 감사 ---------- */
  async function loadHr() {
    const el = $('#hr', view);
    el.innerHTML = loadingHtml();
    try {
      const d = await api.get('/api/fs/audit/hr-events');
      const ev = d.events || [];
      el.innerHTML = `<div class="small muted">이벤트 ${esc(d.count)}건 · 4663 ${ev.filter((e) => e.eventId === 4663).length} · 4670 ${ev.filter((e) => e.eventId === 4670).length}</div>
        <div class="table-wrap mt-8"><table>
          <thead><tr><th>시각</th><th>ID</th><th>주체</th><th>개체</th></tr></thead>
          <tbody>${ev.map((e) => `<tr><td class="mono small nowrap">${esc(fmtTime(e.timeCreated))}</td>
            <td>${statusPill(e.eventId, e.eventId === 4670 ? 'warn' : 'info')}</td>
            <td class="mono small">${esc(e.subjectUser)}</td><td class="mono small break">${esc(e.objectName)}</td></tr>`).join('') || '<tr><td colspan="4" class="empty">이벤트 없음</td></tr>'}</tbody>
        </table></div>`;
    } catch (e) { el.innerHTML = errorHtml(e); }
  }
  $('#hr-run', view).addEventListener('click', loadHr);
  $('#ad-refresh', view).addEventListener('click', loadDirectory);

  loadDirectory();
  loadHr();
}

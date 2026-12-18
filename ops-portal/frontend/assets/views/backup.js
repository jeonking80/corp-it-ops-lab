// 메뉴 4 — 격리 Pull 백업 관리 (비도메인 CORP-BK-01)
// API: GET /api/backup/status, POST /api/backup/disk-check/run, POST /api/backup/files/run, POST /api/backup/sql/run
//      (+ GET /api/noc/overview 로 CORP-BK-01 VM 상태 표시)
import {
  $, esc, api, confirmAction, trackJob, toast, loadingHtml, errorHtml, statusPill, fmtTime, fmtBytes, schemaEnum,
} from '../core.js';
import { vmStateKind } from './noc.js';

function diskKind(d, warn, crit) {
  if (d.error || String(d.status).toUpperCase() === 'ERROR') return 'crit';
  if (d.usedPercent >= crit) return 'crit';
  if (d.usedPercent >= warn) return 'warn';
  return 'ok';
}

export async function render(view) {
  const tiers = schemaEnum('BackupRunRequest', 'tier');
  const tierOpts = (tiers.length ? tiers : ['Daily', 'Weekly']).map((t) => `<option>${esc(t)}</option>`).join('');
  view.innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">격리 Pull 백업 관리</h1>
        <div class="page-sub">도메인 비가입 <code>CORP-BK-01</code>이 <code>CORP\\svc_backup</code> 최소 권한으로 WinRM·SMB를 당겨오는(Pull) 구조 — SRV → MGMT 방향은 방화벽으로 차단</div>
      </div>
      <div class="page-actions"><button class="btn" id="bk-refresh">상태 새로고침</button></div>
    </div>

    <div class="grid g-4" id="bk-kpi">${loadingHtml()}</div>

    <div class="card mt-16">
      <div class="card-head">
        <div class="card-title">실시간 실행</div>
        <div class="small muted">비동기 작업은 하단 작업 콘솔에 SSE로 스트리밍됩니다.</div>
      </div>
      <div class="grid g-3">
        <div class="cause-card">
          <div class="code">POST /api/backup/disk-check/run</div><h4>Pull 디스크 점검</h4>
          <p>disk_check_pull.ps1 — Windows 4대(.NET DriveInfo) + Linux 1대(SSH df) 볼륨 사용률을 80/90% 임계치로 판정합니다. 읽기 전용 작업입니다.</p>
          <button class="btn primary sm" id="run-disk">점검 실행</button>
        </div>
        <div class="cause-card">
          <div class="code">POST /api/backup/files/run</div><h4>파일 + ACL Pull 백업</h4>
          <p>backup_pull.ps1 — 7개 공유 robocopy /MIR 스냅샷 + WinRM icacls /save, 완료 마커 기준 보존 회전.</p>
          <div class="row"><select id="tier-files" aria-label="파일 백업 티어">${tierOpts}</select><button class="btn danger sm" id="run-files">백업 실행</button></div>
        </div>
        <div class="cause-card">
          <div class="code">POST /api/backup/sql/run</div><h4>SQL QC_Trace_Lab Pull 백업</h4>
          <p>backup_mssql.ps1 -Mode Pull — 원격 BACKUP + VERIFYONLY, SMB 인출, SHA-256 대조 후 원격 스테이징 정리.</p>
          <div class="row"><select id="tier-sql" aria-label="SQL 백업 티어">${tierOpts}</select><button class="btn danger sm" id="run-sql">백업 실행</button></div>
        </div>
      </div>
    </div>

    <div class="card mt-16">
      <div class="card-head">
        <div><div class="card-title">5대 서버 볼륨 사용률 <span class="card-api">status.disks</span></div>
        <div class="card-sub" id="disk-sub"></div></div>
      </div>
      <div class="grid g-3" id="disks">${loadingHtml()}</div>
    </div>

    <div class="grid g-main-side mt-16">
      <div class="card">
        <div class="card-head">
          <div><div class="card-title">7공유 파일 + icacls 스냅샷 <span class="card-api">status.fileBackup</span></div>
          <div class="card-sub" id="file-sub"></div></div>
        </div>
        <div id="files">${loadingHtml()}</div>
      </div>
      <div class="card">
        <div class="card-head"><div class="card-title">SQL Pull 백업 <span class="card-api">status.sqlBackup</span></div></div>
        <div id="sql">${loadingHtml()}</div>
      </div>
    </div>

    <div class="card mt-16">
      <div class="card-head"><div class="card-title">Windows 예약 작업 <span class="card-api">status.scheduledTasks</span></div></div>
      <div id="tasks">${loadingHtml()}</div>
    </div>`;

  const ctx = { status: null, bk: null };

  async function loadAll() {
    const [st, ov] = await Promise.allSettled([api.get('/api/backup/status'), api.get('/api/noc/overview')]);
    if (ov.status === 'fulfilled') ctx.bk = (ov.value.vms || []).find((v) => v.name === 'CORP-BK-01') || null;
    if (st.status === 'fulfilled') {
      ctx.status = st.value;
      paintKpi();
      paintDisks(ctx.status.disks);
      paintFiles();
      paintSql();
      paintTasks();
    } else {
      ['#disks', '#files', '#sql', '#tasks'].forEach((id) => { $(id, view).innerHTML = errorHtml(st.reason); });
      $('#bk-kpi', view).innerHTML = `<div class="span-2">${errorHtml(st.reason)}</div>`;
    }
  }

  function paintKpi() {
    const s = ctx.status;
    const disks = (s.disks && s.disks.results) || [];
    const okDisks = disks.filter((d) => diskKind(d, s.disks.warnPercent, s.disks.critPercent) === 'ok').length;
    const fb = s.fileBackup || {};
    const shares = fb.shareResults || [];
    const okShares = shares.filter((x) => String(x.status).toUpperCase() === 'OK').length;
    const sq = s.sqlBackup || {};
    const det = sq.detail || {};
    const bk = ctx.bk;
    $('#bk-kpi', view).innerHTML = `
      <div class="card kpi"><span class="kpi-label">CORP-BK-01 (백업 서버)</span>
        <span class="kpi-value" style="font-size:16px">${bk ? statusPill(bk.state, vmStateKind(bk.state)) : '-'}</span>
        <span class="kpi-foot">${bk ? `${esc(bk.domainJoined)} · ${esc(bk.vlan)} · <span class="mono">${esc(bk.ip)}</span>` : 'overview 응답 없음'}</span></div>
      <div class="card kpi"><span class="kpi-label">볼륨 정상</span>
        <span class="kpi-value ${okDisks === disks.length ? 'ok' : 'warn'}">${okDisks}/${disks.length}</span>
        <span class="kpi-foot">수집 ${esc(s.disks ? s.disks.collector : '-')} · 경고 ${esc(s.disks ? s.disks.warnPercent : '-')}% / 위험 ${esc(s.disks ? s.disks.critPercent : '-')}%</span></div>
      <div class="card kpi"><span class="kpi-label">파일·ACL 백업</span>
        <span class="kpi-value ${okShares === shares.length && shares.length ? 'ok' : 'warn'}">${okShares}/${shares.length}</span>
        <span class="kpi-foot">${esc(fb.overallStatus || '-')} · ${esc(fb.tier || '')} · 보존 ${esc(fb.keptCount ?? '-')}개</span></div>
      <div class="card kpi"><span class="kpi-label">SQL 백업 (${esc(det.databaseName || '-')})</span>
        <span class="kpi-value ${sq.status === 'SUCCESS' ? 'ok' : 'warn'}" style="font-size:20px">${esc(sq.status || '-')}</span>
        <span class="kpi-foot">VERIFYONLY ${det.verified ? '통과' : '-'} · 원격 정리 ${det.remoteStagingCleaned ? '완료' : '-'}</span></div>`;
  }

  function paintDisks(disks) {
    if (!disks) { $('#disks', view).innerHTML = '<div class="empty">디스크 데이터 없음</div>'; return; }
    const warn = Number(disks.warnPercent);
    const crit = Number(disks.critPercent);
    const results = disks.results || [];
    $('#disk-sub', view).textContent = `수집기 ${disks.collector} · ${fmtTime(disks.timestamp)} · 볼륨 ${results.length}개 · 경고 ${warn}% / 위험 ${crit}%`;
    const hosts = [...new Set(results.map((d) => d.host))];
    $('#disks', view).innerHTML = hosts.map((h) => {
      const vols = results.filter((d) => d.host === h);
      return `<div class="disk-host">
        <div class="disk-host-head"><span class="strong mono">${esc(h)}</span><span class="mono tiny muted">${esc(vols[0].address)}</span></div>
        ${vols.map((d) => {
          const k = diskKind(d, warn, crit);
          return `<div class="disk-row" title="${esc(d.error || '')}">
            <span class="mono">${esc(d.volume)}</span>
            <div class="bar"><div class="bar-fill ${k === 'ok' ? '' : k}" style="width:${Math.min(100, Number(d.usedPercent) || 0)}%"></div>
              <div class="bar-mark" style="left:${warn}%"></div><div class="bar-mark crit" style="left:${crit}%"></div></div>
            <span class="small nowrap">${esc(d.usedPercent)}% · 여유 ${esc(d.freeGB)}/${esc(d.sizeGB)}GB</span>
          </div>`;
        }).join('')}</div>`;
    }).join('') || '<div class="empty">볼륨 결과 없음</div>';
  }

  function paintFiles() {
    const fb = ctx.status.fileBackup || {};
    $('#file-sub', view).innerHTML = `원본 <span class="mono">${esc(fb.sourceHost)}</span> → <span class="mono">${esc(fb.backupHost)}</span> · ${esc(fmtTime(fb.timestamp))} · 스냅샷 <span class="mono">${esc(fb.snapshotDir)}</span>`;
    $('#files', view).innerHTML = `
      <div class="table-wrap"><table>
        <thead><tr><th>공유</th><th class="num">robocopy</th><th>ACL 스냅샷 (icacls /save)</th><th>상태</th></tr></thead>
        <tbody>${(fb.shareResults || []).map((s) => `<tr>
          <td class="mono strong">${esc(s.shareName)}</td>
          <td class="num mono" title="robocopy 0~7 = 성공">${esc(s.robocopyExitCode)}</td>
          <td class="mono small break">${esc(s.aclSnapshotPath)}</td>
          <td>${statusPill(s.status, String(s.status).toUpperCase() === 'OK' ? 'ok' : 'crit')}${s.error ? `<div class="small crit">${esc(s.error)}</div>` : ''}</td>
        </tr>`).join('')}</tbody>
      </table></div>
      <div class="small muted mt-8">보존 ${esc(fb.keptCount ?? '-')}개 · 정리 ${(fb.prunedPaths || []).length}개 ${(fb.prunedPaths || []).map((p) => `<span class="chip">${esc(p)}</span>`).join('')}</div>`;
  }

  function paintSql() {
    const sq = ctx.status.sqlBackup || {};
    const d = sq.detail || {};
    $('#sql', view).innerHTML = `
      <div class="row">${statusPill(sq.status || '-', sq.status === 'SUCCESS' ? 'ok' : 'warn')}<span class="small muted">${esc(sq.mode || '')} · ${esc(sq.hostName || '')} · ${esc(fmtTime(sq.timestamp))}</span></div>
      <dl class="kv mt-12">
        <dt>데이터베이스</dt><dd class="mono">${esc(d.databaseName)}</dd>
        <dt>백업 파일</dt><dd class="mono small">${esc(d.bakFileName)}</dd>
        <dt>보관 경로</dt><dd class="mono small">${esc(d.localBakPath)}</dd>
        <dt>크기</dt><dd>${esc(fmtBytes(d.sizeBytes))}</dd>
        <dt>SHA-256</dt><dd class="mono tiny break">${esc(d.sha256)}</dd>
        <dt>VERIFYONLY</dt><dd>${d.verified ? statusPill('통과', 'ok') : statusPill('미확인', 'warn')}</dd>
        <dt>원격 정리</dt><dd>${d.remoteStagingCleaned ? statusPill('스테이징 .bak 삭제 완료', 'ok') : statusPill('남아 있음', 'warn')}</dd>
        <dt>보존</dt><dd>${esc(d.keptCount ?? '-')}개 유지 · 정리 ${(d.prunedFiles || []).length}개</dd>
      </dl>`;
  }

  function paintTasks() {
    const t = ctx.status.scheduledTasks || [];
    $('#tasks', view).innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>작업 이름</th><th>주기</th><th>명령</th><th>실행 계정</th><th>상태</th></tr></thead>
      <tbody>${t.map((x) => `<tr><td class="mono strong">${esc(x.name)}</td><td>${esc(x.schedule)}</td>
        <td class="mono small">${esc(x.command)}</td><td class="mono small">${esc(x.account)}</td>
        <td>${statusPill(x.state, /ready|running/i.test(x.state) ? 'ok' : 'warn')}</td></tr>`).join('') || '<tr><td colspan="5" class="empty">예약 작업 없음</td></tr>'}</tbody>
    </table></div>`;
  }

  async function runJob(btn, path, body, confirmOpts) {
    if (confirmOpts) {
      const ok = await confirmAction(confirmOpts);
      if (!ok) return;
    }
    btn.disabled = true;
    try {
      const job = await api.post(path, body, { confirm: !!confirmOpts });
      const t = trackJob(job);
      t.on((ev) => {
        if (ev.type === 'log') return;
        btn.disabled = false;
        if (ev.type === 'done') {
          const res = ev.payload.result || {};
          if (path.includes('disk-check') && res.data && res.data.results) paintDisks(res.data);
          loadAll();
        }
      });
    } catch (e) {
      btn.disabled = false;
      toast('실행 요청 실패', e.message, 'crit', 9000);
    }
  }

  $('#run-disk', view).addEventListener('click', (e) => runJob(e.currentTarget, '/api/backup/disk-check/run', undefined, null));
  $('#run-files', view).addEventListener('click', (e) => {
    const tier = $('#tier-files', view).value;
    runJob(e.currentTarget, '/api/backup/files/run', { tier }, {
      title: '파일 + ACL Pull 백업 실행', target: 'CORP-BK-01 ← CORP-FS-01 (7개 공유)', method: 'POST',
      path: '/api/backup/files/run', payload: { tier },
      impact: `${tier} 스냅샷을 새로 만들고 보존 정책에 따라 오래된 완료 스냅샷을 정리합니다.`, danger: true,
    });
  });
  $('#run-sql', view).addEventListener('click', (e) => {
    const tier = $('#tier-sql', view).value;
    runJob(e.currentTarget, '/api/backup/sql/run', { tier }, {
      title: 'SQL Pull 백업 실행', target: 'CORP-BK-01 ← CORP-DB-01 (QC_Trace_Lab)', method: 'POST',
      path: '/api/backup/sql/run', payload: { tier },
      impact: 'CORP-DB-01에서 BACKUP DATABASE + VERIFYONLY를 실행하고 .bak을 인출·검증한 뒤 원격 스테이징을 정리합니다.', danger: true,
    });
  });
  $('#bk-refresh', view).addEventListener('click', loadAll);

  loadAll();
}

// 메뉴 1 — 통합 관제 대시보드
// API: GET /api/noc/overview, /api/noc/topology, /api/noc/firewall/matrix, /api/noc/firewall/live-blocks,
//      /api/noc/wireguard, /api/noc/kuma/alerts, POST /api/noc/vms/{vm_name}/power
import {
  $, $all, esc, api, confirmAction, toast, loadingHtml, errorHtml, statusPill, fmtTime,
  KUMA_URL, OPNSENSE_URL,
} from '../core.js';

const VLAN_COLORS = {
  10: '#a78bfa', 20: '#38bdf8', 25: '#22d3ee', 30: '#34d399',
  40: '#fb923c', 50: '#facc15', 60: '#f472b6', 99: '#818cf8',
};

export function vmStateKind(stateText) {
  const s = String(stateText || '');
  if (/^running/i.test(s)) return 'ok';
  if (/^(off|stopped)/i.test(s)) return 'off';
  if (/saved|paused|starting|stopping|replaysimulated/i.test(s)) return 'warn';
  if (/missing|error|fail/i.test(s)) return 'crit';
  return 'info';
}

function isRunning(stateText) { return /^running/i.test(String(stateText || '')); }

function fmtUptime(sec) {
  if (sec === null || sec === undefined) return '-';
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return h ? `${h}시간 ${m}분` : `${m}분`;
}

/* OPNsense filterlog(CSV) 한 줄 파싱 — IPv4 기준 필드 위치 */
export function parseFilterlog(line) {
  const m = String(line).match(/^<\d+>\d+\s+(\S+)\s+(\S+)\s+filterlog.*?\]\s+(.*)$/);
  if (!m) return { raw: line };
  const f = m[3].split(',');
  const out = {
    time: m[1], host: m[2], rule: f[0], iface: f[4], reason: f[5], action: f[6], dir: f[7], ipver: f[8], raw: line,
  };
  if (f[8] === '4') {
    out.proto = f[16];
    out.src = f[18];
    out.dst = f[19];
    if (out.proto === 'tcp' || out.proto === 'udp') { out.sport = f[20]; out.dport = f[21]; }
  }
  return out;
}

function vlanOfIface(iface, vlans) {
  const m = String(iface || '').match(/vlan\d*\.(\d+)/);
  if (!m) return iface || '-';
  const v = vlans.find((x) => String(x.id) === m[1]);
  return v ? `${v.name} (VLAN ${v.id})` : `VLAN ${m[1]}`;
}

function subnetPrefix(subnet) {
  const m = String(subnet || '').match(/^(\d+\.\d+\.\d+)\.0\/24/);
  return m ? `${m[1]}.` : null;
}

export async function render(view) {
  view.innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">통합 관제 대시보드</h1>
        <div class="page-sub">Hyper-V 8 VM 상태·전원 제어, 8-VLAN 토폴로지와 구역별 보안 통제, 방화벽 매트릭스, 모니터링·VPN 상태</div>
      </div>
      <div class="page-actions">
        <label class="check"><input type="checkbox" id="noc-auto" checked> 30초 자동 새로고침</label>
        <button class="btn" id="noc-refresh">전체 새로고침</button>
      </div>
    </div>
    <div class="grid g-4" id="noc-kpi">${loadingHtml()}</div>

    <div class="card mt-16">
      <div class="card-head">
        <div><div class="card-title">Hyper-V VM 8대 <span class="card-api">GET /api/noc/overview</span></div>
        <div class="card-sub" id="vm-sub"></div></div>
        <div class="row"><span class="small muted">전원 제어는 확인 모달 후 <code>POST /api/noc/vms/{vm}/power</code></span></div>
      </div>
      <div id="vm-table">${loadingHtml()}</div>
    </div>

    <div class="grid g-main-side mt-16">
      <div class="card">
        <div class="card-head">
          <div><div class="card-title">8-VLAN 토폴로지 <span class="card-api">GET /api/noc/topology</span></div>
          <div class="card-sub">VLAN을 누르면 해당 구역의 방화벽 매트릭스 출발·도착 규칙을 보여줍니다.</div></div>
        </div>
        <div id="topo">${loadingHtml()}</div>
      </div>
      <div class="card">
        <div class="card-head"><div class="card-title">선택 구역 방화벽 흐름</div></div>
        <div id="topo-detail" class="small muted">VLAN을 선택하세요.</div>
      </div>
    </div>

    <div class="card mt-16">
      <div class="card-head"><div class="card-title">핵심 업무 구역별 보안 통제</div><span class="card-api">topology.portfolios</span></div>
      <div class="grid g-4" id="portfolios">${loadingHtml()}</div>
    </div>

    <div class="grid g-2 mt-16">
      <div class="card">
        <div class="card-head">
          <div><div class="card-title">Uptime Kuma 모니터 <span class="card-api">overview.kumaMonitors</span></div>
          <div class="card-sub" id="kuma-sub"></div></div>
          <a class="btn sm" href="${esc(KUMA_URL)}" target="_blank" rel="noopener noreferrer">Kuma 열기 ↗</a>
        </div>
        <div id="kuma">${loadingHtml()}</div>
      </div>
      <div class="card">
        <div class="card-head">
          <div class="card-title">Webhook 경보 수신 <span class="card-api">GET /api/noc/kuma/alerts</span></div>
          <button class="btn sm" data-reload="alerts">새로고침</button>
        </div>
        <div id="alerts">${loadingHtml()}</div>
      </div>
    </div>

    <div class="grid g-main-side mt-16">
      <div class="card">
        <div class="card-head">
          <div><div class="card-title">OPNsense Live View 차단 로그 <span class="card-api">GET /api/noc/firewall/live-blocks</span></div>
          <div class="card-sub" id="blocks-sub"></div></div>
          <div class="row">
            <a class="btn sm" href="${esc(OPNSENSE_URL)}" target="_blank" rel="noopener noreferrer">OPNsense 열기 ↗</a>
            <button class="btn sm" data-reload="blocks">새로고침</button>
          </div>
        </div>
        <div id="blocks">${loadingHtml()}</div>
      </div>
      <div class="card">
        <div class="card-head">
          <div class="card-title">WireGuard (wg0) <span class="card-api">GET /api/noc/wireguard</span></div>
          <button class="btn sm" data-reload="wg">새로고침</button>
        </div>
        <div id="wg">${loadingHtml()}</div>
      </div>
    </div>

    <div class="card mt-16">
      <div class="card-head">
        <div><div class="card-title">방화벽 테스트 매트릭스 <span class="card-api">GET /api/noc/firewall/matrix</span></div>
        <div class="card-sub" id="fw-sub"></div></div>
        <div class="row">
          <select id="fw-src" aria-label="출발 VLAN"><option value="">출발 VLAN 전체</option></select>
          <select id="fw-exp" aria-label="기대 결과"><option value="">기대값 전체</option><option>ALLOW</option><option>DENY</option></select>
          <select id="fw-stage" aria-label="단계"><option value="">단계 전체</option></select>
          <select id="fw-status" aria-label="판정"><option value="">판정 전체</option></select>
          <input type="search" id="fw-q" placeholder="케이스·목적지·포트 검색">
        </div>
      </div>
      <div id="fw">${loadingHtml()}</div>
    </div>
  `;

  const ctx = { overview: null, topology: null, matrix: null, selectedVlan: null, timer: null };

  /* ---------- 개요 + VM ---------- */
  async function loadOverview() {
    try {
      ctx.overview = await api.get('/api/noc/overview');
      paintKpi();
      paintVms();
      paintKuma();
    } catch (e) {
      $('#noc-kpi', view).innerHTML = `<div class="span-2">${errorHtml(e)}</div>`;
      $('#vm-table', view).innerHTML = errorHtml(e);
      $('#kuma', view).innerHTML = errorHtml(e);
    }
  }

  function paintKpi() {
    const o = ctx.overview;
    const m = o.summaryMetrics || {};
    const running = (o.vms || []).filter((v) => isRunning(v.state)).length;
    const dr = m.drRtoSummary || {};
    const sql = o.sqlHealth || {};
    const fwOk = /^(\d+)\/\1$/.test(String(m.firewallPass || ''));
    const kumaOk = /^(\d+)\/\1$/.test(String(m.kumaOnline || ''));
    $('#noc-kpi', view).innerHTML = `
      <div class="card kpi"><span class="kpi-label">방화벽 매트릭스 통과</span>
        <span class="kpi-value ${fwOk ? 'ok' : 'warn'}">${esc(m.firewallPass ?? '-')}</span>
        <span class="kpi-foot">VM 가동 ${running}/${(o.vms || []).length}대 · 기준 ${esc(fmtTime(o.timestamp))}</span></div>
      <div class="card kpi"><span class="kpi-label">7공유 ACL 불일치</span>
        <span class="kpi-value ${Number(m.shareAclMismatches) === 0 ? 'ok' : 'crit'}">${esc(m.shareAclMismatches ?? '-')}건</span>
        <span class="kpi-foot">check_share_acl.ps1 기준</span></div>
      <div class="card kpi"><span class="kpi-label">Uptime Kuma 온라인</span>
        <span class="kpi-value ${kumaOk ? 'ok' : 'warn'}">${esc(m.kumaOnline ?? '-')}</span>
        <span class="kpi-foot break">${esc(o.kumaContainerStatus || '')}</span></div>
      <div class="card kpi"><span class="kpi-label">DR 실측 RTO</span>
        <span class="kpi-value" style="font-size:16px;line-height:1.35">${Object.entries(dr).map(([k, v]) => `${esc(k)} <span class="ok">${esc(v)}</span>`).join(' · ') || '-'}</span>
        <span class="kpi-foot">SQL ${esc(sql.database || '')} · ${esc(sql.serviceStatus || '')}${sql.inspectionLotsCount !== undefined ? ` · 검사 LOT ${esc(sql.inspectionLotsCount)}행` : ''}</span></div>`;
  }

  function paintVms() {
    const vms = ctx.overview.vms || [];
    const running = vms.filter((v) => isRunning(v.state)).length;
    $('#vm-sub', view).textContent = `가동 ${running}대 / 전체 ${vms.length}대 · 응답 시각 ${fmtTime(ctx.overview.timestamp)}`;
    if (!vms.length) { $('#vm-table', view).innerHTML = '<div class="empty">VM 정보가 없습니다.</div>'; return; }
    $('#vm-table', view).innerHTML = `
      <div class="table-wrap"><table>
        <thead><tr><th>VM</th><th>상태</th><th>VLAN · IP</th><th class="num">vCPU / RAM</th><th>도메인</th><th>가동 시간</th><th>체크포인트</th><th>전원 제어</th></tr></thead>
        <tbody>${vms.map((v) => `
          <tr>
            <td><div class="vm-name">${esc(v.name)}</div><div class="vm-role">${esc(v.role)}</div></td>
            <td>${statusPill(v.state, vmStateKind(v.state))}</td>
            <td><div>${esc(v.vlan)}</div><div class="mono small muted">${esc(v.ip)}</div></td>
            <td class="num">${esc(v.vcpu)} / ${esc(v.ramGb)}GB</td>
            <td class="small">${esc(v.domainJoined)}</td>
            <td class="small">${esc(fmtUptime(v.uptimeSec))}</td>
            <td class="mono small muted">${esc(v.checkpoint || '-')}</td>
            <td class="nowrap">
              <button class="btn sm ok" data-power="start" data-vm="${esc(v.name)}" ${isRunning(v.state) ? 'disabled' : ''}>Start</button>
              <button class="btn sm danger" data-power="stop" data-vm="${esc(v.name)}" ${isRunning(v.state) || !/^off/i.test(v.state) ? '' : 'disabled'}>Stop</button>
            </td>
          </tr>`).join('')}</tbody>
      </table></div>`;
    $all('[data-power]', view).forEach((b) => b.addEventListener('click', () => powerVm(b.dataset.vm, b.dataset.power)));
  }

  async function powerVm(vmName, action) {
    const ok = await confirmAction({
      title: `VM 전원 ${action === 'start' ? '시작' : '중지'}`,
      target: vmName,
      method: 'POST',
      path: `/api/noc/vms/${vmName}/power`,
      payload: { action },
      impact: action === 'start'
        ? 'Hyper-V Start-VM을 실행합니다. 의존 서비스(AD/DNS 등) 기동 순서를 확인하세요.'
        : 'Hyper-V Stop-VM을 실행합니다. 해당 VM의 서비스(공유·DB·방화벽 등)가 중단됩니다.',
      danger: action === 'stop',
    });
    if (!ok) return;
    try {
      const res = await api.post(`/api/noc/vms/${encodeURIComponent(vmName)}/power`, { action }, { confirm: true });
      toast(`${vmName} ${action}`, `상태: ${res.state || JSON.stringify(res)}`, 'ok', 8000);
      await loadOverview();
    } catch (e) {
      toast(`${vmName} 전원 제어 실패`, e.message, 'crit', 9000);
    }
  }

  function paintKuma() {
    const mons = ctx.overview.kumaMonitors || [];
    const up = mons.filter((x) => String(x.status).toUpperCase() === 'UP').length;
    $('#kuma-sub', view).textContent = `UP ${up}/${mons.length} · 컨테이너: ${ctx.overview.kumaContainerStatus || '-'}`;
    $('#kuma', view).innerHTML = mons.length ? `
      <div class="table-wrap"><table>
        <thead><tr><th>#</th><th>모니터</th><th>유형</th><th>대상</th><th class="num">주기</th><th>상태</th></tr></thead>
        <tbody>${mons.map((x) => `<tr>
          <td class="mono">${esc(x.id)}</td><td class="strong">${esc(x.name)}</td><td class="small">${esc(x.type)}</td>
          <td class="mono small">${esc(x.target)}</td><td class="num">${esc(x.intervalSec)}s</td>
          <td>${statusPill(x.status, String(x.status).toUpperCase() === 'UP' ? 'ok' : 'crit')}</td></tr>`).join('')}</tbody>
      </table></div>` : '<div class="empty">모니터 정보 없음</div>';
  }

  /* ---------- 토폴로지 + 매트릭스 ---------- */
  async function loadTopologyAndMatrix() {
    const [topo, matrix] = await Promise.allSettled([api.get('/api/noc/topology'), api.get('/api/noc/firewall/matrix')]);
    if (topo.status === 'fulfilled') { ctx.topology = topo.value; paintTopology(); paintPortfolios(); } else {
      $('#topo', view).innerHTML = errorHtml(topo.reason);
      $('#portfolios', view).innerHTML = `<div class="span-2">${errorHtml(topo.reason)}</div>`;
    }
    if (matrix.status === 'fulfilled') { ctx.matrix = matrix.value; setupMatrixFilters(); paintMatrix(); } else {
      $('#fw', view).innerHTML = errorHtml(matrix.reason);
    }
    if (ctx.selectedVlan) paintTopoDetail();
  }

  function portfoliosForVlan(vlan) {
    return (ctx.topology.portfolios || []).filter((p) => new RegExp(`\\b${vlan.name}\\b|VLAN ${vlan.id}\\b`).test(p.zone || ''));
  }

  function paintTopology() {
    const t = ctx.topology;
    const fw = (t.vms || []).find((v) => v.name === 'CORP-FW-01');
    $('#topo', view).innerHTML = `
      <div class="topo">
        <div class="topo-core">
          <div class="fw"><div class="fw-icon">FW</div>
            <div><div class="strong">${esc(fw ? fw.name : 'CORP-FW-01')}</div>
            <div class="small muted">${esc(fw ? fw.role : '')}</div></div></div>
          <div class="small mono muted">${esc(fw ? fw.vlan : '')}</div>
          ${fw ? statusPill(fw.state, vmStateKind(fw.state)) : ''}
        </div>
        ${(t.vlans || []).map((v) => `
          <button class="vlan ${ctx.selectedVlan === v.name ? 'active' : ''}" data-vlan="${esc(v.name)}" style="--vlan-color:${VLAN_COLORS[v.id] || 'var(--accent)'}">
            <div class="vlan-tag">${esc(v.tag)}</div>
            <div class="vlan-name">${esc(v.name)}</div>
            <div class="vlan-label">${esc(v.label)}</div>
            <div class="vlan-net">${esc(v.subnet)} · GW ${esc(v.gw)}</div>
            <div class="vlan-net">DHCP ${esc(v.dhcp)}</div>
            <div class="vlan-vms">${(v.vms || []).map((x) => `<div title="${esc(x)}">▸ ${esc(x)}</div>`).join('')}</div>
            <div class="vlan-port">${portfoliosForVlan(v).map((p) => `<span class="port-tag">${esc(p.name)}</span>`).join('')}</div>
          </button>`).join('')}
      </div>`;
    $all('[data-vlan]', view).forEach((b) => b.addEventListener('click', () => {
      ctx.selectedVlan = b.dataset.vlan;
      $all('[data-vlan]', view).forEach((x) => x.classList.toggle('active', x.dataset.vlan === ctx.selectedVlan));
      paintTopoDetail();
    }));
  }

  function paintTopoDetail() {
    const el = $('#topo-detail', view);
    const vlan = (ctx.topology && ctx.topology.vlans || []).find((v) => v.name === ctx.selectedVlan);
    if (!vlan) return;
    if (!ctx.matrix) { el.innerHTML = '<div class="muted">방화벽 매트릭스를 불러오지 못했습니다.</div>'; return; }
    const prefix = subnetPrefix(vlan.subnet);
    const cases = ctx.matrix.cases || [];
    const outbound = cases.filter((c) => c.src_vlan === vlan.name);
    const inbound = prefix ? cases.filter((c) => String(c.dst).startsWith(prefix) && c.src_vlan !== vlan.name) : [];
    const cnt = (arr, exp) => arr.filter((c) => c.expected === exp).length;
    const row = (c) => `<tr>
      <td class="mono">${esc(c.case_id)}</td><td class="small">${esc(c.src_vlan)}<div class="mono tiny muted">${esc(c.src_host)}</div></td>
      <td class="mono small">${esc(c.dst)}:${esc(c.port)}/${esc(c.proto)}</td>
      <td>${statusPill(c.expected, c.expected === 'ALLOW' ? 'ok' : 'off')}</td>
      <td>${statusPill(c.status, c.status === 'PASS' ? 'ok' : 'crit')}</td></tr>`;
    const ports = portfoliosForVlan(vlan);
    el.innerHTML = `
      <div class="strong" style="color:${VLAN_COLORS[vlan.id] || 'inherit'}">${esc(vlan.tag)} · ${esc(vlan.name)}</div>
      <div class="small muted">${esc(vlan.label)} · ${esc(vlan.subnet)}</div>
      ${ports.map((p) => `<div class="notice info mt-8"><strong>${esc(p.name)}</strong> — ${esc(p.control)}</div>`).join('')}
      <div class="flow-summary mt-12">
        <div class="flow-box"><div class="tiny muted">출발 규칙</div><div class="n">${outbound.length}</div><div class="tiny">허용 ${cnt(outbound, 'ALLOW')} · 차단 ${cnt(outbound, 'DENY')}</div></div>
        <div class="flow-box"><div class="tiny muted">도착 규칙</div><div class="n">${inbound.length}</div><div class="tiny">허용 ${cnt(inbound, 'ALLOW')} · 차단 ${cnt(inbound, 'DENY')}</div></div>
      </div>
      <div class="table-wrap scroll-y"><table>
        <thead><tr><th>케이스</th><th>출발</th><th>목적지</th><th>기대</th><th>판정</th></tr></thead>
        <tbody>${[...outbound, ...inbound].map(row).join('') || '<tr><td colspan="5" class="empty">해당 구역 케이스 없음</td></tr>'}</tbody>
      </table></div>`;
  }

  function paintPortfolios() {
    const ps = ctx.topology.portfolios || [];
    $('#portfolios', view).innerHTML = ps.map((p) => `
      <div class="portfolio"><h4>${esc(p.name)}</h4>
        <div class="small muted">${esc(p.domain)}</div>
        <div class="zone">${esc(p.zone)}</div>
        <p>${esc(p.control)}</p></div>`).join('') || '<div class="empty">연계 정보 없음</div>';
  }

  function setupMatrixFilters() {
    const cases = ctx.matrix.cases || [];
    const fill = (id, values) => {
      const sel = $(id, view);
      const keep = sel.value;
      const first = sel.options[0].outerHTML;
      sel.innerHTML = first + values.map((v) => `<option>${esc(v)}</option>`).join('');
      sel.value = keep;
    };
    fill('#fw-src', [...new Set(cases.map((c) => c.src_vlan))]);
    fill('#fw-stage', [...new Set(cases.map((c) => c.stage).filter(Boolean))]);
    fill('#fw-status', [...new Set(cases.map((c) => c.status).filter(Boolean))]);
  }

  function paintMatrix() {
    const m = ctx.matrix;
    const src = $('#fw-src', view).value;
    const exp = $('#fw-exp', view).value;
    const stage = $('#fw-stage', view).value;
    const st = $('#fw-status', view).value;
    const q = $('#fw-q', view).value.trim().toLowerCase();
    const rows = (m.cases || []).filter((c) => (!src || c.src_vlan === src)
      && (!exp || c.expected === exp) && (!stage || c.stage === stage) && (!st || c.status === st)
      && (!q || [c.case_id, c.dst, c.port, c.src_host, c.proto].join(' ').toLowerCase().includes(q)));
    $('#fw-sub', view).innerHTML = `통과 <strong class="${m.passed === m.total ? 'ok' : 'warn'}">${esc(m.passed)}/${esc(m.total)}</strong> · 필터 결과 ${rows.length}건`;
    $('#fw', view).innerHTML = `
      <div class="table-wrap scroll-y tall"><table>
        <thead><tr><th>케이스</th><th>출발 VLAN</th><th>출발 호스트</th><th>목적지</th><th>프로토콜/포트</th><th>기대</th><th>실측</th><th>판정</th><th>단계</th><th>검증 단계</th></tr></thead>
        <tbody>${rows.map((c) => `<tr>
          <td class="mono strong">${esc(c.case_id)}</td><td>${esc(c.src_vlan)}</td><td class="mono small">${esc(c.src_host)}</td>
          <td class="mono small">${esc(c.dst)}</td><td class="mono small">${esc(c.proto)}/${esc(c.port)}</td>
          <td>${statusPill(c.expected, c.expected === 'ALLOW' ? 'ok' : 'off')}</td>
          <td>${statusPill(c.actual, c.actual === 'ALLOW' ? 'ok' : (c.actual === 'DENY' ? 'off' : 'crit'))}</td>
          <td>${statusPill(c.status, c.status === 'PASS' ? 'ok' : 'crit')}</td>
          <td class="mono small">${esc(c.stage)}</td><td class="mono small muted">${esc(c.verifiedStage || '')}</td></tr>`).join('')
          || '<tr><td colspan="10" class="empty">조건에 맞는 케이스가 없습니다.</td></tr>'}</tbody>
      </table></div>`;
  }

  ['#fw-src', '#fw-exp', '#fw-stage', '#fw-status'].forEach((id) => $(id, view).addEventListener('change', () => ctx.matrix && paintMatrix()));
  $('#fw-q', view).addEventListener('input', () => ctx.matrix && paintMatrix());

  /* ---------- 차단 로그 / WireGuard / 경보 ---------- */
  async function loadBlocks() {
    const el = $('#blocks', view);
    el.innerHTML = loadingHtml();
    try {
      const d = await api.get('/api/noc/firewall/live-blocks');
      const vlans = ctx.topology ? ctx.topology.vlans || [] : [];
      const rows = (d.entries || []).map(parseFilterlog).reverse();
      $('#blocks-sub', view).textContent = `${d.count}건 · 출처 ${d.source}`;
      el.innerHTML = rows.length ? `
        <div class="table-wrap scroll-y"><table>
          <thead><tr><th>시각</th><th>인터페이스</th><th>동작</th><th>프로토콜</th><th>출발</th><th>목적지</th><th>규칙</th></tr></thead>
          <tbody>${rows.map((r) => r.time ? `<tr title="${esc(r.raw)}">
            <td class="mono small nowrap">${esc(fmtTime(r.time))}</td><td class="small">${esc(vlanOfIface(r.iface, vlans))}</td>
            <td>${statusPill(`${r.action || ''} ${r.dir || ''}`, r.action === 'block' ? 'crit' : 'ok')}</td>
            <td class="mono small">${esc(r.proto || '-')}</td>
            <td class="mono small">${esc(r.src || '')}${r.sport ? `:${esc(r.sport)}` : ''}</td>
            <td class="mono small">${esc(r.dst || '')}${r.dport ? `:${esc(r.dport)}` : ''}</td>
            <td class="mono small muted">${esc(r.rule)}</td></tr>`
            : `<tr><td colspan="7" class="mono small">${esc(r.raw)}</td></tr>`).join('')}</tbody>
        </table></div>` : '<div class="empty">차단 로그가 없습니다.</div>';
    } catch (e) { el.innerHTML = errorHtml(e); }
  }

  async function loadWireguard() {
    const el = $('#wg', view);
    el.innerHTML = loadingHtml();
    try {
      const d = await api.get('/api/noc/wireguard');
      const peers = d.peers || [];
      el.innerHTML = `
        <div class="row small"><span class="chip">${esc(d.interface)}</span><span class="chip">UDP ${esc(d.listeningPort)}</span><span class="muted">피어 ${peers.length}개</span></div>
        ${peers.map((p) => `<div class="portfolio mt-8">
          <div class="row between"><h4>${esc(p.name)}</h4><span class="mono small">${esc(p.allowedIps)}</span></div>
          <div class="small muted mt-8">엔드포인트 <span class="mono">${esc(p.endpoint || '-')}</span></div>
          <div class="small">최근 핸드셰이크: ${esc(p.latestHandshake || '-')}</div>
          <div class="mt-8">${(p.splitTunnelRoutes || []).map((r) => `<span class="chip">${esc(r)}</span>`).join('')}</div>
        </div>`).join('')}
        <details class="mt-12" ${peers.length ? '' : 'open'}><summary class="small muted">wg show 원문</summary>
          <pre class="log mt-8">${esc(d.rawOutput || '')}</pre></details>`;
    } catch (e) { el.innerHTML = errorHtml(e); }
  }

  async function loadAlerts() {
    const el = $('#alerts', view);
    el.innerHTML = loadingHtml();
    try {
      const d = await api.get('/api/noc/kuma/alerts');
      const alerts = [...(d.alerts || [])].reverse();
      el.innerHTML = alerts.length ? `
        <div class="small muted">수신 ${esc(d.count)}건 (최신순)</div>
        <div class="table-wrap scroll-y mt-8"><table>
          <thead><tr><th>수신 시각</th><th>모니터</th><th>상태</th><th>메시지</th></tr></thead>
          <tbody>${alerts.map((a) => `<tr>
            <td class="mono small nowrap">${esc(fmtTime(a.receivedAt))}</td>
            <td><div class="strong small">${esc(a.monitorName)}</div><div class="mono tiny muted">${esc(a.target || '')}</div></td>
            <td>${a.status === 0 ? statusPill('DOWN', 'crit') : a.status === 1 ? statusPill('UP', 'ok') : statusPill('TEST', 'info')}</td>
            <td class="small break">${esc(a.msg)}</td></tr>`).join('')}</tbody>
        </table></div>` : '<div class="empty">수신된 경보가 없습니다.</div>';
    } catch (e) { el.innerHTML = errorHtml(e); }
  }

  $all('[data-reload]', view).forEach((b) => b.addEventListener('click', () => {
    ({ alerts: loadAlerts, blocks: loadBlocks, wg: loadWireguard })[b.dataset.reload]();
  }));

  async function loadAll() {
    await Promise.all([loadOverview(), loadTopologyAndMatrix()]);
    loadBlocks();
    loadWireguard();
    loadAlerts();
  }
  $('#noc-refresh', view).addEventListener('click', loadAll);

  const tick = () => { if ($('#noc-auto', view) && $('#noc-auto', view).checked) loadOverview(); };
  ctx.timer = setInterval(tick, 30000);
  loadAll();
  return () => clearInterval(ctx.timer);
}

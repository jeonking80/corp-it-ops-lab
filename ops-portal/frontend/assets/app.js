// CORP IT Ops Portal — 진입점: 해시 라우터, 헤더(모드 배지·헬스·딥링크), 작업 콘솔 초기화
import {
  $, $all, esc, state, loadHealth, loadOpenApi, renderModeBadge, initDrawer, onModeChange,
  OPNSENSE_URL, KUMA_URL,
} from './core.js';
import * as noc from './views/noc.js';
import * as ad from './views/ad.js';
import * as helpdesk from './views/helpdesk.js';
import * as backup from './views/backup.js';
import * as dr from './views/dr.js';

const routes = { noc, ad, helpdesk, backup, dr };
let cleanup = null;

function paintHealth() {
  const el = $('#health');
  const h = state.health;
  if (!h) return;
  if (h.status === 'ok') {
    el.className = 'health ok';
    el.innerHTML = `<span class="dot"></span>API 정상 · PS 브리지 ${h.bridgeAvailable ? '있음' : '없음'}`;
    el.title = `GET /api/health · ${h.timestamp}`;
    $('#foot-repo').textContent = h.repoRoot ? `repo: ${h.repoRoot.split(/[\\/]/).pop()}` : '';
  } else {
    el.className = 'health bad';
    el.innerHTML = `<span class="dot"></span>API 연결 실패`;
    el.title = h.error || '';
  }
}

async function navigate() {
  const name = (location.hash.replace(/^#\/?/, '') || 'noc').split('?')[0];
  const mod = routes[name] || routes.noc;
  const key = routes[name] ? name : 'noc';
  $all('.nav-item').forEach((a) => a.classList.toggle('active', a.dataset.route === key));
  if (typeof cleanup === 'function') { try { cleanup(); } catch { /* 무시 */ } }
  cleanup = null;
  const view = $('#view');
  view.innerHTML = '';
  view.scrollTop = 0;
  try {
    cleanup = await mod.render(view);
  } catch (e) {
    view.innerHTML = `<div class="notice crit">화면 렌더링 실패: ${esc(e.message)}</div>`;
  }
}

async function boot() {
  renderModeBadge($('#mode-badge'));
  $('#link-opnsense').href = OPNSENSE_URL;
  $('#link-kuma').href = KUMA_URL;
  $('#link-opnsense').title = `${OPNSENSE_URL} — 기존 전문 관리 UI (새 창)`;
  $('#link-kuma').title = `${KUMA_URL} — 기존 전문 관리 UI (새 창)`;
  initDrawer();
  await Promise.all([loadHealth(), loadOpenApi()]);
  paintHealth();
  onModeChange(() => { document.title = `CORP IT Ops Portal · ${state.mode === 'live' ? 'LIVE' : 'REPLAY'}`; });
  window.addEventListener('hashchange', navigate);
  if (!location.hash) history.replaceState(null, '', '#/noc');
  navigate();
  setInterval(async () => { await loadHealth(); paintHealth(); }, 30000);
}

boot();

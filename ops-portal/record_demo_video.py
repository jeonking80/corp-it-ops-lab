"""Automated 1080p Playwright + ffmpeg scenario director for CORP IT Ops Portal."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from typing import Any

from playwright.sync_api import Page, sync_playwright

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "ops-portal" / "backend"


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_health(base_url: str, timeout_sec: float = 25.0) -> None:
    deadline = time.monotonic() + timeout_sec
    last_err = ""
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{base_url}/api/health", timeout=2.0) as resp:
                if resp.status == 200:
                    return
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
        time.sleep(0.35)
    raise RuntimeError(f"Backend did not become healthy at {base_url}: {last_err}")


OVERLAY_INIT_JS = r"""
(() => {
  const ensureOverlay = () => {
    if (!document.body) return null;
    let bar = document.getElementById('__demo_caption_bar');
    if (!bar) {
      bar = document.createElement('div');
      bar.id = '__demo_caption_bar';
      Object.assign(bar.style, {
        position: 'fixed',
        top: '11px',
        left: '56%',
        transform: 'translateX(-50%)',
        zIndex: '99999',
        maxWidth: '640px',
        padding: '7px 18px',
        borderRadius: '999px',
        background: 'rgba(11, 16, 23, 0.92)',
        border: '1px solid rgba(56, 189, 248, 0.55)',
        boxShadow: '0 6px 20px rgba(0, 0, 0, 0.45)',
        color: '#e4ebf3',
        fontSize: '13px',
        fontWeight: '700',
        letterSpacing: '-0.01em',
        whiteSpace: 'nowrap',
        overflow: 'hidden',
        textOverflow: 'ellipsis',
        pointerEvents: 'none',
        transition: 'opacity 0.2s ease',
      });
      document.body.appendChild(bar);
    }
    return bar;
  };

  window.__opsDemoCaption = (tag, text) => {
    const bar = ensureOverlay();
    if (!bar) return;
    if (!text) {
      bar.style.opacity = '0';
      return;
    }
    bar.style.opacity = '1';
    bar.innerHTML = `<span style="color:#38bdf8;margin-right:8px;">${tag}</span><span>${text}</span>`;
  };

  window.__opsDemoPulse = (selector) => {
    const el = document.querySelector(selector);
    if (!el) return;
    const r = el.getBoundingClientRect();
    const ring = document.createElement('div');
    Object.assign(ring.style, {
      position: 'fixed',
      left: `${r.left + r.width / 2 - 18}px`,
      top: `${r.top + r.height / 2 - 18}px`,
      width: '36px',
      height: '36px',
      borderRadius: '50%',
      border: '3px solid #38bdf8',
      background: 'rgba(56, 189, 248, 0.22)',
      zIndex: '99998',
      pointerEvents: 'none',
      transform: 'scale(0.65)',
      opacity: '1',
      transition: 'transform 0.42s ease-out, opacity 0.42s ease-out',
    });
    document.body.appendChild(ring);
    requestAnimationFrame(() => {
      ring.style.transform = 'scale(1.65)';
      ring.style.opacity = '0';
    });
    setTimeout(() => ring.remove(), 480);
  };
})();
"""


def set_caption(page: Page, tag: str, text: str) -> None:
    page.evaluate("([tag, text]) => window.__opsDemoCaption && window.__opsDemoCaption(tag, text)", [tag, text])


def scroll_into_view(page: Page, selector: str, block: str = "center") -> None:
    page.locator(selector).first.evaluate(
        f"(el) => el.scrollIntoView({{ behavior: 'smooth', block: '{block}' }})"
    )
    page.wait_for_timeout(650)


def demo_click(page: Page, selector: str, wait_ms: int = 500) -> None:
    loc = page.locator(selector).first
    loc.scroll_into_view_if_needed()
    page.wait_for_timeout(200)
    page.evaluate("(sel) => window.__opsDemoPulse && window.__opsDemoPulse(sel)", selector)
    page.wait_for_timeout(220)
    loc.click()
    page.wait_for_timeout(wait_ms)


def confirm_modal(page: Page, pause_ms: int = 1200) -> None:
    modal_ok = page.locator("#modal-root [data-ok]")
    modal_ok.wait_for(state="visible", timeout=10000)
    page.wait_for_timeout(pause_ms)
    page.evaluate("() => window.__opsDemoPulse && window.__opsDemoPulse('#modal-root [data-ok]')")
    page.wait_for_timeout(220)
    modal_ok.click()
    modal_ok.wait_for(state="detached", timeout=10000)


def set_drawer(page: Page, open_drawer: bool) -> None:
    is_open = page.locator("#drawer.open").count() > 0
    if is_open != open_drawer:
        page.locator("#drawer-bar").click()
        page.wait_for_timeout(350)


def run_recording(
    *,
    base_url: str,
    out_mp4: pathlib.Path,
    out_poster: pathlib.Path,
    out_chapters: pathlib.Path,
    live_dr: bool = False,
    crf: int = 24,
) -> dict[str, Any]:
    out_mp4.parent.mkdir(parents=True, exist_ok=True)
    out_poster.parent.mkdir(parents=True, exist_ok=True)
    out_chapters.parent.mkdir(parents=True, exist_ok=True)

    chrome_bin = pathlib.Path("/usr/bin/google-chrome")
    launch_kwargs: dict[str, Any] = {"headless": True}
    if chrome_bin.exists():
        launch_kwargs["executable_path"] = str(chrome_bin)
        launch_kwargs["args"] = ["--no-sandbox"]

    chapters: list[dict[str, Any]] = []
    console_errors: list[str] = []
    page_errors: list[str] = []

    with tempfile.TemporaryDirectory(prefix="corp_demo_vid_") as tmp_vid_dir:
        with sync_playwright() as p:
            browser = p.chromium.launch(**launch_kwargs)
            try:
                context = browser.new_context(
                    viewport={"width": 1920, "height": 1080},
                    record_video_dir=tmp_vid_dir,
                    record_video_size={"width": 1920, "height": 1080},
                )
                context.add_init_script(OVERLAY_INIT_JS)

                vid_start = time.monotonic()
                page = context.new_page()
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)

                # ---------------- SCENE 1: 통합 관제 대시보드 ----------------
                chapters.append({"id": "noc", "title": "01. 통합 관제 (VM · 8-VLAN · Kuma · OPNsense)", "startSec": 0})
                page.goto(f"{base_url}/#/noc", wait_until="networkidle")
                page.locator("#vm-table table tbody tr").first.wait_for(state="visible", timeout=20000)
                page.locator("#fw table tbody tr").first.wait_for(state="visible", timeout=20000)
                page.wait_for_timeout(1200)

                # Capture crisp poster before overlay banner or with clean initial overview
                set_caption(page, "01 통합 관제", "Hyper-V 8대 VM · OPNsense 67/67 · 7공유 0건 불일치 · Uptime Kuma 7/7")
                page.wait_for_timeout(1600)
                page.screenshot(path=str(out_poster))

                # Power action demo on CORP-TEST-LNX (Stop if enabled, else Start)
                stop_btn = page.locator('[data-vm="CORP-TEST-LNX"][data-power="stop"]')
                if stop_btn.is_enabled():
                    set_caption(page, "01 전원 제어", "CORP-TEST-LNX 중지 클릭 → X-Confirm-Action: YES 승인 모달 검증")
                    demo_click(page, '[data-vm="CORP-TEST-LNX"][data-power="stop"]', 300)
                else:
                    set_caption(page, "01 전원 제어", "CORP-TEST-LNX 시작 클릭 → X-Confirm-Action: YES 승인 모달 검증")
                    demo_click(page, '[data-vm="CORP-TEST-LNX"][data-power="start"]', 300)
                confirm_modal(page, pause_ms=1300)
                page.wait_for_timeout(1300)

                # Scroll to 8-VLAN Topology & click VLAN 25 & VLAN 40
                set_caption(page, "01 망 분리 토폴로지", "8-VLAN 토폴로지 — DB 전용망(VLAN 25) · 현장 OT망(VLAN 40) 규칙 확인")
                scroll_into_view(page, "#topo")
                demo_click(page, '[data-vlan="SRV_DB"]', 1400)
                demo_click(page, '[data-vlan="YARD_OT"]', 1500)

                # Scroll to Kuma / OPNsense Live View / WireGuard
                set_caption(page, "01 보안 · 모니터링", "Uptime Kuma 7/7 · Webhook 경보 · OPNsense 차단 로그 · WireGuard Split Tunnel")
                scroll_into_view(page, "#kuma")
                page.wait_for_timeout(1400)
                scroll_into_view(page, "#blocks")
                page.wait_for_timeout(1600)

                # ---------------- SCENE 2: AD 계정 · SoD · ACL · 감사 ----------------
                chapters.append({"id": "ad", "title": "02. AD 계정 SoD · 7공유 ACL · HR 감사", "startSec": max(1, int(round(time.monotonic() - vid_start)))})
                demo_click(page, 'a[data-route="ad"]', 300)
                page.locator("#dir table tbody tr").first.wait_for(state="visible", timeout=20000)
                set_caption(page, "02 AD 디렉터리", "corp.internal 기준선 확인 (it_daily ∉ Domain Admins, GPO 적용)")
                page.wait_for_timeout(1500)

                scroll_into_view(page, "#lc-form")
                set_caption(page, "02 직무 분리(SoD)", "특권 그룹(Domain Admins) 부여 시도 → HTTP 200 프리뷰 차단 · 실행 잠금")
                demo_click(page, '[data-preset="0"]', 1800)

                set_caption(page, "02 직무 분리(SoD)", "G_IT + G_Admin 겸직 시도 → HR_Finance 격리 위반으로 자동 차단")
                demo_click(page, '[data-preset="1"]', 1800)

                set_caption(page, "02 부서 전배 시뮬레이션", "prod01 → Design 전배 프리뷰: 기존 G_Prod 자동 회수 + G_Design 부여")
                demo_click(page, '[data-user="prod01"][data-act="Transfer"]', 500)
                page.fill("#lc-display", "Production Operator 01")
                page.select_option("#lc-dept", "Design")
                demo_click(page, '#lc-form button[type="submit"]', 2000)

                set_caption(page, "02 7공유 ACL · SACL 감사", "7개 공유폴더 SMB/NTFS 분리 점검(0건 불일치) · HR_Finance 4663/4670 확인")
                scroll_into_view(page, "#acl-run")
                demo_click(page, "#acl-run", 800)
                page.locator("#acl table tbody tr").first.wait_for(state="visible", timeout=30000)
                page.wait_for_timeout(1600)
                scroll_into_view(page, "#rbac")
                page.wait_for_timeout(1600)

                # ---------------- SCENE 3: 헬프데스크 INC-2026-001 ----------------
                chapters.append({"id": "helpdesk", "title": "03. 헬프데스크 INC-2026-001 진단·재현·최소 복구", "startSec": max(1, int(round(time.monotonic() - vid_start)))})
                demo_click(page, 'a[data-route="helpdesk"]', 300)
                page.locator("#dg-form").wait_for(state="visible", timeout=15000)
                set_caption(page, "03 헬프데스크 진단", "Step 1: CORP-PC-001 5단계 진단 실행 → 정상(ExitCode 0)")
                demo_click(page, '#dg-form button[type="submit"]', 700)
                page.locator("#dg-result .exit-badge").wait_for(state="visible", timeout=30000)
                page.wait_for_timeout(1600)

                scroll_into_view(page, '[data-inject="CauseC_NtfsAcl"]')
                set_caption(page, "03 원인 C 장애 재현", "Step 2: CAD_Release NTFS 권한(prod01 RX)만 제거 → ExitCode 30 분기 확인")
                demo_click(page, '[data-inject="CauseC_NtfsAcl"]', 300)
                confirm_modal(page, pause_ms=1100)
                page.locator("#inject-result .exit-badge").wait_for(state="visible", timeout=30000)
                scroll_into_view(page, "#inject-result")
                page.wait_for_timeout(2000)

                scroll_into_view(page, "#rm-run")
                set_caption(page, "03 최소 복구 · 이중 검증", "Step 3: 누락 ACE 1건만 복구 + 세션 초기화 → Release 허용 / Source 차단 유지")
                demo_click(page, "#rm-run", 300)
                confirm_modal(page, pause_ms=1100)
                page.locator("#rm-result .exit-badge").wait_for(state="visible", timeout=30000)
                scroll_into_view(page, "#rm-result")
                page.wait_for_timeout(2500)

                # ---------------- SCENE 4: 격리 Pull 백업 관리 ----------------
                chapters.append({"id": "backup", "title": "04. 비도메인 격리 Pull 백업 · 디스크 점검 (SSE)", "startSec": max(1, int(round(time.monotonic() - vid_start)))})
                demo_click(page, 'a[data-route="backup"]', 300)
                page.locator("#disks .disk-host").first.wait_for(state="visible", timeout=20000)
                set_caption(page, "04 격리 Pull 백업", "도메인 비가입 CORP-BK-01(WORKGROUP) — 7공유 파일+ACL · SQL SHA-256 검증")
                page.wait_for_timeout(1600)

                set_caption(page, "04 Pull 디스크 점검 (SSE)", "5대 서버 10개 볼륨 실시간 Pull 점검 실행 (작업 콘솔 SSE 스트리밍)")
                demo_click(page, "#run-disk", 600)
                page.locator("#drawer.open").wait_for(state="visible", timeout=15000)
                page.locator("#drawer-tabs .s-succeeded").first.wait_for(state="attached", timeout=180000)
                page.wait_for_timeout(2200)
                set_drawer(page, False)

                scroll_into_view(page, "#files")
                page.wait_for_timeout(1600)

                # ---------------- SCENE 5: DR-01~03 재해 복구 콘솔 ----------------
                chapters.append({"id": "dr", "title": "05. DR-01~03 재해 복구 · RTO/RPO 실측 콘솔", "startSec": max(1, int(round(time.monotonic() - vid_start)))})
                demo_click(page, 'a[data-route="dr"]', 300)
                page.locator("#dr-cards .dr-card").first.wait_for(state="visible", timeout=20000)
                set_caption(page, "05 DR 콘솔", "DR-01(11.8초) · DR-02(9.3초) · DR-03(2분 29초 / RPO 0) — 전 항목 SLA 충족")
                page.wait_for_timeout(2000)

                if live_dr and page.locator("#dr-dry").is_checked():
                    demo_click(page, "#dr-dry", 400)

                set_caption(page, "05 DR-02 재해 복구 실행", "DR-02 (SQL Server QC_Trace_Lab 복원) 실행 및 실시간 RTO 타이머·로그 검증")
                demo_click(page, '[data-run="DR-02"]', 300)
                confirm_modal(page, pause_ms=1100)
                page.locator('[data-card="DR-02"] .rto-timer.done').wait_for(state="visible", timeout=240000)
                page.wait_for_timeout(1600)
                set_drawer(page, False)

                scroll_into_view(page, "#log-view")
                set_caption(page, "05 원본 DR 로그 · 완료", "검증 완료: 5대 핵심 운영 시나리오 정상 동작 확인")
                page.wait_for_timeout(2400)

                video_path_str = page.video.path() if page.video else ""
                context.close()
            finally:
                browser.close()

        if page_errors or console_errors:
            raise RuntimeError(f"Browser errors detected during recording: page_errors={page_errors}, console_errors={console_errors}")
        if not video_path_str or not pathlib.Path(video_path_str).is_file():
            raise RuntimeError("Playwright failed to produce recorded video file.")

        encode_crf = crf
        fps_args: list[str] = []
        for attempt in range(2):
            cmd = [
                "ffmpeg",
                "-y",
                "-i",
                video_path_str,
                "-c:v",
                "libx264",
                "-preset",
                "medium",
                "-crf",
                str(encode_crf),
                *fps_args,
                "-pix_fmt",
                "yuv420p",
                "-movflags",
                "+faststart",
                "-an",
                str(out_mp4),
            ]
            subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            size_mb = out_mp4.stat().st_size / (1024.0 * 1024.0)
            if size_mb <= 15.0 or attempt == 1:
                break
            encode_crf = 27
            fps_args = ["-r", "20"]

    probe_raw = subprocess.check_output(
        [
            "ffprobe",
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=codec_name,width,height,r_frame_rate:format=duration,size",
            "-of",
            "json",
            str(out_mp4),
        ],
        text=True,
    )
    probe = json.loads(probe_raw)
    duration_sec = float(probe.get("format", {}).get("duration", 0.0))
    chapters_payload = {
        "durationSec": round(duration_sec, 1),
        "poster": out_poster.name,
        "video": out_mp4.name,
        "chapters": chapters,
    }
    out_chapters.write_text(json.dumps(chapters_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {
        "mp4": str(out_mp4),
        "sizeBytes": out_mp4.stat().st_size,
        "sizeMB": round(out_mp4.stat().st_size / (1024.0 * 1024.0), 2),
        "probe": probe,
        "chapters": chapters_payload,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Record 1080p MP4 demo video of CORP IT Ops Portal.")
    parser.add_argument("--url", default="", help="Existing portal base URL (e.g. http://127.0.0.1:8787). Spawns Replay uvicorn if omitted.")
    parser.add_argument("--out-mp4", default=str(REPO_ROOT / "docs" / "corp-it-ops-lab-demo.mp4"))
    parser.add_argument("--out-poster", default=str(REPO_ROOT / "docs" / "poster.png"))
    parser.add_argument("--out-chapters", default=str(REPO_ROOT / "docs" / "chapters.json"))
    parser.add_argument("--live-dr", action="store_true", help="Uncheck dryRun during DR-02 when recording against a live host.")
    parser.add_argument("--crf", type=int, default=24, help="x264 CRF quality (default: 24).")
    args = parser.parse_args()

    proc: subprocess.Popen[str] | None = None
    try:
        if args.url.strip():
            base_url = args.url.strip().rstrip("/")
            _wait_health(base_url, timeout_sec=15.0)
        else:
            port = _pick_free_port()
            base_url = f"http://127.0.0.1:{port}"
            env = dict(os.environ)
            env["CORP_OPS_MODE"] = "replay"
            proc = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
                cwd=str(BACKEND_DIR),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            _wait_health(base_url, timeout_sec=25.0)

        summary = run_recording(
            base_url=base_url,
            out_mp4=pathlib.Path(args.out_mp4),
            out_poster=pathlib.Path(args.out_poster),
            out_chapters=pathlib.Path(args.out_chapters),
            live_dr=args.live_dr,
            crf=args.crf,
        )
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
    return 0


if __name__ == "__main__":
    sys.exit(main())

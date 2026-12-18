# corp-it-ops-lab

**사내 IT 인프라 구축 및 장애·재해 복구(DR) 운영 자동화** — 단일 PC(Windows 11 Pro / Hyper-V)에서 8개 VLAN 망 분리(OPNsense), AD/GPO/RBAC/SACL 권한 통제, 비도메인 Pull 백업, DR 3종 실측, 통합 웹 운영 포털까지 전 과정을 설계·검증한 포트폴리오입니다.

- **시연 영상 바로 재생 (Web Player):** [https://jeonking80.github.io/corp-it-ops-lab/](https://jeonking80.github.io/corp-it-ops-lab/) *(5개 운영 시나리오 챕터 즉시 재생)*

> **검증 환경 고지:** 본 저장소는 실제 기업 상용망이 아닌 **단일 PC 가상화 홈랩(Windows 11 Pro / Hyper-V)** 환경에서 설계·검증하는 포트폴리오 프로젝트입니다. 모든 증적은 민감정보(공인 IP, 키, 토큰, 비밀번호) 마스킹 점검을 거친 뒤 커밋합니다.

---

## 핵심 업무 구역별 보안 통제

| 구역 | 대상 업무 · 단말 | 배치 VLAN | 핵심 통제 정책 |
| :--- | :--- | :--- | :--- |
| **본사 사무망 · 원격** | 사무 단말(`CORP-PC-001`) · 외근/관리자 VPN | `HQ_CORP` (`VLAN 30`) + `WG_VPN` (`VLAN 99`) | AD·GPO, 7공유 RBAC, 대외 HTTPS 443 허용, DB `1433` 직접 접근 차단 |
| **보세창고 단말망** | 입출고·재고 단말 (`VLAN 50`) | `WH_BONDED` (도메인 비가입) | 내부 DNS `53`·SRV `443`·`WH_Bonded` 공유만 허용, 외부 인터넷·SMB 차단 |
| **DB 전용망** | SQL Server 2022 (`CORP-DB-01` / `QC_Trace_Lab`) | `SRV_DB` (`VLAN 25`) | `SRV → SRV_DB:1433`만 허용, 사무망 직접 차단, Pull 백업 + DR-02 (`9.3초`) |
| **현장 설비망 (OT)** | OPC UA `4840` 제어 구역 | `YARD_OT` (`VLAN 40`) | 인터넷 전면 차단, `SRV → YARD_OT:4840`·`MGMT → OT:22`만 허용 |

---

## 단계별 구성

### Phase 1 MVP (`phase1-mvp/`) — 2 VM 로컬 계정 완결형 데모 *(실기 검증 완료)*

- **목표:** 생산팀(`prod01`) 배포 도면(`\\CORP-FS-01\CAD_Release`) 접근 불가 장애 1건을 **재현 → 스크립트 분기 진단 → 최소 권한 복구 → 이중 검증(Release 허용 / Source 거부 유지)** 까지 완결
- **핵심 산출물:** [`diagnose_access.ps1`](./phase1-mvp/diagnose_access.ps1), 서버 ACL 점검·장애 주입·복구 스크립트, [`incident_report_INC-2026-001.md`](./phase1-mvp/incident_report_INC-2026-001.md), [`summary.md` (면접용 2페이지 요약서)](./phase1-mvp/summary.md) (`WO-01~03` + `P1-08~10` 실기 검증·패키징 완료)
- **핵심 3장면 바로가기:** [장면 1 (액세스 거부)](./phase1-mvp/evidence/scene1_access_denied_20261218.png) · [장면 2 (SMB/NTFS 분리 및 최소 복구)](./phase1-mvp/evidence/scene2_diagnose_and_fix_20261218.png) · [장면 3 (이중 검증)](./phase1-mvp/evidence/scene3_double_verify_20261218.png) · [검증 JSON (`0/10/20/30`)](./phase1-mvp/evidence/verify/)

### Phase 2 Full Lab (`phase2-full/`) — 단일 사업장 3구역 세그멘테이션 & DR *(실기 검증·최종 패키징 완료)*

- **목표:** OPNsense 기반 VLAN 8개(관리·서버·DB·사무·OT·창고·게스트·WireGuard VPN) 방화벽 매트릭스 100% 검증, AD(`corp.internal`)·공유폴더 7개·`HR_Finance` SACL 감사, Pull 모니터링·백업, DR-01~03 RTO/RPO 실측
- **M2 (`WO-04`) 실기 검증 완료:** OPNsense 26.7 VLAN 8개·규칙 54개·Dnsmasq DHCP Option 6(`4/4`)·WireGuard Split Tunnel(`2/2`) 및 `M2_BASE` 방화벽 매트릭스 **`39/39 PASS`** (`mask_check.ps1` `0건`)
- **M2 증적 바로가기:** [`config.masked.xml`](./phase2-full/configs/opnsense/config.masked.xml) · [`M2_BASE` 요약 JSON](./phase2-full/evidence/fw_matrix/m2_base_summary_20261218-124856.json) · [OPNsense Live View 차단 캡처](./phase2-full/evidence/WO-04_opnsense_liveview_20261218.png) · [WireGuard 상태 캡처](./phase2-full/evidence/WO-04_wireguard_status_20261218.png)
- **M3 (`WO-05`) 실기 검증 완료:** `CORP-DC-01` AD(`corp.internal`)·DNS/NTP, `FS-01`/`DB-01`/`PC-001` 도메인 조인 및 GPO(`CORP-Baseline-Workstation`), 7개 공유 폴더 RBAC 불일치 `0건`, `HR_Finance` SoD 차단·SACL 보안 이벤트(`4663`/`4670`), SQL Server 2022 `QC_Trace_Lab`, OPC UA `4840` 단방향 경로 및 `-Stage ALL` 방화벽 매트릭스 **`66/66 PASS`** (`0 FAIL`, `0 REFUSED`; `FW-09` 1건은 M4 `CORP-MGMT-DOCKER` 배치 직후 확인)
- **M3 증적 바로가기:** [`M3_ALL` 요약 JSON](./phase2-full/evidence/fw_matrix/m3_all_summary_20261218-145646.json) · [7개 공유 ACL 점검](./phase2-full/evidence/acl_check/acl_check_20261218-135854.json) · [PC GPO/RBAC 실접근 검증](./phase2-full/evidence/ad_verify/pc_gpo_rbac_20261218-140117.json) · [`HR_Finance` SACL 이벤트(`4663`/`4670`)](./phase2-full/evidence/hr_audit/hr_security_events_20261218-140130.json) · [SQL Server 2022 점검](./phase2-full/evidence/sql_setup/sql_setup_20261217-213331.json) · [OPC UA `4840` 검증 로그](./phase2-full/evidence/opcua_check_20261218-145515.log)
- **M4 (`WO-06` 전반) 실기 검증 완료:** `CORP-MGMT-DOCKER` Uptime Kuma(모니터 7/7 + Webhook 알림 드릴), 비도메인 `CORP-BK-01` Pull 디스크 점검(`5/5` 서버 `EXIT=0`) · 파일/ACL 백업(`7/7` 공유 `SUCCESS`) · SQL `QC_Trace_Lab` Pull 백업(SHA-256 + 원격 정리), `FW-09` 및 `:3001` 실기 검증 포함 방화벽 매트릭스 **`67/67 (100%) PASS`**, 전 VM `*_M4_ready` 체크포인트 확보 (`mask_check.ps1` `0건`)
- **M4 증적 바로가기:** [Kuma 대시보드 7/7](./phase2-full/evidence/WO-06_kuma_dashboard_20261218.png) · [Kuma 장애 알림 드릴](./phase2-full/evidence/WO-06_kuma_alert_drill_20261218.png) · [Pull 디스크 점검](./phase2-full/evidence/disk_check/disk_check_20261218-022848.json) · [Pull 파일/ACL 백업](./phase2-full/evidence/backup_pull/backup_pull_daily_20261218-021659.json) · [Pull SQL 백업](./phase2-full/evidence/backup_mssql/backup_mssql_pull_20261218-021823.json) · [`M4_FINAL` 방화벽 검증](./phase2-full/evidence/fw_matrix/m4_kuma_fw_verify_20261218.json) · [예약 작업 XML](./phase2-full/configs/scheduled_tasks/CORP-Pull-FileBackup-Daily.xml.example)
- **M5 (`WO-06` 후반) 실기 검증 완료:** DR-01(파일서버 데이터·NTFS ACL, 실측 RTO **`11.8초`** / 30분), DR-02(SQL Server `QC_Trace_Lab` DB 손상, 실측 RTO **`9.3초`** / 45분 · `CORP-FS-01` TCP `1433` 5행 조회), DR-03(`HQ_CORP ↔ SRV` 방화벽 오설정, 실측 RTO **`149.2초(2.49분)`** / 15분 · RPO `0` · OPNsense Live View 차단 로그 및 Kuma Webhook 2건) 3종 전원 통과 (`mask_check.ps1` `0건`)
- **M5 증적 바로가기:** [DR 런북 및 실측표](./phase2-full/docs/dr-runbook.md) · [DR-01 파일/ACL 복원 로그](./phase2-full/evidence/dr01_20261218.log) · [DR-02 SQL DB 복원 로그](./phase2-full/evidence/dr02_20261218.log) · [DR-03 방화벽 복원 로그](./phase2-full/evidence/dr03_20261218.log) · [Kuma Webhook 알림 JSON](./phase2-full/evidence/monitoring/kuma_webhook_alerts_20261218.json)
- **M6 (`P2-17` ~ `P2-18`) 완료:** AD 입·퇴사/전배 SoD 자동화([`onboard_user.ps1`](./phase2-full/scripts/onboard_user.ps1)) 및 Pester 단위 테스트(`86/86`), [Phase 2 종합 요약서(`summary.md`)](./phase2-full/summary.md), 전 저장소 마스킹(`mask_check.ps1` `0건`)·`gitleaks`·링크 정합성 최종 감사 완료

---

## 통합 사내 IT 운영 포털 (`ops-portal/`)

- **아키텍처:** Windows 11 Hyper-V 호스트에서 FastAPI 제어 플레인([`ops-portal/backend/`](./ops-portal/backend/)) + PowerShell Direct 브리지([`ops_bridge.ps1`](./ops-portal/backend/ps_scripts/ops_bridge.ps1)) + SSH(`OPNsense`, `CORP-MGMT-DOCKER`)를 통해 OPNsense 방화벽 정책(`67/67`)을 유지한 채 8대 VM을 직접 제어·조회합니다.
- **프론트엔드 UI:** 무빌드 정적 ES 모듈 SPA([`ops-portal/frontend/`](./ops-portal/frontend/))가 `http://127.0.0.1:8787/`에서 직접 서빙되며 5개 실시간 운영 메뉴(통합 관제 · AD/SoD/ACL · 헬프데스크 `INC-2026-001` · Pull 백업 · DR-01~03 콘솔)와 SSE 로그 스트림을 제공합니다.
- **실행 런처 & API 명세:** [`prepare_live_lab.ps1`](./ops-portal/prepare_live_lab.ps1) · [`start_backend.ps1`](./ops-portal/start_backend.ps1) · [`record_demo_video.py`](./ops-portal/record_demo_video.py) · [`openapi.json`](./ops-portal/openapi.json) (`27`개 엔드포인트) · [Claude 프론트엔드/PDF 설계 명세 (`CLAUDE_FRONTEND_SPEC.md`)](./ops-portal/CLAUDE_FRONTEND_SPEC.md)
- **오프라인 테스트:** `CORP_OPS_MODE=replay` 환경에서 커밋된 실제 증적 기반 단위 테스트(`test_api.py` 12/12) 실행

---

## 포트폴리오 제출용 산출물 (`deliverables/` · `docs/`)

- **시연 영상 웹 플레이어 (즉시 재생):** [https://jeonking80.github.io/corp-it-ops-lab/](https://jeonking80.github.io/corp-it-ops-lab/) ([`docs/index.html`](./docs/index.html), [`corp-it-ops-lab-demo.mp4`](./docs/corp-it-ops-lab-demo.mp4) 1080p 5챕터 바로가기)
- [사람인 제출용 2장 개요서 PDF](./deliverables/corp-it-ops-lab-saramin-2page.pdf) ([HTML 원본](./deliverables/saramin_2page.html)) — 시연 영상 클릭 링크 내장, 8-VLAN 토폴로지, 핵심 검증 KPI, 업무 구역별 보안 통제 정책, DR-01~03 복구 검증, 대표 실기 캡처 3종
- [상세 기술 설명서 PDF (7쪽)](./deliverables/corp-it-ops-lab-technical-guide.pdf) ([HTML 원본](./deliverables/technical_guide.html)) — 시연 영상 클릭 링크 내장, 전체 아키텍처·방화벽 67/67·AD RBAC/SACL/SoD·Pull 백업·DR 타임라인·트러블슈팅 6건·`ops-portal`·실기 캡처 7종
- [PDF 빌드 스크립트 (`build_pdfs.py`)](./deliverables/build_pdfs.py) — Playwright/Chromium 기반 A4 PDF 재생성 및 깨진 이미지·링크 URI·쪽수 검증

---

## 저장소 구조

```text
corp-it-ops-lab/
├── README.md
├── shipyard-it-ops-lab-plan_2.md          # 기획안 v3 최종 확정본 (설계 기준)
├── development-plan.md                    # 개발계획서 v1.1 (M0~M6, WBS, PR #1)
├── execution-plan.md                      # 실행 계획서 (확정 PC/Hyper-V 환경 기반)
├── deliverables/                          # 제출용 A4 PDF 2종, HTML 원본, PDF 빌드 스크립트
│   ├── corp-it-ops-lab-saramin-2page.pdf
│   ├── corp-it-ops-lab-technical-guide.pdf
│   ├── saramin_2page.html
│   ├── technical_guide.html
│   └── build_pdfs.py
├── ops-portal/                            # 통합 IT 운영 포털 (FastAPI 제어 플레인 + 정적 SPA)
│   ├── backend/                           # FastAPI API, SoD 엔진, Hyper-V PS Direct 브리지, API 테스트
│   ├── frontend/                          # 무빌드 정적 ES 모듈 SPA (5개 실시간 운영 메뉴 · SSE 콘솔)
│   ├── start_backend.ps1                  # 호스트 DPAPI 자격 증명 런처 (Live/Replay)
│   ├── openapi.json                       # 27개 엔드포인트 확정 OpenAPI 3 스펙
│   └── CLAUDE_FRONTEND_SPEC.md            # Claude 프론트엔드 5메뉴 & PDF 2종 구현 명세서
├── phase1-mvp/                            # Phase 1 MVP (2 VM 완결형 데모)
│   ├── summary.md                         # 면접용 2페이지 요약서 (1p/2p 완결본)
│   ├── scripts/                           # lab_setup, check_share_acl, inject_fault, reset_lab
│   ├── docs/                              # 작업지시서 WO-01~03
│   └── evidence/                          # 진단 로그·3장면 캡처 (마스킹 후 커밋)
├── phase2-full/                           # Phase 2 전체 세그멘테이션·AD·백업·DR
│   ├── summary.md                         # Phase 2 종합 아키텍처·실측 요약서
│   ├── docs/                              # 토폴로지, 방화벽 규칙표, DR 런북, WO-04~06
│   ├── configs/                           # *.masked.xml, *.example 만 커밋
│   ├── scripts/                           # 공유폴더, 감사, Pull 점검·백업, onboard_user.ps1
│   ├── tests/                             # fw_test_matrix.csv, test_connectivity.*
│   └── evidence/                          # 방화벽·AD·GPO·SACL·DR 실측 로그
├── tools/
│   └── mask_check.ps1                     # 공인 IP·개인키·토큰·비밀번호 마스킹 점검
└── .github/workflows/lint.yml             # PSScriptAnalyzer, Pester, markdownlint, gitleaks, mask_check
```

---

## 기준 문서 및 로컬 검증

- **기획안 (설계 기준):** [`shipyard-it-ops-lab-plan_2.md`](./shipyard-it-ops-lab-plan_2.md)
- **개발계획서 (WBS·마일스톤 기준):** [`development-plan.md`](./development-plan.md)
- **실행 계획서 (확정 PC / Hyper-V 기준):** [`execution-plan.md`](./execution-plan.md)
- **로컬 검증 명령 (CI 동일):**

  ```powershell
  # 1. PowerShell 정적 분석 & 단위 테스트
  Invoke-ScriptAnalyzer -Path . -Recurse -Severity Warning,Error
  Invoke-Pester -Path . -Output Detailed

  # 2. Markdown 린트
  npx markdownlint-cli "**/*.md" --ignore node_modules

  # 3. 시크릿 & 마스킹 점검
  gitleaks detect --source . --redact
  pwsh -NoProfile -File ./tools/mask_check.ps1 -Path .
  ```

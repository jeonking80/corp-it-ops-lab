# CORP IT Ops Portal — Claude 프론트엔드 · PDF 디자인 명세서

> **역할 분담:** 본 문서는 Antigravity가 구축한 실제 Hyper-V 운영 제어 백엔드([`ops-portal/backend/`](./backend/))를 기반으로 **Claude가 통합 운영 포털 프론트엔드 1종 + PDF용 HTML 레이아웃 2종**을 디자인·구현하기 위한 확정 계약서입니다.

---

## 1. 백엔드 실행 & API 계약서 확인

- **기계 판독용 OpenAPI 스펙:** [`ops-portal/openapi.json`](./openapi.json) (`27`개 엔드포인트 확정)
- **로컬 실행 주소:** `http://127.0.0.1:8787` (Windows 호스트에서 `.\ops-portal\start_backend.ps1` 실행, 또는 오프라인 개발 시 `CORP_OPS_MODE=replay uvicorn app.main:app --port 8787`)
- **프론트엔드 배치 경로:** `ops-portal/frontend/`
  - 백엔드([`main.py`](./backend/app/main.py))는 `ops-portal/frontend/dist/index.html` 또는 `ops-portal/frontend/index.html`이 존재하면 `/` 경로에서 정적 파일을 자동 서빙합니다.
  - 따라서 호스트 PC에서 별도 Node dev 서버 없이 `http://127.0.0.1:8787/` 한 주소로 바로 동작하도록 **빌드 산출물(`dist/`) 또는 무빌드 정적 SPA(`index.html` + JS/CSS)** 형태로 커밋해 주세요(`node_modules/`는 커밋 금지).
- **모드 배지 규격:** 모든 API 응답에는 `"mode": "live" | "replay"` 필드가 포함됩니다. 헤더 상단에 **`LIVE HYPER-V (실시간 제어)`** vs **`EVIDENCE REPLAY (증적 재생 모드)`** 배지를 반드시 구분 표시하세요.

---

## 2. 필수 구현 대상 1: 통합 운영 포털 UI (`ops-portal/frontend/`)

### 핵심 UX 규격

1. **위험 작업 확인 모달 + 헤더 (`X-Confirm-Action: YES`):**
   - VM 전원 제어, AD 계정 반영, 장애 주입/복구, 파일/SQL Pull 백업, DR 장애 재현/복구는 서버가 `X-Confirm-Action: YES` 헤더를 요구합니다(미전달 시 `HTTP 400`).
   - UI에서 실행 전 **대상 VM·명령 확인 모달**을 띄우고 확인 클릭 시 해당 헤더를 포함해 요청하세요.
2. **비동기 작업 실시간 SSE 로그 콘솔:**
   - `202`/`200` `JobSummary { jobId }`를 반환하는 작업(`ad/lifecycle/execute`, `backup/*/run`, `dr/*/run`)은 즉시 하단/우측 터미널 드로어에 `new EventSource('/api/jobs/' + jobId + '/stream')`을 연결해 `event: log`, `event: done`, `event: error`를 실시간 출력하세요.
3. **기존 전문 관리 UI 딥링크 유지:**
   - 상단 또는 관제 화면에서 OPNsense(`https://192.168.1.1`) 및 Uptime Kuma(`http://10.10.10.15:3001`) 새 창 열기 버튼을 제공하세요.

### 5개 운영 메뉴 및 API 매핑

| 메뉴 | 연동 화면 구성 및 기능 | 호출 API |
| :--- | :--- | :--- |
| **1. 통합 관제 대시보드** | 8대 Hyper-V VM 실시간 상태 + Start/Stop 제어(`CORP-*`), 인터랙티브 8-VLAN 토폴로지 & 4대 포트폴리오(`TradeFlow AI`, `WMS Lite`, `QC Trace`, `HMI-MES`) 연계 뷰, Uptime Kuma 7/7 + Webhook 경보, OPNsense Live View 차단 로그, WireGuard 핸드셰이크, 67/67 방화벽 필터 | `GET /api/noc/overview`, `GET /api/noc/topology`, `GET /api/noc/firewall/matrix`, `GET /api/noc/firewall/live-blocks`, `GET /api/noc/wireguard`, `GET /api/noc/kuma/alerts`, `POST /api/noc/vms/{vm_name}/power` |
| **2. AD 계정 · 공유 권한 · 감사** | `corp.internal` 계정·그룹 목록, `onboard_user.ps1` 입사(`Onboard`)/부서전배(`Transfer`)/퇴사(`Offboard`) 프리뷰 → SoD 위반(`Domain Admins`, `G_IT+G_Admin`, `svc_backup` 퇴사) 실시간 `422`/경고 차단 + `CORP-DC-01` 실실행, 7개 공유폴더 실시간 ACL 불일치 점검(`0건`), `HR_Finance` 보안 감사 이벤트(`4663`/`4670`) | `GET /api/ad/directory`, `POST /api/ad/lifecycle/plan`, `POST /api/ad/lifecycle/execute`, `GET /api/fs/acl/check`, `GET /api/fs/audit/hr-events` |
| **3. 헬프데스크 장애 진단 · 복구** | `INC-2026-001` 워크플로: `CORP-PC-001` `diagnose_access.ps1` 5단계 진단 실행(`0/10/20/30`), 원인 A/B/C 장애 주입, 최소 권한 1건 복구 + 세션 초기화 + `CAD_Release` 허용/`CAD_Source` 차단 이중 검증, 실기 캡처 7종 확대 갤러리 | `POST /api/helpdesk/diagnose`, `POST /api/helpdesk/inject-fault`, `POST /api/helpdesk/remediate`, `GET /api/evidence/screenshots`, `GET /api/evidence/screenshots/{filename}` |
| **4. 격리 Pull 백업 관리** | 비도메인 `CORP-BK-01` 상태, 5대 서버 10볼륨 디스크 사용률 바(80%/90% 임계치), 7공유 + `icacls` 스냅샷, SQL `QC_Trace_Lab` `.bak`/SHA-256/`VERIFYONLY`/원격 정리 상태, Windows 예약 작업 3종, 실시간 Pull 점검·파일 백업·SQL 백업 실행 | `GET /api/backup/status`, `POST /api/backup/disk-check/run`, `POST /api/backup/files/run`, `POST /api/backup/sql/run` |
| **5. DR 재해 복구 콘솔** | `DR-01`(11.8s/30m), `DR-02`(9.3s/45m), `DR-03`(149.2s/15m, RPO 0) SLA 비교 카드 + 4단계 타임라인 + 원본 복구 로그 뷰어 + 실기/드라이런 재실행(실시간 RTO 타이머 + SSE 스트림) | `GET /api/dr/scenarios`, `POST /api/dr/{scenario_id}/run` |

---

## 3. 필수 구현 대상 2 & 3: PDF 인쇄용 HTML 2종 (`deliverables/`)

Antigravity가 Chrome Headless / Playwright로 즉시 A4 PDF 변환할 수 있도록 인쇄 전용 CSS(`@page { size: A4; margin: 14mm; }`, `print-color-adjust: exact`)를 갖춘 한국어 HTML 문서 2종을 작성해 주세요.

1. **`deliverables/technical_guide.html` (상세 기술 설명서 · 약 6~8쪽):**
   - 프로젝트 개요, 기존 포트폴리오 4종(`TradeFlow AI`, `WMS Lite`, `QC Trace`, `HMI-MES`) 인프라 연계, Hyper-V 8 VLAN / 8 VM 토폴로지, 방화벽 67/67 검증, AD/7공유 RBAC/SACL/`onboard_user.ps1` SoD, Uptime Kuma 7/7 + 비도메인 `CORP-BK-01` Pull 백업, DR-01~03 실측 타임라인, 트러블슈팅 6건, `ops-portal` 운영 콘솔 구조, 실기 캡처 7장 수록 (`../phase1-mvp/evidence/...`, `../phase2-full/evidence/...`)
2. **`deliverables/saramin_2page.html` (사람인 업로드용 2장 개요서 · 정확히 A4 2페이지):**
   - **Page 1:** 프로젝트 핵심 요약 · 4개 포트폴리오 연계 구조 · 8-VLAN 토폴로지 도식 · 핵심 정량 KPI 카드(`67/67`, `0 불일치`, `7/7`, `DR 11.8s / 9.3s / 149.2s`, `Pester 86/86`)
   - **Page 2:** 핵심 운영·보안 구현(최소 권한, SoD, 비도메인 Pull 백업, 통합 운영 포털) · DR-01~03 실측 표 · 트러블슈팅 핵심 · 대표 실기 캡처 2~3장 · 저장소/데모 안내 (`page-break-after: always`로 **정확히 2장** 엄수)

---

## 4. 보안 · CI 준수 사항 (커밋 전 필수)

- **공인 IPv4 / 비밀번호 리터럴 / 개인키 / 토큰**을 코드·주석·샘플 JSON에 절대 남기지 마세요 (`tools/mask_check.ps1`가 `password = "..."` 형태 및 비사설 IP를 자동 검출합니다).
- 모든 변경 후 `tools/mask_check.ps1 -Path .`, `gitleaks`, `npx markdownlint-cli "**/*.md"`가 통과해야 합니다.

# `corp-it-ops-lab` 실행 계획서 (v1.0)

> **기준 문서:** [`shipyard-it-ops-lab-plan_2.md`](./shipyard-it-ops-lab-plan_2.md) (기획안 v3 최종 확정본) · `development-plan.md` (개발계획서 v1.1 — `M0~M6`, `P1-01~P1-10`, `P2-01~P2-18`, `WO-01~WO-06`)\
> **작성:** Antigravity\
> **목적:** 개발계획서(`development-plan.md`)의 WBS와 마일스톤(`M0~M6`)을 확정된 단일 PC(Windows 11 Pro / 48GB RAM / Hyper-V) 환경에 맞춰 실행 순서·검증 기준·PR 단위로 구체화한 문서입니다.

---

## 1. 실행 환경 및 확정 전제

### 1.1 호스트 PC 사양 (확정)

| 항목 | 확정 사양 | 실행 적용 |
| :--- | :--- | :--- |
| **OS / 가상화** | Windows 11 Pro (`10.0.26100`), `HypervisorPresent=True` | Phase 1·2 모두 **내장 Hyper-V로 통일** (VirtualBox 미병행) |
| **CPU** | AMD Ryzen 7 5800X (8C/16T), `VirtFirmwareEnabled=True` | Phase 2 전체 VM 동시 기동 충분 |
| **RAM** | **48GB** (`47.9GB`) | 개발계획서 R-04 분할 기동 불필요 (전 VM 동시 기동 가능) |
| **스토리지** | `C:` 930.6GB(여유 143.8GB) / `D:` 1.86TB(여유 773GB) / `E:` 1.86TB(여유 1,144.9GB) | VHDX·체크포인트·ISO는 **`D:` 또는 `E:`(SSD 확인 후)** 배치 (`C:` 사용 금지) |

### 1.2 Hyper-V 적용 및 RAM 배분 계획

- **Phase 1 (`CORP-P1-NAT`):** Hyper-V Internal 스위치 + `New-NetNat` (`10.10.30.0/24`, 게이트웨이 `10.10.30.1`), `CORP-PC-001` Windows 11 Pro 설치 시 Secure Boot 및 가상 TPM(`Set-VMKeyProtector`, `Enable-VMTPM`) 활성화.
- **Phase 2 (OPNsense + VLAN 802.1Q):**
  - **OPNsense VM (`CORP-FW-01`):** Hyper-V 2세대(Gen 2)로 생성 시 **Secure Boot 비활성화 필수**(`Set-VMFirmware -VMName "CORP-FW-01" -EnableSecureBoot Off`). vNIC 2개 구성 — `WAN`은 외부/호스트 NAT 스위치(`CORP-WAN-NAT`)에 연결(인터넷 및 WireGuard UDP `51820` 수신), `LAN`은 VLAN 트렁크 스위치(`CORP-LAB-TRUNK`, `Set-VMNetworkAdapterVlan -Trunk -AllowedVlanIdList "10,20,25,30,40,50,60" -NativeVlanId 1`)에 연결.
  - **구역 VM 접속:** 각 구역 VM은 `CORP-LAB-TRUNK`에 연결해 `Set-VMNetworkAdapterVlan -Access -VlanId <ID>`로 VLAN 분리 (`P2-01` 대체 수행).
  - **WireGuard 테스트 피어:** `sales_vpn`(`10.10.99.10/32`) 및 `admin_vpn`(`10.10.99.2/32`) 클라이언트는 OPNsense WAN 측(호스트 Windows 11 PC 또는 `CORP-WAN-NAT`에 연결된 도메인 비가입 테스트 VM)에 배치.
- **Phase 2 전체 동시 기동 RAM 배분 (약 21~29GB / 48GB):**
  - `OPNsense`: 2GB · `CORP-DC-01`: 3~4GB · `CORP-FS-01`: 3~4GB · `CORP-DB-01`(SQL Server 2022): 4~6GB · `CORP-BK-01`: 2~4GB · `CORP-PC-001`: 4GB · `Docker 호스트`(Uptime Kuma 등): 2~4GB · `경량 Linux 테스트 VM`(VLAN 전환 검증): 1GB

---

## 2. 역할 분담 및 협업 규칙

| 역할 | 담당 | 주요 산출·수행 범위 |
| :--- | :--- | :--- |
| **저장소 구현·CI** | Antigravity | 스크립트(PowerShell/Bash), Pester 단위 테스트, CI 워크플로, 마스킹 도구, 문서·작업지시서(`WO-01`~`WO-06`) |
| **로컬 VM 실행** | 로컬 IDE 에이전트 | Hyper-V VM 생성, OS/도구 설치, `WO-01`~`WO-06` 실기 실행, 캡처·JSON·복구 로그 증적 수집 |
| **코드 검수 · UI 디자인** | Claude (Supermemory `corp-it-ops-lab` 연계) | PR 검수·재검수, UI 디자인·대시보드·요약서 시각 레이아웃 전담 (발생 시 Supermemory에 위임 등록) |

---

## 3. 마일스톤별 실행 계획 (`M0` ~ `M6`)

### `M0` — 준비·저장소 골격·CI (PR #2)

1. **사전 확인 (로컬):** `D:`/`E:` SSD 여부 확인(`Get-PhysicalDisk`), Windows Server 2022/2025 평가판·Windows 10/11 Pro·OPNsense·SQL Server 2022 Developer ISO 확보, 평가판 설치일 기록.
2. **저장소 골격·CI (저장소):** `phase1-mvp/`, `phase2-full/`, `tools/` 구조 생성, `.gitignore`, `.markdownlint.json`, `.github/workflows/lint.yml`(`ps-lint`, `md-lint`, `secret-scan`, `mask-check`), `tools/mask_check.ps1` + `mask_check.Tests.ps1`, 루트 `README.md` 초안, 본 `execution-plan.md` 작성.
3. **완료 기준:** CI 4개 잡(`ps-lint`[PSScriptAnalyzer + Pester], `md-lint`[markdownlint-cli], `secret-scan`[gitleaks], `mask-check`[`mask_check.ps1`]) 전원 통과.

### `M1` — Phase 1 MVP (`P1-01` ~ `P1-10`, PR #3 + 실기·패키징 PR)

1. **저장소 선작성 (`P1-02~P1-05`, `P1-09` 템플릿, `WO-01~WO-03`, PR #3):**
   - `phase1-mvp/expected_acl.json` (`CAD_Release`, `CAD_Source`, 상속 해제 D-04, 명시 공유/NTFS 권한 D-05)
   - `phase1-mvp/scripts/lab_setup.ps1` (멱등, `-ClientOnly`, `SecureString`)
   - `phase1-mvp/scripts/check_share_acl.ps1` (SMB/NTFS 분리 점검, Deny/초과권한/경로 불일치 검출)
   - `phase1-mvp/diagnose_access.ps1` (5단계 진단, 종료 코드 `0/10/20/30/40`, JSON 로그, 4단계 "원인 C 후보")
   - `phase1-mvp/scripts/inject_fault.ps1`, `reset_lab.ps1` (`-Target Client|Server|All` 명시), `hosts_helper.ps1`
   - `phase1-mvp/tests/phase1_scripts.Tests.ps1` (단위 테스트 + 서브프로세스 진입부 종료 코드 검증)
   - `phase1-mvp/incident_report_INC-2026-001.md` 템플릿, `phase1-mvp/docs/WO-01.md` ~ `WO-03.md`
2. **로컬 VM 구축 (`P1-01`, `WO-01`):** Hyper-V `CORP-P1-NAT`(`10.10.30.0/24`) 및 `CORP-FS-01`(`.20`), `CORP-PC-001`(`.101`) 구축, 가상 TPM·`RemoteSigned` 설정, 베이스라인 체크포인트 `*_P1_clean` 생성.
3. **로컬 스크립트 실기 검증 (`P1-02~P1-06`, `WO-02`):** `Unblock-File` 후 정상 점검 → 원인 A/B/C 주입·진단·복구 3회 연속 반복 → `lab_setup.ps1` 재실행 멱등성 확인 (`phase1-mvp/evidence/verify/` JSON 로그 저장).
4. **리허설·본 촬영·시간 실측 (`P1-07`, 선택 `P1-08`, `WO-03`):** `*_P1_demo_ready` 체크포인트에서 원인 C 리허설 2회 + 본 촬영 1회(해결 소요 시간과 편집 영상 길이 분리 측정), 3장면 캡처 확보, 선택 시 `icacls "D:\Shares" /restore` 상위 폴더 기준 복원 리허설, AI 진단 보조 채택/배제 메모 기록.
5. **보고서·2페이지 요약서·README 갱신 (`P1-09~P1-10`):** `INC-2026-001` 실측값 기입, 2페이지 요약서 작성(시각 레이아웃·디자인 요소가 필요하면 Supermemory에 Claude 작업 요청 등록), 루트 `README.md`에서 3클릭 이내에 3장면 캡처·보고서 도달 검증.

### `M2` — Phase 2 네트워크 세그멘테이션 (`P2-01` ~ `P2-04`, `WO-04`)

1. **저장소 선작성:** `phase2-full/docs/topology.md`, `firewall-rules.md`(OPNsense 입력 순서), `tests/fw_test_matrix.csv`, `test_connectivity.ps1`/`.sh`, `WO-04.md`.
2. **로컬 구축·검증 (`WO-04` → `WO-05` Step 6):** Hyper-V WAN 스위치(`CORP-WAN-NAT`) + VLAN 트렁크 스위치(`CORP-LAB-TRUNK`, `10/20/25/30/40/50/60`), OPNsense(`CORP-FW-01`, Gen 2 **Secure Boot Off**) 8 인터페이스 + DHCP + 인터페이스별 IN 규칙(게이트웨이 ICMP 포함, Default Deny + 로그), WAN 측 WireGuard Split Tunnel(`sales_vpn`, `admin_vpn`), 경량 Linux VM VLAN 전환으로 **`M2_BASE` 1차 검증 통과** 후 `config.masked.xml` 커밋(서비스 의존 `M3_SVC` 케이스는 `WO-05` 완료 시 `-Stage ALL`로 최종 통과).

### `M3` — Phase 2 AD·파일서버·권한·감사 (`P2-05` ~ `P2-09`, `WO-05`)

1. **저장소 선작성:** `phase2-full/scripts/setup_shares.ps1`, `expected_acl.json`(7개 보안 그룹·7개 공유폴더), `enable_hr_audit.ps1`, `WO-05.md`.
2. **로컬 구축·검증 (`WO-05`):** `CORP-DC-01`(`corp.internal`) 승격, `FS-01`/`DB-01`/`PC-001` 도메인 가입(**`CORP-BK-01`은 `MGMT → DC` 규칙 준수를 위해 도메인 비가입 유지**), 기본 GPO + `gpresult /r`, `G_IT` 일상 계정 vs `Domain Admin` 분리, `HR_Finance` SACL 감사 이벤트(`4663`/`4670`) 확인, `SRV → YARD_OT:4840` OPC UA 허용·역방향 차단 및 방화벽 전체 매트릭스(`-Stage ALL`) 최종 통과.

### `M4` — Phase 2 모니터링·백업 (`P2-10` ~ `P2-13`, `WO-06` 전반)

1. **저장소 선작성:** `disk_check_pull.ps1`, `backup_pull.ps1`, `backup_mssql.ps1`, 보존 회전(일일 7·주간 4) Pester 단위 테스트, `WO-06.md`.
2. **구현 유의사항 (`P2-12`):** `CORP-BK-01`(도메인 비가입)에서 `CORP\svc_backup` 자격 증명으로 원격 SMB `robocopy /B /COPYALL` 수행 시 관리자 공유 권한 및 `SeBackupPrivilege` 제약이 발생할 수 있으므로, **WinRM(`5985`) 원격 `icacls /save` 실행 + SMB(`445`) Pull 인출을 연계**하고 실행당 타임스탬프 전체 스냅샷(`.backup_complete.json` 완료 마커 기준 일일 7/주간 4 회전) 방식으로 구현합니다.
3. **로컬 검증:** Uptime Kuma(`VLAN 10`) Webhook 알림, `SRV → MGMT` 차단 상태에서 `CORP-BK-01` Pull 디스크 점검(`CORP-BK-01 → CORP-DC-01:5985` WinRM 규칙은 원 기획안 §4 대비 최소 보강 항목)·파일/DB 백업(검증 후 원격 스테이징 `.bak` 자동 정리) 1회 정상 종료(선택: `rclone crypt` 오프사이트 전송).

### `M5` — Phase 2 DR 리허설 (`P2-14` ~ `P2-16`, `WO-06` 후반)

1. **저장소 선작성:** `phase2-full/docs/dr-runbook.md` (DR-01~03 주입·복구·측정 절차).
2. **로컬 실측:** 각 리허설 전 Hyper-V 체크포인트 생성 후 DR-01(파일 복원 + `icacls` 일치, RTO ≤ 30분), DR-02(`sqlcmd RESTORE DATABASE`, RTO ≤ 45분), DR-03(`HQ_CORP ↔ SRV` 오설정 → Kuma 알림 → OPNsense 복원, RTO ≤ 15분) 실측 로그 3건 확보.

### `M6` — 선택 확장·마스킹·최종 패키징 (`P2-17` ~ `P2-18`)

1. 선택 확장 항목(`Snipe-IT`, `GLPI SLA`, `onboard_user.ps1`, `FAQ RAG`) 진행 범위 확정 및 구현(UI 레이아웃 필요 시 Claude에 Supermemory 위임).
2. 전체 증적 `mask_check.ps1` + `gitleaks` 검증, `phase2-full/docs/` 문서·최종 `README.md`·요약서·PDF 완성.

---

## 4. PR 전략 및 진행 현황

| PR | 마일스톤 | 내용 | 현재 상태 |
| :---: | :---: | :--- | :--- |
| **#1** | 기준 문서 | `development-plan.md` v1.1 (개발계획서) | MERGED (`main`) |
| **#2** | **M0** | 저장소 골격, `.gitignore`, CI(`lint.yml`), `tools/mask_check.ps1`, `execution-plan.md` | MERGED (`main`) |
| **#3** | **M1 (선작성)** | Phase 1 스크립트 5종·`hosts_helper.ps1`·`expected_acl.json`·Pester 테스트·`INC-2026-001` 템플릿·`WO-01~03` *(실기 검증 전)* | MERGED (`main`) |
| **#4** | **M2~M5 (선작성)** | Phase 2 문서·`configs/*.example`·방화벽 매트릭스·공유/SACL/Pull 점검/백업 스크립트·Pester 테스트 + `FIX-02`(`R-01~R-10`)·Codex P2·`K~N` 보완 | MERGED (`main`) |
| **#5** | **M4 보완** | `WO-06` `SQLBackups` 공유 절차·`backup_pull.ps1` 공유 집합별 보존 격리·`mask_check.ps1` YAML 시퀀스 비밀번호 탐지 | MERGED (`main`) |
| **#6** | **M4 문서 보완** | `WO-06.md` WinRM `Remote Management Users`·SQL 서비스 계정 NTFS·`RESTORE VERIFYONLY` 사전 권한 절차(`O`, `P`, `Q`) | MERGED (`main`) |
| **#7** | 문서 동기화 | `execution-plan.md` PR 현황표 마감 (`#4`~`#6` 머지 반영, 로컬 실기 전환) | MERGED (`main`) |
| **#8** | **Hyper-V 호스트 자동화** | `tools/hyperv_common.ps1`, Phase 1·2 Hyper-V 스위치/VM/vTPM/VLAN 일괄 프로비저닝 스크립트·관리 CLI·Pester 테스트, `WO-01`/`WO-04` 보완 | MERGED (`main`) |
| **#9** | **M1 (실기 마감)** | Phase 1 Hyper-V 실기 증적 16종(`WO-01~03` + `P1-08`)·`INC-2026-001` 실측 보고서·`README.md` 3클릭 연결·PS 5.1 `-File` `$PSScriptRoot` 패치 | MERGED (`main`) |
| **#10** | **M1 (`P1-10` 마감)** | Phase 1 면접용 2페이지 요약서([`summary.md`](./phase1-mvp/summary.md))·`README.md` 1클릭 연결·`INC-2026-001` 실측 합계 정합성 보완 | MERGED (`main`) |
| **#11** | **M2 (WO-04 실기 마감)** | OPNsense 26.7 자동화(`configure_opnsense.py`, `run_m2_base_verify.ps1`), `M2_BASE` 39/39·DHCP 4/4·WireGuard 2/2 실측 증적, `config.masked.xml` 및 OPNsense 캡처 2종 | MERGED (`main`) |
| **#12** | **M3 (WO-05 실기 마감)** | AD(`corp.internal`)·DNS/NTP, 3대 도메인 조인·GPO, 7개 공유 RBAC 0건·`HR_Finance` SACL(`4663`/`4670`), SQL Server 2022 `QC_Trace_Lab`, OPC UA `4840`, `-Stage ALL` 66/66 실측 증적 및 자동화 스크립트 3종 | MERGED (`main`) |
| **#13** | **M4 (WO-06 전반 실기 마감)** | `CORP-MGMT-DOCKER` Uptime Kuma 7/7 + Webhook 알림 드릴, 비도메인 `CORP-BK-01` Pull 디스크(`.NET DriveInfo`)·파일/ACL·SQL 백업(`QC_Trace_Lab`), 예약 작업 XML 3종, `FW-09`·`:3001` 포함 방화벽 `67/67` 달성 및 전 VM `*_M4_ready` 체크포인트 | MERGED (`main`) |
| **#14** | **M5 (WO-06 후반 실기 마감)** | DR-01(파일·NTFS ACL, RTO 11.8s)·DR-02(SQL `QC_Trace_Lab`, RTO 9.3s)·DR-03(OPNsense `HQ_CORP↔SRV` 오설정, RPO 0 / RTO 149.2s) 실측 로그 3건, Kuma Webhook 알림 JSON, `dr-runbook.md` 실측표 및 문서 갱신 | MERGED (`main`) |
| **#15** | **M6 (선택 확장·최종 패키징 마감)** | AD 온보딩/전배/오프보딩 SoD 자동화(`onboard_user.ps1`) + Pester 테스트, Phase 2 종합 요약서([`phase2-full/summary.md`](./phase2-full/summary.md)), 전 저장소 마스킹·`gitleaks`·링크 정합성 최종 감사 및 `M0~M6` 마감 | MERGED (`main`) |
| **#16** | **통합 운영 포털 백엔드** | 실제 Hyper-V PowerShell Direct + SSH 제어 플레인([`ops-portal/backend/`](./ops-portal/backend/)), DPAPI 런처([`start_backend.ps1`](./ops-portal/start_backend.ps1)), 27개 엔드포인트 OpenAPI 명세([`openapi.json`](./ops-portal/openapi.json)), API 단위 테스트 11/11 및 Claude UI/PDF 설계 명세([`CLAUDE_FRONTEND_SPEC.md`](./ops-portal/CLAUDE_FRONTEND_SPEC.md)) | MERGED (`main`) |
| **#17** | **통합 운영 포털 UI · HTML** | Claude 무빌드 정적 SPA 프론트엔드([`ops-portal/frontend/`](./ops-portal/frontend/)) 및 A4 PDF용 HTML 초안 2종([`summary_2page.html`](./deliverables/summary_2page.html), [`technical_guide.html`](./deliverables/technical_guide.html)) | MERGED (`main`) |
| **#18** | **제출용 PDF 2종 검수·빌드** | 프로젝트 요약서(2쪽)·상세 기술 설명서 가독성/문체/캡처 프레임 검수 반영, [`build_pdfs.py`](./deliverables/build_pdfs.py) 추가, 최종 A4 PDF 2종 빌드(`2쪽` / `7쪽`) 및 `README.md` 산출물 연결 | MERGED (`main`) |

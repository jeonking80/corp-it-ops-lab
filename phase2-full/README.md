# Phase 2 Full Lab — 단일 사업장 3구역 세그멘테이션·AD·백업·DR

OPNsense 방화벽과 VLAN 8개(`MGMT`, `SRV`, `SRV_DB`, `HQ_CORP`, `YARD_OT`, `WH_BONDED`, `GUEST_WIFI`, `WG_VPN`)를 단일 PC 가상화 환경(Hyper-V / Proxmox)에 구축하고, 방화벽 매트릭스 검증·AD/공유폴더/SACL·Pull 백업·DR 3건을 실측하는 단계입니다.

## 디렉터리 구성

- `docs/`: 토폴로지, OPNsense 입력 순서 방화벽 규칙표, DR 런북, 작업지시서 (`WO-04.md` ~ `WO-06.md`)
- `configs/`: 마스킹된 `config.masked.xml` 및 `*.example` 예시 파일만 커밋
- `scripts/`: AD 공유폴더 구성, `HR_Finance` SACL 감사, Pull 디스크 점검·파일/SQL 백업 스크립트
- `tests/`: 방화벽 테스트 매트릭스(`fw_test_matrix.csv`) 및 연결 점검 스크립트(`test_connectivity.ps1`/`.sh`)
- `evidence/`: 매트릭스 결과, 도메인 가입·GPO·SACL 캡처, DR-01~03 복구 로그 (마스킹 점검 통과 후 커밋)

## M2 (WO-04) 실기 검증 현황

- **구축 구성:** OPNsense 26.7 기반 VLAN 8개(`MGMT`, `SRV`, `SRV_DB`, `HQ_CORP`, `YARD_OT`, `WH_BONDED`, `GUEST_WIFI`, `WG_VPN`), 방화벽 `[CORP-LAB]` 규칙 54개, Dnsmasq DHCP·Option 6 DNS 4개 대역, WireGuard Split Tunnel(`sales_vpn`, `admin_vpn`) 자동 반영 ([`configure_opnsense.py`](./scripts/configure_opnsense.py), [`run_m2_base_verify.ps1`](./scripts/run_m2_base_verify.ps1))
- **실기 검증 결과:** `M2_BASE` 방화벽 매트릭스 **`39/39 PASS`** (`0 FAIL`), DHCP Option 6 **`4/4 PASS`**, WireGuard 핸드셰이크·Split Tunnel **`2/2 PASS`**, `tools/mask_check.ps1` **`0건`**
- **검증 증적 바로가기:**
  - [마스킹된 OPNsense 설정 (`config.masked.xml`)](./configs/opnsense/config.masked.xml)
  - [`M2_BASE` 종합 검증 요약 (`m2_base_summary_20261218-124856.json`)](./evidence/fw_matrix/m2_base_summary_20261218-124856.json)
  - [OPNsense Live View 차단 로그 (`opnsense_liveview_blocks_20261218.log`)](./evidence/fw_matrix/opnsense_liveview_blocks_20261218.log)
  - [OPNsense Live View 차단 캡처 (`WO-04_opnsense_liveview_20261218.png`)](./evidence/WO-04_opnsense_liveview_20261218.png)
  - [WireGuard 연결 상태 캡처 (`WO-04_wireguard_status_20261218.png`)](./evidence/WO-04_wireguard_status_20261218.png)

## M3 (WO-05) 실기 검증 현황

- **구축 구성:** `CORP-DC-01` AD DS(`corp.internal`)·DNS 포워더(`1.1.1.1`)·NTP(`time.cloudflare.com`)·RBAC 6개 그룹/테스트 계정/`svc_backup`·기본 GPO(`CORP-Baseline-Workstation`) 구축([`setup_m3_ad_domain.ps1`](./scripts/setup_m3_ad_domain.ps1)), `CORP-FS-01` 7개 공유 폴더 RBAC 및 `HR_Finance` SACL 감사 활성화([`setup_shares.ps1`](./scripts/setup_shares.ps1), [`enable_hr_audit.ps1`](./scripts/enable_hr_audit.ps1)), `CORP-DB-01` SQL Server 2022 Developer `QC_Trace_Lab` DB 및 `WO-06` Pull 백업 권한 사전 구성([`setup_m3_sql_server.ps1`](./scripts/setup_m3_sql_server.ps1)), OPC UA `4840` 및 `-Stage ALL` 자동 검증([`run_m3_svc_verify.ps1`](./scripts/run_m3_svc_verify.ps1))
- **실기 검증 결과:**
  - **AD/DNS/NTP & GPO/SoD:** 내부/외부 DNS 정상(`InternalDNS=True`, `ExternalDNS=True`), `it_daily` ∉ `Domain Admins` 검증 완료, `CORP-PC-001` 도메인 조인·`gpresult /r` GPO 적용(`CORP-Baseline-Workstation`, `M3-1.0`) 확인
  - **7개 공유 폴더 RBAC & SACL:** `check_share_acl.ps1` 불일치 **`0건`**, 실접근 RBAC/SoD 검증 **`5/5 PASS`** (`prod01` Release 허용/Source 거부, `it_daily` `HR_Finance` 거부, `admin01` 허용), 보안 이벤트 **`4663`/`4670`** 기록 확인
  - **SQL Server 2022 & OPC UA `4840`:** `QC_Trace_Lab.dbo.InspectionLots` 5행·`sqlcmd` 조회·TCP `1433`(`SRV → DB` 허용 / `HQ_CORP → DB` 차단) 및 `SRV → YARD_OT:4840` 단방향 허용·역방향 차단 확인
  - **방화벽 전체 매트릭스 (`-Stage ALL`):** **`66/66 PASS`** (`0 FAIL`, `0 REFUSED`, WireGuard **`2/2 PASS`**; `CORP-MGMT-DOCKER` 미배치 상태의 `FW-09` 1건만 M4에서 확인), `tools/mask_check.ps1` **`0건`**
- **검증 증적 바로가기:**
  - [`M3_ALL` 종합 검증 요약 (`m3_all_summary_20261218-145646.json`)](./evidence/fw_matrix/m3_all_summary_20261218-145646.json)
  - [AD DS/DNS/NTP/RBAC/GPO 구성 로그 (`ad_directory_setup_20261217-203649.json`)](./evidence/ad_setup/ad_directory_setup_20261217-203649.json)
  - [7개 공유 폴더 RBAC 적용 로그 (`setup_shares_20261218-135215.json`)](./evidence/setup_shares/setup_shares_20261218-135215.json)
  - [7개 공유 폴더 ACL 불일치 0건 점검 (`acl_check_20261218-135854.json`)](./evidence/acl_check/acl_check_20261218-135854.json)
  - [`CORP-PC-001` GPO(`gpresult /r`) 및 RBAC 실접근 검증 (`pc_gpo_rbac_20261218-140117.json`)](./evidence/ad_verify/pc_gpo_rbac_20261218-140117.json)
  - [`HR_Finance` SACL 구성 및 보안 이벤트 `4663`/`4670` (`hr_security_events_20261218-140130.json`)](./evidence/hr_audit/hr_security_events_20261218-140130.json)
  - [`CORP-DB-01` SQL Server 2022 구성 및 `sqlcmd` 검증 (`sql_setup_20261217-213331.json`)](./evidence/sql_setup/sql_setup_20261217-213331.json)
  - [OPC UA `4840` 단방향 경로 및 역방향 차단 로그 (`opcua_check_20261218-145515.log`)](./evidence/opcua_check_20261218-145515.log)

## M4 (WO-06 전반) 실기 검증 현황

- **구축 구성:** `CORP-MGMT-DOCKER` (`10.10.10.15`, Ubuntu 24.04.5 + Docker Compose Uptime Kuma `:3001` 및 로컬 Webhook 수신기 `:8088`), `CORP-BK-01` (`10.10.10.20`, 도메인 비가입 `WORKGROUP` 유지 + `D:` 60GB `Backups` 볼륨 + `TrustedHosts` + Windows 작업 스케줄러 3종)
- **실기 검증 결과:**
  - **Uptime Kuma & Webhook 알림:** 7개 모니터(`FW-01` Ping, `DC-01` DNS/LDAP/SMB, `FS-01` WinRM, `DB-01` WinRM, `BK-01` Ping) 전체 온라인(7/7) 및 `TEST-Alert-Drill` 장애 알림 캡처 확인
  - **Pull 디스크 점검 (`disk_check_pull.ps1`):** `.NET DriveInfo` 기반 최소 권한(`CORP\svc_backup`) 조회 및 WinPS 5.1 SSH stderr 처리 개선 → 5개 서버 10개 볼륨 전부 **`[OK]` (`EXIT=0`)**
  - **Pull 파일·SQL 백업 (`backup_pull.ps1` / `backup_mssql.ps1`):** 비도메인 `CORP-BK-01`에서 7개 공유 폴더 + `icacls /save` ACL 스냅샷 **`SUCCESS`**, SQL `QC_Trace_Lab` 원격 FULL + `RESTORE VERIFYONLY` + SHA-256 일치 및 원격 스테이징 `.bak` 자동 삭제(`remoteStagingCleaned=true`) 확인
  - **방화벽 매트릭스 최종 완료 (`FW-09` & `:3001` 실기):** `FW-09` (`10.10.10.15 → 10.10.40.100:22` `ALLOW`) 및 실제 Uptime Kuma `:3001` 대상 `FW-21`/`FW-37` (`DENY`) 통과로 전체 **`67/67 (100%) PASS`**, `tools/mask_check.ps1` **`0건`**
- **검증 증적 바로가기:**
  - [Uptime Kuma 대시보드 7/7 정상 캡처 (`WO-06_kuma_dashboard_20261218.png`)](./evidence/WO-06_kuma_dashboard_20261218.png)
  - [Uptime Kuma 장애 알림 테스트 캡처 (`WO-06_kuma_alert_drill_20261218.png`)](./evidence/WO-06_kuma_alert_drill_20261218.png)
  - [전 서버 5대 Pull 디스크 점검 로그 (`disk_check_20261218-022848.json`)](./evidence/disk_check/disk_check_20261218-022848.json)
  - [7개 공유 폴더 + ACL Pull 백업 로그 (`backup_pull_daily_20261218-021659.json`)](./evidence/backup_pull/backup_pull_daily_20261218-021659.json)
  - [SQL Server `QC_Trace_Lab` Pull 백업·SHA-256 검증 로그 (`backup_mssql_pull_20261218-021823.json`)](./evidence/backup_mssql/backup_mssql_pull_20261218-021823.json)
  - [`M4_FINAL` `FW-09` 및 `:3001` 최종 검증 (`m4_kuma_fw_verify_20261218.json`)](./evidence/fw_matrix/m4_kuma_fw_verify_20261218.json)
  - [백업/점검 Windows 예약 작업 XML 템플릿 (`configs/scheduled_tasks/`)](./configs/scheduled_tasks/CORP-Pull-FileBackup-Daily.xml.example)

## M5 (WO-06 후반) 실기 검증 현황

- **실기 검증 결과:**
  - **DR-01 (파일서버 데이터·NTFS ACL):** 실측 RPO `48.1분` (≤ 24시간) / 실측 RTO **`11.8초 (0.20분)`** (≤ 30분) — `CAD_Release` 파일 SHA-256 및 `icacls /restore` 100% 일치, `check_share_acl.ps1` `EXIT=0`, `prod01` Release 읽기 허용·쓰기 차단·`CAD_Source` 거부 확인
  - **DR-02 (SQL Server 2022 `QC_Trace_Lab` DB):** 실측 RPO `56.2분` (≤ 24시간) / 실측 RTO **`9.3초 (0.16분)`** (≤ 45분) — `DROP TABLE` 후 조회 실패(`Exit=1`) 확인 → `CORP-BK-01` `.bak` SHA-256·`RESTORE VERIFYONLY`·`RESTORE DATABASE` 복원 → 5/5행 일치 및 `CORP-FS-01`(`SRV`) TCP `1433` SQL 조회 5행 확인
  - **DR-03 (`HQ_CORP ↔ SRV` 방화벽 오설정):** 실측 RPO **`0`** / 실측 RTO **`149.2초 (2.49분)`** (≤ 15분) — OPNsense `opt4 → opt2` 차단 주입 후 `CORP-PC-001` SMB/443 차단·Live View `,block,` 로그·Kuma Webhook 2건 확인 → 직전 `config.xml` SHA-256 원복 → 접속 정상화(`True,True,True`)
  - **보안/마스킹:** `tools/mask_check.ps1` **`0건`**
- **검증 증적 바로가기:**
  - [DR 리허설 런북 및 실측표 (`dr-runbook.md`)](./docs/dr-runbook.md)
  - [DR-01 파일서버 데이터·NTFS ACL 복원 로그 (`dr01_20261218.log`)](./evidence/dr01_20261218.log)
  - [DR-02 SQL Server `QC_Trace_Lab` DB 복원 로그 (`dr02_20261218.log`)](./evidence/dr02_20261218.log)
  - [DR-03 OPNsense `HQ_CORP ↔ SRV` 방화벽 복원 로그 (`dr03_20261218.log`)](./evidence/dr03_20261218.log)
  - [Uptime Kuma Webhook 알림 JSON (`kuma_webhook_alerts_20261218.json`)](./evidence/monitoring/kuma_webhook_alerts_20261218.json)

## M6 (`P2-17` ~ `P2-18` — 선택 확장 & 최종 패키징) 완료 현황

- **추가 구현 및 감사 결과:**
  - **AD 라이프사이클·SoD 자동화 (`P2-17`):** [`onboard_user.ps1`](./scripts/onboard_user.ps1) (`Onboard` / `Transfer` / `Offboard`) 구현 — 부서별 `G_*` 매핑, 특권 그룹 및 `G_IT`↔`G_Admin` 동시 보유 차단, 전배 시 기존 그룹 회수, 퇴사 시 `CorpDisabled` OU 이동·보호 계정 보호 + Pester 단위 테스트 7건 포함 전체 **86/86 PASS**
  - **최종 패키징 & 보안 감사 (`P2-18`):** [Phase 2 종합 아키텍처·실측 요약서 (`summary.md`)](./summary.md) 작성 완료, 전 저장소 `PSScriptAnalyzer` **0건** · `markdownlint-cli` **0건** · `tools/mask_check.ps1` **0건** · `gitleaks` **0건** · 마크다운 링크 정합성 최종 통과
- **핵심 산출물 바로가기:**
  - [Phase 2 종합 요약서 (`summary.md`)](./summary.md)
  - [AD 입·퇴사/전배 SoD 자동화 (`onboard_user.ps1`)](./scripts/onboard_user.ps1)
  - [Phase 2 Pester 단위 테스트 (`phase2_scripts.Tests.ps1`)](./tests/phase2_scripts.Tests.ps1)

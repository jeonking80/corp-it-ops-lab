# corp-it-ops-lab — Phase 2 Full Lab 종합 아키텍처·실측 요약서

> **검증 환경 고지:** 본 문서는 실제 기업 상용망이 아닌 **단일 PC 가상화 홈랩(Windows 11 Pro / Ryzen 7 5800X / 48GB RAM / Hyper-V, `2026-12-18 KST`)** 실기 검증 산출물입니다. 모든 설정 파일·캡처·로그는 마스킹 검사([`mask_check.ps1`](../tools/mask_check.ps1)) 및 시크릿 스캔(`gitleaks`)을 통과한 비식별 증적만 커밋했습니다.

---

## 1. 기존 포트폴리오 4종과의 인프라 연계

단일 사업장(본사 사무·현장/도크·보세창고)과 내부 DB·관리망을 OPNsense 8개 VLAN으로 분리해 기존 앱·AI·설비 포트폴리오가 놓이는 실제 사내 네트워크·보안·백업·복구 기반을 구현했습니다.

| 연계 포트폴리오 | 업무 영역 | `corp-it-ops-lab` 배치 구역 및 통제 정책 | 주요 증적·스크립트 |
| :--- | :--- | :--- | :--- |
| **TradeFlow AI** | 해외영업 자동화 (OCR/RAG/Mock ERP) | 사무망 `HQ_CORP` (`VLAN 30`) + 외근 `sales_vpn` (`10.10.99.10/32`) Split Tunnel, `Sales_Quotes` RBAC, 대외 API(HTTPS `443`) 통제 | [`Sales_Quotes` ACL](./expected_acl.json) · [`sales_vpn.conf.example`](./configs/wireguard/sales_vpn.conf.example) |
| **WMS Lite** | 보세창고 운영관리 SaaS | 창고망 `WH_BONDED` (`VLAN 50`, 도메인 비가입), 내부 DNS `53`·`SRV` 앱(`443`)·`WH_Bonded` 공유, 외부 인터넷 차단 | [`WH_BONDED` 매트릭스](./evidence/fw_matrix/fw_result_WH_BONDED_ALL_20261218-145517.json) |
| **QC Trace** | .NET 8 + SQL Server 2022 검사 이력 | 내부 DB망 `SRV_DB` (`VLAN 25`), `SRV → SRV_DB:1433`만 허용(`HQ_CORP → SRV_DB` 차단), `CORP-BK-01` Pull 백업 + `DR-02` 복원 | [`setup_m3_sql_server.ps1`](./scripts/setup_m3_sql_server.ps1) · [`dr02_20261218.log`](./evidence/dr02_20261218.log) |
| **HMI-MES** | OPC UA 설비 감시·제어 | 현장 OT망 `YARD_OT` (`VLAN 40`), 인터넷 전면 차단, `SRV → YARD_OT:4840`·`MGMT → OT:22`만 허용(역방향 차단) | [`opcua_check_20261218-145515.log`](./evidence/opcua_check_20261218-145515.log) |

---

## 2. 단일 사업장 3구역 세그멘테이션 & 8 VLAN 토폴로지

OPNsense(`CORP-FW-01`, 26.7) 1대에 WAN(`CORP-WAN-NAT`) + 802.1Q Trunk(`CORP-LAB-TRUNK`, `10,20,25,30,40,50,60`) + WireGuard(`wg0`, `VLAN 99`)를 구성하고, Hyper-V VM 8대를 48GB 호스트에 동시 배치했습니다([`topology.md`](./docs/topology.md)).

```text
                       [ Host PC Win11 Pro / Hyper-V 48GB RAM ]
                                          |
                              [ CORP-WAN-NAT (192.168.150.0/24) ]
                                    |                    |
                  [WAN hn0 .2]      |                    +---> [WireGuard Peers]
             +--------------------------+                        - sales_vpn (10.10.99.10)
             | OPNsense 26.7 CORP-FW-01 |                        - admin_vpn (10.10.99.2)
             |  Gen2 / SecureBoot OFF   |
             +--------------------------+
                          | [LAN hn1: 802.1Q Trunk (CORP-LAB-TRUNK)]
                          |
    +---------------------+-----------------------------------------------+
    |-- VLAN 10 MGMT       (10.10.10.0/24) : CORP-MGMT-DOCKER (.15, Kuma :3001 + Webhook :8088)
    |                                        CORP-BK-01 (.20, 비가입 WORKGROUP Pull 백업)
    |-- VLAN 20 SRV        (10.10.20.0/24) : CORP-DC-01 (.10, AD DS/DNS/NTP/LDAPS 636)
    |                                        CORP-FS-01 (.20 + .30/.40, 7공유 + HTTPS 443)
    |-- VLAN 25 SRV_DB     (10.10.25.0/24) : CORP-DB-01 (.10, SQL Server 2022 Dev, D:\SQLBackups)
    |-- VLAN 30 HQ_CORP    (10.10.30.0/24) : CORP-PC-001 (.177 DHCP, Win11 Pro + vTPM, 도메인 가입)
    |-- VLAN 40 YARD_OT    (10.10.40.0/24) : CORP-TEST-LNX (.100, OPC UA 4840 리스너 / 전환 검증)
    |-- VLAN 50 WH_BONDED  (10.10.50.0/24) : CORP-TEST-LNX VLAN 50 전환 (비가입 WMS 단말)
    +-- VLAN 60 GUEST_WIFI (10.10.60.0/24) : CORP-TEST-LNX VLAN 60 전환 (1.1.1.1 DNS만 허용)
```

### 비도메인 격리 및 호스트 경량화 설계 근거

- **`CORP-BK-01` (`VLAN 10`, `WORKGROUP`):** `MGMT → DC` 규칙(`53/389/445/5985`)만으로 Kerberos/동적 RPC 도메인 가입을 열어주지 않으면서, 도메인 침해 시 백업 저장소가 함께 장악되는 위험을 차단했습니다(`TrustedHosts` + `CORP\svc_backup` 최소 권한 WinRM/SMB Pull).
- **`CORP-TEST-LNX` (1GB Alpine Linux):** Hyper-V `Set-VMNetworkAdapterVlan -Access -VlanId <40|50|60>` 전환으로 현장 OT·보세창고·게스트 3개 구역을 단일 경량 VM으로 실기 검증했습니다([`run_m2_base_verify.ps1`](./scripts/run_m2_base_verify.ps1)).

---

## 3. 방화벽 매트릭스 `67/67 (100%) PASS` 핵심 검증 결과

[`configure_opnsense.py`](./scripts/configure_opnsense.py)로 8개 VLAN, Dnsmasq DHCP Option 6(4개 대역), WireGuard Split Tunnel 피어 2개, `[CORP-LAB]` 규칙 54개를 멱등 반영한 뒤 단계별로 실기 검증했습니다([`firewall-rules.md`](./docs/firewall-rules.md), [`config.masked.xml`](./configs/opnsense/config.masked.xml)).

| 검증 단계 | 대상 | 실측 결과 | 핵심 검증 항목 및 증적 |
| :---: | :--- | :---: | :--- |
| **M2 (`WO-04`)** | 기반망·DHCP·WireGuard | **`39/39 PASS`** | DHCP Option 6 **`4/4`**, WireGuard `sales_vpn`·`admin_vpn` Split Tunnel **`2/2`**, `GUEST_WIFI` 사내망 차단 [`m2_base_summary`](./evidence/fw_matrix/m2_base_summary_20261218-124856.json) |
| **M3 (`WO-05`)** | 전 구역 + AD·DB·OPC UA (`-Stage ALL`) | **`66/66 PASS`** (`0 FAIL`, `0 REFUSED`) | `SRV → YARD_OT:4840` 허용 / 역방향 차단, `HQ_CORP → DB:1433` 차단 / `SRV → DB:1433` 허용, WireGuard **`2/2`** [`m3_all_summary`](./evidence/fw_matrix/m3_all_summary_20261218-145646.json) |
| **M4 (`WO-06`)** | `CORP-MGMT-DOCKER` 실기 완료 | **`67/67 (100%) PASS`** | `FW-09` (`10.10.10.15 → 10.10.40.100:22` `ALLOW`) + Kuma `:3001` 차단(`FW-21`, `FW-37` `DENY`) [`m4_kuma_fw_verify`](./evidence/fw_matrix/m4_kuma_fw_verify_20261218.json) |

- **시각·로그 증적:** [OPNsense Live View 차단 캡처](./evidence/WO-04_opnsense_liveview_20261218.png) · [Live View 차단 로그](./evidence/fw_matrix/opnsense_liveview_blocks_20261218.log) · [WireGuard 핸드셰이크 캡처](./evidence/WO-04_wireguard_status_20261218.png)

---

## 4. AD(`corp.internal`) · 7공유 RBAC · SoD · SACL · 라이프사이클 자동화

- **AD DS & GPO (`CORP-DC-01`):** `corp.internal` 승격, 외부 DNS 포워더(`1.1.1.1`), 외부 NTP(`time.cloudflare.com`), 보안 그룹 6개(`G_IT`, `G_Sales`, `G_Design`, `G_Prod`, `G_WH`, `G_Admin`), SoD 검증(`it_daily ∉ Domain Admins`), GPO `CORP-Baseline-Workstation` 배포 및 `CORP-PC-001` `gpresult /r` 적용 확인([`ad_directory_setup`](./evidence/ad_setup/ad_directory_setup_20261217-203649.json), [`pc_gpo_rbac`](./evidence/ad_verify/pc_gpo_rbac_20261218-140117.json)).
- **7개 공유폴더 RBAC & `HR_Finance` SACL 감사:** [`setup_shares.ps1`](./scripts/setup_shares.ps1) + [`enable_hr_audit.ps1`](./scripts/enable_hr_audit.ps1) 적용 후 `check_share_acl.ps1` **불일치 `0건`**([`acl_check`](./evidence/acl_check/acl_check_20261218-135854.json)), `CORP-PC-001` 실접근 **5/5 PASS**, `HR_Finance` 접근·권한 변경 보안 이벤트 **`4663`/`4670`** 기록 확인([`hr_security_events`](./evidence/hr_audit/hr_security_events_20261218-140130.json)).
- **AD 계정 라이프사이클·SoD 가드 ([`onboard_user.ps1`](./scripts/onboard_user.ps1)):** `Onboard` / `Transfer` / `Offboard` 3개 액션을 지원하며 부서별 1:1 `G_*` 매핑, 특권 그룹(`Domain Admins` 등) 자동 차단, `G_IT`↔`G_Admin` 동시 보유 차단, 전배 시 기존 `G_*` 자동 회수(권한 누적 방지), 퇴사 시 `CorpDisabled` OU 이동·비활성화·보호 계정(`Administrator`, `krbtgt`, `svc_backup`) 삭제 차단을 수행합니다.

---

## 5. 모니터링(Uptime Kuma 7/7 + Webhook) & 비도메인 Pull 백업

- **중앙 모니터링 (`CORP-MGMT-DOCKER`, `10.10.10.15`):** Uptime Kuma([`docker-compose.mgmt.yml.example`](./configs/docker-compose.mgmt.yml.example))에서 `FW-01`, `DC-01`(DNS/LDAP/SMB), `FS-01`(WinRM), `DB-01`(WinRM), `BK-01` **7/7 온라인** 감시 및 로컬 Webhook 수신기(`:8088`) 장애 알림 수신 확인([대시보드 캡처](./evidence/WO-06_kuma_dashboard_20261218.png) · [알림 드릴 캡처](./evidence/WO-06_kuma_alert_drill_20261218.png) · [Webhook JSON](./evidence/monitoring/kuma_webhook_alerts_20261218.json)).
- **Pull 디스크 점검 ([`disk_check_pull.ps1`](./scripts/disk_check_pull.ps1)):** `SRV → MGMT` 차단 상태를 유지한 채 `CORP-BK-01`에서 `CORP\svc_backup` 최소 권한으로 Windows 4대(`.NET DriveInfo`) + Linux 1대(SSH `df`) 총 **5대 서버 10개 볼륨 `[OK]` (`EXIT=0`)** 확인([`disk_check`](./evidence/disk_check/disk_check_20261218-022848.json)).
- **Pull 파일·DB 백업 & 보존 정책:**
  - **파일 + ACL 백업 ([`backup_pull.ps1`](./scripts/backup_pull.ps1)):** 7개 공유 + WinRM 원격 `icacls /save` 스냅샷 인출 완료(`.backup_complete.json` 마커 기준 Daily 7 / Weekly 4 회전, [`backup_pull_daily`](./evidence/backup_pull/backup_pull_daily_20261218-021659.json)).
  - **SQL Server Pull 백업 ([`backup_mssql.ps1`](./scripts/backup_mssql.ps1)):** `QC_Trace_Lab` 원격 `BACKUP DATABASE` + `RESTORE VERIFYONLY` + SMB 인출 + SHA-256 일치 확인 후 원격 스테이징 `.bak` 자동 정리(`remoteStagingCleaned=true`, [`backup_mssql_pull`](./evidence/backup_mssql/backup_mssql_pull_20261218-021823.json)).
  - **예약 작업 템플릿:** [`CORP-Pull-DiskCheck.xml.example`](./configs/scheduled_tasks/CORP-Pull-DiskCheck.xml.example) · [`CORP-Pull-FileBackup-Daily.xml.example`](./configs/scheduled_tasks/CORP-Pull-FileBackup-Daily.xml.example) · [`CORP-Pull-SqlBackup-Daily.xml.example`](./configs/scheduled_tasks/CORP-Pull-SqlBackup-Daily.xml.example)

---

## 6. DR-01 ~ DR-03 실측 RTO/RPO 종합표

전 VM `*_M4_ready` 체크포인트 생성 후 실제 장애를 주입하고 복구·재검증 완료까지 `T0 → T_end`를 실측했습니다([`dr-runbook.md`](./docs/dr-runbook.md)).

| 시나리오 | 장애 주입 내용 | 목표 RPO / RTO | 실측 RPO / RTO | 핵심 복구·이중 검증 결과 | 증적 로그 |
| :---: | :--- | :---: | :---: | :--- | :--- |
| **DR-01** (파일·NTFS ACL) | `CAD_Release` 파일 삭제 + ACE 훼손 | 24시간 / ≤ 30분 | `48.1분` / **`11.8초 (0.20분)`** | `CORP-BK-01` 스냅샷 복원 + 상위 폴더 기준 `icacls /restore` 일치, `check_share_acl.ps1` `EXIT=0`, `prod01` Release 읽기·쓰기 차단·`CAD_Source` 거부 | [`dr01_20261218.log`](./evidence/dr01_20261218.log) |
| **DR-02** (SQL `QC_Trace_Lab`) | `DROP TABLE dbo.InspectionLots` (`Exit=1`) | 24시간 / ≤ 45분 | `56.2분` / **`9.3초 (0.16분)`** | `.bak` SHA-256·`VERIFYONLY`·`RESTORE DATABASE`(538 pages) 복원 → 5/5행 일치 + `CORP-FS-01(SRV)` TCP `1433` SQL 조회 5행 확인 | [`dr02_20261218.log`](./evidence/dr02_20261218.log) |
| **DR-03** (`HQ_CORP↔SRV` FW) | OPNsense `opt4→opt2` 상단 차단 규칙 주입 | 0 / ≤ 15분 | **`0`** / **`149.2초 (2.49분)`** | `CORP-PC-001` SMB/443 차단 확인 + Live View `,block,` 로그·Kuma Webhook 2건 → 직전 `config.xml` SHA-256 원복 → 접속 정상화(`True,True,True`) | [`dr03_20261218.log`](./evidence/dr03_20261218.log) |

---

## 7. 실기 중 발견·해결한 핵심 트러블슈팅 6건

1. **OPNsense 26.7 MVC 방화벽 스키마·WireGuard 148B 무응답:** 구형 `<filter><rule>` 대신 `OPNsense/Firewall/Filter/rules` MVC XML + `interface` 명(`opt1..opt8`)·`protocol: any` 전환 및 WAN `hn0` TCP/UDP `51820` 명시 허용 규칙 추가로 67/67 통과를 달성했습니다.
2. **MGMT VLAN 10 HTTPS-only 정책과 Ubuntu 패키지 설치:** `MGMT`에서 HTTP `80`이 차단되도록 설계되어 Subiquity/APT 기본 미러가 실패했으며, 설치 미러 및 `ubuntu.sources`(`noble-security` 포함)를 `https://mirror.kakao.com/ubuntu`로 전환해 최소 허용 정책을 유지한 채 해결했습니다.
3. **`CORP-BK-01` Win32-OpenSSH 키 포맷 오류 & WinPS 5.1 SSH stderr 중단:** PowerShell 변수 이스케이프로 손상된 키를 Ubuntu 측 `ssh-keygen -t ed25519`로 재생성(ACL `Administrators/SYSTEM` 제한)하고, [`disk_check_pull.ps1`](./scripts/disk_check_pull.ps1)의 `ssh`/`df` 호출을 `$ErrorActionPreference = 'Continue'` 및 헤더·경고 필터링으로 보강했습니다.
4. **비관리자 `CORP\svc_backup`의 `Win32_LogicalDisk` WMI `Access denied`:** 3대 Windows 서버의 WMI 네임스페이스 보안 ACL을 넓히는 대신 [`disk_check_pull.ps1`](./scripts/disk_check_pull.ps1) 원격 프로브를 `.NET [System.IO.DriveInfo]::GetDrives()`로 교체해 `Remote Management Users` 최소 권한만으로 5/5 서버 `EXIT=0`을 달성했습니다.
5. **SQL Server 2022 `RESTORE VERIFYONLY` 최소 권한(`master` DB 컨텍스트):** `GRANT CREATE ANY DATABASE` 실행 전 `USE master` 전환을 누락해 발생한 권한 오류를 수정하고, `CORP\svc_backup`에게 `db_backupoperator` + `D:\SQLBackups` NTFS Modify를 부여해 원격 Pull + 검증 후 정리를 자동화했습니다([`setup_m3_sql_server.ps1`](./scripts/setup_m3_sql_server.ps1)).
6. **Windows SMB 세션 캐시와 `CAD_Source` 차단 검증(`DR-01`):** `net use \\CORP-FS-01\CAD_Source /user:CORP\prod01` 명령 자체는 세션 수립 코드 `0`을 반환하나 실제 디렉터리 열람(`Get-ChildItem`) 단계에서 `액세스가 거부되었습니다(SessionSourceBlocked=True)`로 차단됨을 격리 세션 재검증으로 확정했습니다([`dr01_20261218.log`](./evidence/dr01_20261218.log)).

---

## 8. 자동화 스크립트 인벤토리 & CI·보안 검증 현황

| 구분 | 주요 산출물 |
| :--- | :--- |
| **네트워크/호스트** | [`provision_hyperv_phase2.ps1`](./scripts/provision_hyperv_phase2.ps1) · [`configure_opnsense.py`](./scripts/configure_opnsense.py) · [`run_m2_base_verify.ps1`](./scripts/run_m2_base_verify.ps1) · [`run_m3_svc_verify.ps1`](./scripts/run_m3_svc_verify.ps1) · [`test_connectivity.ps1`](./tests/test_connectivity.ps1) / [`.sh`](./tests/test_connectivity.sh) |
| **AD / 공유 / DB / 라이프사이클** | [`setup_m3_ad_domain.ps1`](./scripts/setup_m3_ad_domain.ps1) · [`setup_shares.ps1`](./scripts/setup_shares.ps1) · [`enable_hr_audit.ps1`](./scripts/enable_hr_audit.ps1) · [`setup_m3_sql_server.ps1`](./scripts/setup_m3_sql_server.ps1) · [`onboard_user.ps1`](./scripts/onboard_user.ps1) |
| **모니터링 / 백업 / 보존** | [`disk_check_pull.ps1`](./scripts/disk_check_pull.ps1) · [`backup_pull.ps1`](./scripts/backup_pull.ps1) · [`backup_mssql.ps1`](./scripts/backup_mssql.ps1) · [`retention_helper.ps1`](./scripts/retention_helper.ps1) |
| **CI·테스트·보안 감사** | `PSScriptAnalyzer` **0건** · `Pester` **86/86 PASS** (Phase 1 `31` + Phase 2 `27` + Hyper-V `19` + Masking `9`) · `unittest` **3/3 OK** · `markdownlint-cli` **0건** · `mask_check.ps1` **0건** · `gitleaks` **0건** |

> 상세 실행 이력 및 마일스톤별 PR 기록은 [`README.md`](../README.md) · [`phase2-full/README.md`](./README.md) · [`execution-plan.md`](../execution-plan.md)에서 확인할 수 있습니다.

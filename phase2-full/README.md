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

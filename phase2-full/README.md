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

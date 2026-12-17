# Phase 2 Full Lab — 단일 사업장 3구역 세그멘테이션·AD·백업·DR

OPNsense 방화벽과 VLAN 8개(`MGMT`, `SRV`, `SRV_DB`, `HQ_CORP`, `YARD_OT`, `WH_BONDED`, `GUEST_WIFI`, `WG_VPN`)를 단일 PC 가상화 환경(Hyper-V / Proxmox)에 구축하고, 방화벽 매트릭스 검증·AD/공유폴더/SACL·Pull 백업·DR 3건을 실측하는 단계입니다.

## 디렉터리 구성

- `docs/`: 토폴로지, OPNsense 입력 순서 방화벽 규칙표, DR 런북, 작업지시서 (`WO-04.md` ~ `WO-06.md`)
- `configs/`: 마스킹된 `config.masked.xml` 및 `*.example` 예시 파일만 커밋
- `scripts/`: AD 공유폴더 구성, `HR_Finance` SACL 감사, Pull 디스크 점검·파일/SQL 백업 스크립트
- `tests/`: 방화벽 테스트 매트릭스(`fw_test_matrix.csv`) 및 연결 점검 스크립트(`test_connectivity.ps1`/`.sh`)
- `evidence/`: 매트릭스 결과, 도메인 가입·GPO·SACL 캡처, DR-01~03 복구 로그 (마스킹 점검 통과 후 커밋)

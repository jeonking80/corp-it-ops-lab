# Phase 1 MVP — 2 VM 로컬 계정 완결형 장애 대응 데모

도메인 컨트롤러(DC) 없이 Windows 2 VM(`CORP-PC-001`, `CORP-FS-01`)과 로컬 계정(`prod01`, `design01`)만으로 **"생산팀 배포 도면(`CAD_Release`) 접근 불가"** 장애를 끝까지 해결하고 증적을 남기는 단계입니다.

## 디렉터리 구성

- `diagnose_access.ps1`: 클라이언트(`CORP-PC-001`) 측 5단계 진단 스크립트 (종료 코드 `0/10/20/30/40`, JSON 로그 출력)
- `expected_acl.json`: `CAD_Release` / `CAD_Source` SMB 공유 권한 및 NTFS 권한 기대 매트릭스
- `scripts/`: 서버·클라이언트 초기 구성(`lab_setup.ps1`), ACL 비교(`check_share_acl.ps1`), 장애 주입(`inject_fault.ps1`), 원상 복구(`reset_lab.ps1`)
- `docs/`: 로컬 실행용 작업지시서 (`WO-01.md` ~ `WO-03.md`)
- `evidence/`: 검증 JSON 로그 및 3장면 캡처 (마스킹 점검 통과 후 커밋)
- `incident_report_INC-2026-001.md`: 1페이지 모의 장애 조치 보고서

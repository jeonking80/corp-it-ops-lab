# 모의 장애 조치 보고서 — [INC-2026-001] 생산팀 배포 도면 접근 불가

> **상태:** 템플릿 (P1-07 본 촬영 완료 후 `__` 항목을 실측값으로 채워 완성)

- **재현 일시 / 계정 / 단말:** `YYYY-MM-DD HH:MM` / `prod01` (로컬) / `CORP-PC-001`
- **해결 소요 시간 (모의 장애 복구 실측):** `__`분 (진단 `__`분 + 권한 확인·복구 `__`분 + 재로그인/세션 초기화·검증 `__`분)
- **편집된 시연 영상 길이:** `__`분 `__`초 *(실측 해결 시간과 별도 표기)*
- **증적 파일:** `evidence/scene1_*.png`, `evidence/scene2_*.png`, `evidence/scene3_*.png`, `evidence/diag_*.json`

---

## 1. 진단 결과 (`diagnose_access.ps1` + 서버 점검)

- **게이트웨이 Ping (`10.10.30.1`):** `[정상 / 이상 상세]`
- **이름 해석 (`CORP-FS-01` → `10.10.30.20`):** `[정상 / 이상 상세]`
- **TCP `445` 응답 (`10.10.30.20:445`):** `[정상 / 이상 상세]`
- **클라이언트 공유 접근 응답 (`\\CORP-FS-01\CAD_Release`):** `[UnauthorizedAccessException / 종료 코드 30 — 원인 C 후보]`
- **`CORP-FS-01` SMB 공유 권한 vs. NTFS 파일 권한 (`check_share_acl.ps1`):**
  - **SMB 공유 권한 (`CAD_Release`):** `[Administrators: Full / design01: Change / prod01: Read — 정상]`
  - **NTFS 파일 권한 (`D:\Shares\CAD_Release`):** `[상속 해제 확인, prod01 ReadAndExecute 누락 1건 검출]`
- **확정 원인:** `\\CORP-FS-01\CAD_Release` NTFS 파일 권한에서 생산팀(`prod01`) 읽기(`ReadAndExecute`) 권한 누락

---

## 2. AI 진단 보조 및 최종 인간 판단

- **AI가 제시한 가설/점검 순서:** `[비식별 진단 JSON 로그 기반 AI 제안 요약 기입]`
- **사람이 채택·배제한 근거:** `[최소 권한 원칙에 따라 누락된 CAD_Release NTFS 읽기 권한 1건만 복구하고, Everyone 추가·상속 재활성화·CAD_Source 권한 확대 등 과다 권한 제안은 배제]`

---

## 3. 조치 및 이중 검증

- **조치:** `D:\Shares\CAD_Release` NTFS에 `prod01` `ReadAndExecute` 권한 1건 복구 → `CORP-PC-001`에서 `net use * /delete /y` 및 재로그인 수행
- **검증 (`prod01`):**
  - `\\CORP-FS-01\CAD_Release` 열람: `[성공 / 실패]`
  - `\\CORP-FS-01\CAD_Source` 접근: `[거부 유지 / 이상]`
- **서버 ACL 재점검 (`check_share_acl.ps1`):** `[불일치 0건 확인]`
- **백업 복원 (선택, P1-08):** `[미수행 / 수행 시 icacls /save·/restore 결과 및 권한 일치 여부 기입]`

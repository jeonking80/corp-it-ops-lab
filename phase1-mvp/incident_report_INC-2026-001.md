# 모의 장애 조치 보고서 — [INC-2026-001] 생산팀 배포 도면 접근 불가

> **상태:** 실기 검증 완료 (`2026-12-18 KST`, 단일 PC Windows 11 Pro / Hyper-V 2 VM: `CORP-FS-01` + `CORP-PC-001`)

- **재현 일시 / 계정 / 단말:** `2026-12-18 09:47 KST` / `prod01` (로컬 일반 사용자) / `CORP-PC-001` (`10.10.30.101`)
- **해결 소요 시간 (모의 장애 복구 실측):**
  - **명령·조치 순수 실측:** **약 14.7초** — 클라이언트 5단계 진단 `4.0초` (`4,034ms`, [`diag_20261218-094712.json`](./evidence/diag_20261218-094712.json)) + 서버 ACL 분리 점검·최소 복구·재검증 `6.5초` ([`acl_check_20261218-094830.json`](./evidence/acl_check_20261218-094830.json) → [`acl_check_20261218-094833.json`](./evidence/acl_check_20261218-094833.json)) + 세션 초기화·이중 검증 `4.2초` (`4,185ms`, [`diag_20261218-095146.json`](./evidence/diag_20261218-095146.json))
  - **캡처 저장 대기 포함 전체 시연 경과:** **10분 52초 (`651.6초`)** (장면 1 캡처·클라이언트 진단 `388.9초` + 서버 분리 점검·복구 `6.5초` + 장면 2·3 캡처·검증 `256.2초`)
- **편집된 시연 영상 길이:** 미촬영 (핵심 3장면 캡처 및 타임스탬프 JSON 로그로 대체, 원본 영상 미커밋 정책 준수)
- **증적 파일:**
  - **핵심 3장면 캡처:** [장면 1 (액세스 거부)](./evidence/scene1_access_denied_20261218.png) · [장면 2 (원인 분리 및 최소 복구)](./evidence/scene2_diagnose_and_fix_20261218.png) · [장면 3 (이중 검증)](./evidence/scene3_double_verify_20261218.png)
  - **실측 JSON 로그:** [`diag_20261218-094712.json`](./evidence/diag_20261218-094712.json), [`diag_20261218-095146.json`](./evidence/diag_20261218-095146.json), [`acl_check_20261218-094830.json`](./evidence/acl_check_20261218-094830.json), [`acl_check_20261218-094833.json`](./evidence/acl_check_20261218-094833.json), [`acl_check_20261218-095252.json`](./evidence/acl_check_20261218-095252.json)
  - **3원인 분기 사전 검증 (`WO-02`):** [`evidence/verify/`](./evidence/verify/) (`0` / `10` / `20` / `30` 전 분기 및 서버 ACL `0` / `1` / `0`)

---

## 1. 진단 결과 (`diagnose_access.ps1` + 서버 점검)

- **게이트웨이 Ping (`10.10.30.1`):** 정상 (`1,074ms` 응답)
- **이름 해석 (`CORP-FS-01` → `10.10.30.20`):** 정상 (`25ms`, `hosts` 매핑 기대 IP와 일치)
- **TCP `445` 응답 (`10.10.30.20:445`):** 정상 (`796ms`, SMB 수신 확인)
- **클라이언트 공유 접근 응답 (`\\CORP-FS-01\CAD_Release`):** 실패 (`11ms`, `System.UnauthorizedAccessException`, 종료 코드 `30` — `CAUSE_C_PERMISSION_CANDIDATE`)
- **`CORP-FS-01` SMB 공유 권한 vs. NTFS 파일 권한 (`check_share_acl.ps1`):**
  - **SMB 공유 권한 (`CAD_Release`):** 정상 (`BUILTIN\Administrators: Full`, `CORP-FS-01\design01: Change`, `CORP-FS-01\prod01: Read`)
  - **NTFS 파일 권한 (`D:\Shares\CAD_Release`):** `InheritanceEnabled=False` 확인, **`NTFS: [CAD_Release] prod01 ReadAndExecute 누락 또는 불일치` 1건 검출** (`acl_check_20261218-094830.json`)
- **확정 원인:** `\\CORP-FS-01\CAD_Release`의 SMB 공유 권한은 정상 유지된 상태에서 NTFS 파일 시스템 권한(`D:\Shares\CAD_Release`)의 `prod01` `ReadAndExecute` ACE만 누락됨

### 사전 분기 검증 요약 (`WO-02`)

| 검증 항목 | 주입 원인 | 클라이언트 종료 코드 (`CauseCode`) | 증적 파일 |
| :--- | :--- | :---: | :--- |
| 정상 베이스라인 | 없음 | `0` (`OK`) | [`diag_20261218-092921.json`](./evidence/verify/diag_20261218-092921.json) |
| **원인 A** | 클라이언트 `hosts` 오설정 (`10.10.30.99`) | `10` (`CAUSE_A_DNS`) | [`diag_20261218-093127.json`](./evidence/verify/diag_20261218-093127.json) |
| **원인 B** | 서버 인바운드 `TCP 445` 방화벽 차단 | `20` (`CAUSE_B_TCP445`) | [`diag_20261218-093301.json`](./evidence/verify/diag_20261218-093301.json) |
| **원인 C (메인)** | `D:\Shares\CAD_Release` NTFS `prod01` 누락 | `30` (`CAUSE_C_PERMISSION_CANDIDATE`) | [`diag_20261218-093850.json`](./evidence/verify/diag_20261218-093850.json) |

---

## 2. AI 진단 보조 및 최종 인간 판단

- **AI가 제시한 가설/점검 순서:** 비식별 진단 JSON([`diag_20261218-094712.json`](./evidence/diag_20261218-094712.json))에서 1~3단계(게이트웨이 `1,074ms` · 이름 해석 `25ms` · TCP `445` `796ms`) 통과 및 4단계 `UnauthorizedAccessException`을 확인해, 네트워크/방화벽 장애가 아닌 **공유·NTFS 권한 불일치**를 최우선 가설로 제시함. 후속 조치 후보로 ① 누락 주체 단건 복구, ② 임시 `Everyone` 읽기 또는 상속 복구, ③ 기준 매트릭스 전체 재적용을 함께 제안함.
- **사람이 채택·배제한 근거:**
  - **채택:** `check_share_acl.ps1`으로 SMB(`prod01: Read` 정상)와 NTFS(`prod01 ReadAndExecute` 누락)를 분리 확인한 뒤, **최소 권한 원칙**에 따라 `D:\Shares\CAD_Release`에만 `prod01:(OI)(CI)RX` 1건만 복구.
  - **배제:** `Everyone`·`BUILTIN\Users` 추가 및 NTFS 상속 재활성화는 원도면(`CAD_Source`)까지 권한이 확장될 위험이 있으므로 배제함.
  - **실기 중 추가 보완:** Windows PowerShell 5.1의 `-File` 실행 시 `param(...)` 기본값 블록에서 `$PSScriptRoot`가 비어 `Join-Path` 인자 오류가 발생하는 현상을 실기에서 발견하여, [`check_share_acl.ps1`](./scripts/check_share_acl.ps1), [`lab_setup.ps1`](./scripts/lab_setup.ps1), [`reset_lab.ps1`](./scripts/reset_lab.ps1)의 기본 경로 해석을 엔트리포인트 본문으로 이동하고 회귀 테스트를 추가함.

---

## 3. 조치 및 이중 검증

- **조치:** `CORP-FS-01`에서 `icacls "D:\Shares\CAD_Release" /grant "prod01:(OI)(CI)RX"` 1건 복구 후 `CORP-PC-001`(`prod01` 세션)에서 `net use * /delete /y` 및 진단 재실행
- **검증 (`prod01`):**
  - `\\CORP-FS-01\CAD_Release` 열람: **성공** (`hull_block_A101_rev3_RELEASE.pdf.txt` 확인, `ExitCode : 0`, [`diag_20261218-095146.json`](./evidence/diag_20261218-095146.json))
  - `\\CORP-FS-01\CAD_Source` 접근: **거부 유지** (`액세스가 거부되었습니다`, [장면 3 캡처](./evidence/scene3_double_verify_20261218.png))
- **서버 ACL 재점검 (`check_share_acl.ps1`):** **불일치 `0건` 확인** ([`acl_check_20261218-094833.json`](./evidence/acl_check_20261218-094833.json))
- **백업 복원 (선택, P1-08):** **수행 완료** — `icacls "D:\Shares\CAD_Release" /save "D:\Shares\acl_backup.txt" /t` 저장 후 `prod01` ACE를 삭제하고 상위 폴더 기준 `icacls "D:\Shares" /restore "D:\Shares\acl_backup.txt"` 실행, 이후 `check_share_acl.ps1` 재점검 결과 **불일치 `0건` 일치 확인** ([`acl_check_20261218-095252.json`](./evidence/acl_check_20261218-095252.json))

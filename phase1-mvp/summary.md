# corp-it-ops-lab — Phase 1 MVP 면접용 2페이지 요약서

> **검증 환경 고지:** 본 문서는 실제 기업 상용망이 아닌 **단일 PC 가상화 홈랩(Windows 11 Pro / Hyper-V, `2026-12-18 KST`)** 실기 검증 산출물입니다. 기존 앱·AI·설비 포트폴리오 4종(**TradeFlow AI**, **WMS Lite**, **QC Trace**, **HMI-MES**)을 지탱하는 **사내 IT 인프라·헬프데스크 운영 역량**을 보완하기 위해 구축했습니다.

---

## Page 1 — 2 VM 최소 구성 · 권한 분리표 · 핵심 3장면

### 1.1 2 VM 최소 구성 및 네트워크 (`WO-01`)

| 구성 요소 | 호스트명 / 스위치 | IP / 대역 | OS · 주요 설정 | 역할 |
| :--- | :--- | :--- | :--- | :--- |
| 가상 스위치 | `CORP-P1-NAT` | `10.10.30.0/24` (GW `.1`) | Hyper-V Internal + WinNAT | Phase 1 격리 NAT 네트워크 |
| 파일 서버 | `CORP-FS-01` | `10.10.30.20` | Windows Server 2022 평가판, `D:\Shares` (NTFS) | 배포·원본 도면 공유, 로컬 계정 `prod01`·`design01` |
| 직원 PC | `CORP-PC-001` | `10.10.30.101` | Windows 11 Pro + vTPM, `hosts` 매핑(`D-02`) | 피해 단말(`prod01`), Pass-through 인증(`D-03`) |

```text
  [ Host Win11 Pro / Hyper-V: CORP-P1-NAT (10.10.30.1/24) ]
             |                                |
    +--------------------+           +--------------------+
    |    CORP-PC-001     |           |     CORP-FS-01     |
    |    10.10.30.101    | -- SMB -> |    10.10.30.20     |
    |  계정: prod01      |  TCP 445  | \CAD_Release (허용) |
    |  diagnose_access   |           | \CAD_Source  (차단) |
    +--------------------+           +--------------------+
```

### 1.2 SMB 공유 권한 vs. NTFS 권한 분리표 (`D-04`, `D-05`)

상속된 `BUILTIN\Users: Read`가 남으면 장애 재현과 원본 보호가 모두 무력화되므로 두 공유 폴더 모두 **NTFS 상속을 해제(`InheritanceEnabled=False`)** 하고 명시 권한만 부여했습니다([`expected_acl.json`](./expected_acl.json)).

| 공유 경로 (`실제 경로`) | 상속 · 금지 주체 | SMB 공유 권한 (`Share`) | NTFS 파일 권한 (`NTFS`) | 장애 주입(`원인 C`) |
| :--- | :--- | :--- | :--- | :--- |
| `\\CORP-FS-01\CAD_Release` (`D:\Shares\CAD_Release`) | 상속 해제 / 금지: `BUILTIN\Users`, `Everyone` | `Administrators: Full`, `design01: Change`, `prod01: Read` | `SYSTEM: FullControl`, `Administrators: FullControl`, `design01: Modify`, `prod01: ReadAndExecute` | **NTFS `prod01` ACE만 제거** (SMB `prod01: Read` 유지) |
| `\\CORP-FS-01\CAD_Source` (`D:\Shares\CAD_Source`) | 상속 해제 / 금지: `BUILTIN\Users`, `Everyone`, `prod01` | `Administrators: Full`, `design01: Change` | `SYSTEM: FullControl`, `Administrators: FullControl`, `design01: Modify` | 변경 없음 (`prod01` 차단 유지 확인용) |

### 1.3 결정적 3장면 실기 캡처 (`WO-03`)

- **장면 1 — 실패 재현:** `prod01` 로그인 상태에서 `\\CORP-FS-01\CAD_Release` 열기 실패(`액세스 거부`)를 확인합니다.

![장면 1 — prod01 배포 도면 접근 거부](./evidence/scene1_access_denied_20261218.png)

- **장면 2 — 원인 분리 및 최소 복구:** 서버에서 [`check_share_acl.ps1`](./scripts/check_share_acl.ps1)로 SMB 정상 / NTFS `prod01 ReadAndExecute` 누락 `1건`을 분리 검출한 뒤, `icacls "D:\Shares\CAD_Release" /grant "prod01:(OI)(CI)RX"` 1건만 복구하고 `불일치 0건`을 확인합니다.

![장면 2 — SMB/NTFS 분리 점검 및 최소 권한 복구](./evidence/scene2_diagnose_and_fix_20261218.png)

- **장면 3 — 세션 초기화 및 이중 검증:** `net use * /delete /y` 후 재진단해 `ExitCode : 30 → 0` 전환과 동시에 ① `CAD_Release` 열람 성공, ② `CAD_Source` 접근 거부 유지를 검증합니다.

![장면 3 — 세션 초기화 및 이중 검증](./evidence/scene3_double_verify_20261218.png)

---

## Page 2 — 진단 분기표 · 장애 보고서 요약 · 실측 수치 및 검증

### 2.1 `diagnose_access.ps1` 5단계 진단 및 3원인 분기 실측 (`WO-02`)

[`diagnose_access.ps1`](./diagnose_access.ps1)은 일반 사용자(`prod01`) 권한에서 0~4단계를 순차 실행해 원인을 종료 코드로 분리합니다. 클라이언트 예외(`System.UnauthorizedAccessException`)만으로는 SMB 공유 거부와 NTFS 거부를 구별할 수 없으므로, 4단계는 단정하지 않고 **"원인 C 후보"** 로 판정한 뒤 서버 [`check_share_acl.ps1`](./scripts/check_share_acl.ps1) 실행을 안내합니다.

| 시나리오 | 점검 분기 결과 | 종료 코드 (`CauseCode`) | 실측 소요 | 검증 JSON 로그 |
| :--- | :--- | :---: | :---: | :--- |
| 정상 베이스라인 | 1~4단계 모두 통과 | `0` (`OK`) | `9,466ms` | [`diag_20261218-092921.json`](./evidence/verify/diag_20261218-092921.json) |
| **원인 A** (DNS/`hosts`) | 2단계 이름 해석 불일치 (`10.10.30.99`) | `10` (`CAUSE_A_DNS`) | `3,513ms` | [`diag_20261218-093127.json`](./evidence/verify/diag_20261218-093127.json) |
| **원인 B** (방화벽 445) | 3단계 `10.10.30.20:445` TCP 차단 | `20` (`CAUSE_B_TCP445`) | `25,402ms` | [`diag_20261218-093301.json`](./evidence/verify/diag_20261218-093301.json) |
| **원인 C 후보** (권한) | 4단계 `UnauthorizedAccessException` | `30` (`CAUSE_C_PERMISSION_CANDIDATE`) | `4,103ms` | [`diag_20261218-093850.json`](./evidence/verify/diag_20261218-093850.json) |
| 기본망 장애 (방어 분기) | 1단계 게이트웨이(`10.10.30.1`) Ping 실패 | `40` | Pester 검증 | [`phase1_scripts.Tests.ps1`](./tests/phase1_scripts.Tests.ps1) |

### 2.2 장애 보고서 요약 (`INC-2026-001`) 및 해결 소요 시간 실측

상세 보고서: [`incident_report_INC-2026-001.md`](./incident_report_INC-2026-001.md)

| 측정 항목 | 실측 결과 | 세부 구간 및 증적 |
| :--- | :---: | :--- |
| **명령·조치 순수 실측 (모의 장애 복구)** | **약 14.7초** | 진단 `4,034ms`([`094712`](./evidence/diag_20261218-094712.json): IP `1,949` · GW `1,074` · DNS `25` · 445 `796` · Share `11`) + 서버 ACL 점검·최소 복구·재검증 `6.5초`([`094830`](./evidence/acl_check_20261218-094830.json) → [`094833`](./evidence/acl_check_20261218-094833.json)) + 세션 초기화·재검증 `4,185ms`([`095146`](./evidence/diag_20261218-095146.json)) |
| **캡처 저장 대기 포함 전체 시연 경과** | **10분 52초 (`651.6초`)** | 장면 1·진단 `388.9초` + 서버 분리 점검·복구 `6.5초` + 장면 2·3 캡처 및 이중 검증 `256.2초` |
| **편집된 시연 영상 길이** | **미촬영** | 핵심 3장면 PNG 캡처 + 타임스탬프 JSON 로그로 대체 (원본 영상 미커밋 정책 준수) |

- **AI 진단 보조 vs. 인간 최종 판단:** 비식별 JSON(`4,034ms`)을 입력받은 AI가 네트워크 정상 + 4단계 거부를 근거로 권한 불일치를 최우선 가설로 제시했으나, 제안된 대안 중 `Everyone` 읽기·상속 재활성화는 `CAD_Source` 노출 위험으로 배제하고 **`prod01:(OI)(CI)RX` 1건만 최소 복구**했습니다.
- **백업·복원 리허설(`P1-08`):** `icacls "D:\Shares\CAD_Release" /save` 후 `prod01` ACE를 삭제하고 상위 폴더 기준 `icacls "D:\Shares" /restore`를 실행해 [`check_share_acl.ps1`](./scripts/check_share_acl.ps1) 재점검 `불일치 0건`을 확인했습니다([`acl_check_20261218-095252.json`](./evidence/acl_check_20261218-095252.json)).
- **실기 중 버그 발견·회귀 테스트 반영:** Windows PowerShell 5.1에서 `-File` 실행 시 `param(...)` 블록의 `$PSScriptRoot`가 비어 `Join-Path` 오류가 발생하는 문제를 실기에서 발견하고, [`check_share_acl.ps1`](./scripts/check_share_acl.ps1)·[`lab_setup.ps1`](./scripts/lab_setup.ps1)·[`reset_lab.ps1`](./scripts/reset_lab.ps1) 엔트리포인트 본문으로 경로 해석을 옮긴 뒤 Pester 회귀 테스트를 추가해 **78/78 통과** 및 CI 4/4 통과를 달성했습니다.

### 2.3 면접 핵심 Q&A 요약 (1분 구두 설명용)

- **왜 공유 권한과 NTFS 권한을 나눠서 점검했나요?** Windows 파일서버는 공유 권한(문 앞 열쇠)과 NTFS 권한(폴더 자물쇠)의 교집합으로 동작합니다. 직원 PC 오류만으로는 둘 중 어디가 막혔는지 알 수 없어 서버에서 각각 분리 점검한 뒤 정확히 누락된 NTFS `prod01` 읽기 권한 1건만 복구했습니다.
- **왜 `Everyone` 허용이나 NTFS 상속 복구를 쓰지 않았나요?** 응급 조치로 상속이나 `Everyone`을 열면 같은 서버의 기밀 폴더(`CAD_Source`)까지 노출될 수 있습니다. 복구 직후 배포본 열람 성공뿐 아니라 원본 접근 거부 유지까지 함께 확인해 보안 사고를 예방했습니다.
- **권한 복구 후 왜 `net use * /delete /y`(세션 초기화)가 필요한가요?** Windows SMB 클라이언트는 기존 연결 토큰을 캐시하므로, 권한을 고쳐도 세션을 끊고 다시 맺지 않으면 거부가 이어질 수 있습니다. 운영 절차에 세션 초기화와 재검증을 포함해 재발을 막았습니다.
- **다음 단계(Phase 2)에서는 무엇을 증명하나요?** 2 VM 로컬 계정 환경을 OPNsense 8개 VLAN 망 분리, WireGuard VPN, Active Directory(`corp.internal`), `HR_Finance` SACL 감사, Pull 백업(`CORP-BK-01`), DR 3종 RTO 실측으로 확장합니다([`execution-plan.md`](../execution-plan.md)).

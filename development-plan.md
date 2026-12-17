# `corp-it-ops-lab` 개발계획서 (v1.1)

> **기준 문서:** [`shipyard-it-ops-lab-plan_2.md`](./shipyard-it-ops-lab-plan_2.md) (통합 IT 인프라·헬프데스크 운영 랩 기획안 v3 최종 확정본)\
> **작성일:** 2026-12-17\
> **문서 목적:** 기획안의 "무엇을"을 "어떤 순서로, 어떤 산출물로, 어떤 기준으로 완료를 판정하는가"로 바꾼 실행 계획입니다. 설계 값(VLAN/IP, 방화벽 규칙, 권한 매트릭스, DR 목표치)은 기획안을 그대로 따르며, 이 문서에서는 반복하지 않고 절 번호로 참조합니다(예: `기획 4.5`).\
> **검증 환경:** 포트폴리오용 가상화 홈랩 (실제 기업 상용망 아님). **PC 한 대 안에서 모든 구역·서버·단말을 VM으로 구성**하며, 실물 노트북·PDA·프린터·설비는 없습니다.

---

## 1. 개발 목표와 범위

### 1.1 목표

| 구분 | 목표 | 판정 기준 |
| :--- | :--- | :--- |
| **Phase 1 (필수)** | 2 VM으로 "생산팀 배포 도면 접근 불가" 장애 1건을 재현 → 진단 → 최소 복구 → 이중 검증까지 완결 | 3장면 캡처 + `INC-2026-001` 보고서 + 해결 소요 시간 실측값 확보 |
| **Phase 2 (확장)** | 단일 사업장 3구역 세그멘테이션 랩 전체 구축 및 DR 리허설 3건 | 방화벽 허용/차단 테스트 100% 일치 + DR-01~03 RTO/RPO 실측 로그 |
| **패키징** | 면접·포트폴리오 제출용 GitHub 저장소 + 2페이지 요약서 | 민감정보 마스킹 점검 통과, README에서 Phase 1 데모까지 3클릭 이내 도달 |

### 1.2 범위 구분

| 범위 | 포함 | 제외 / 선택 |
| :--- | :--- | :--- |
| Phase 1 | `CORP-PC-001`, `CORP-FS-01` 2 VM, 로컬 계정 `prod01`/`design01`, `CAD_Release`/`CAD_Source` 공유, `diagnose_access.ps1`, 장애 보고서 | DC·AD 없음. 파일 백업 복원은 선택(리허설한 경우에만 증적 포함) |
| Phase 2 | Proxmox + OPNsense VLAN 8개, `CORP-DC-01`/`FS-01`/`DB-01`/`BK-01`, 공유폴더 매트릭스, SACL, Uptime Kuma, Pull 백업, DR-01~03 | Snipe-IT, GLPI SLA, `onboard_user.ps1`, FAQ RAG는 **Phase 2 선택**(7일차) |
| 공통 | 스크립트, 설정 export(마스킹), 문서, 캡처·로그 증적 | 실제 상용망·실제 개인정보·공인 IP 노출 |

---

## 2. 개발 환경 및 준비물

### 2.1 하드웨어·소프트웨어

| 항목 | Phase 1 | Phase 2 | 비고 |
| :--- | :--- | :--- | :--- |
| 호스트 | RAM 8~16GB, SSD 여유 80GB | RAM 24~32GB, SSD 256GB+ (`기획 3.1`) | Phase 1은 기존 PC의 Hyper-V/VirtualBox로도 가능 |
| 하이퍼바이저 | Hyper-V 또는 VirtualBox (NAT 네트워크) | **Proxmox VE** (VLAN-aware `vmbr0`) | Phase 1 VM은 Phase 2로 이관하지 않고 재구축 권장 |
| Windows Server | 2022/2025 평가판 1대 (`CORP-FS-01`) | 평가판 3대 (`DC-01`, `FS-01`, `BK-01`) + `DB-01` | 평가판 사용 기간 내 Phase 2 완료되도록 설치일 기록 |
| Windows 클라이언트 | Windows 10/11 Pro 또는 Enterprise 평가판 1대 | 동일 1대 이상 (`CORP-PC-001`) | 도메인 가입은 Pro 이상 필요 |
| DB | — | SQL Server 2022 Developer Edition | QC Trace 테스트 DB 사용 |
| 방화벽 | — | OPNsense 최신 안정판 | `config.xml` 백업을 매 단계 커밋 |
| 기타 | PowerShell 5.1+ | Docker 호스트(Uptime Kuma, 선택: GLPI/Snipe-IT), WireGuard 클라이언트 | |

### 2.2 단일 PC 운영 원칙

모든 작업을 PC 한 대에서 진행하므로 아래 원칙을 적용합니다.

| 항목 | 원칙 |
| :--- | :--- |
| 단말 대역 | 사무 PC, 현장 검사 단말, 창고 단말, 방문객, 외근 영업 노트북은 모두 **구역별 테스트 VM**으로 대체. 실물 장비가 필요한 항목(바코드 PDA, 라벨 프린터, 복합기)은 구축하지 않고 방화벽 규칙과 문서로만 표현 |
| 테스트 VM 절약 | 구역마다 VM을 따로 두지 않고, **경량 Linux 테스트 VM 1대의 VLAN 태그를 바꿔 가며** 방화벽 테스트 매트릭스를 수행. Windows 클라이언트는 `CORP-PC-001` 1대만 유지 |
| VPN 검증 | WireGuard 피어는 OPNsense WAN 쪽 가상 네트워크에 둔 테스트 VM(또는 호스트 PC 자체)으로 접속. 피어는 **도메인 비가입 단말**로 고정 |
| 도메인 가입 범위 | `CORP-FS-01`, `CORP-DB-01`, `CORP-PC-001`만 가입. VPN 피어와 창고망(`WH_BONDED`) 테스트 단말은 가입하지 않음. **`CORP-BK-01`도 가입하지 않음** — `기획 4.2`의 `MGMT → DC` 허용 포트(`53/389/445`)로는 가입에 필요한 Kerberos·RPC가 막히고, 백업 서버를 도메인 밖에 두는 편이 도메인 침해 시 백업 보호에도 유리함. 백업 인출은 `svc_backup` 자격 증명을 명시해 SMB `445`(NTLM)와 WinRM `5985`(TrustedHosts 지정)로 수행 |
| 동시 기동 | RAM이 부족하면 단계별 기동 묶음으로 운영 — ① 네트워크 검증: OPNsense + 테스트 VM, ② AD·권한: OPNsense + DC + FS + PC, ③ 백업·DR: OPNsense + DC + FS + DB + BK + Kuma |
| 호스트 형태 | PC를 Proxmox 전용으로 쓰기 어렵다면 기존 OS 위 Hyper-V(VLAN 태그 지원)로 대체 가능. 이 경우 P2-01의 `vmbr0` 작업은 Hyper-V 가상 스위치 VLAN 설정으로 바꿔 수행 |
| OPC UA | 실제 설비 대신 `VLAN 40`의 테스트 VM에 OPC UA 시뮬레이터(또는 4840 포트 리스너)를 띄워 `SRV → YARD_OT:4840` 방향만 검증 |

### 2.3 작업 PC 측 개발 도구

* Git, VS Code(PowerShell 확장), PSScriptAnalyzer, markdownlint-cli, gitleaks
* 캡처 도구(화면 녹화 + 시계 표시), 스톱워치(해결 소요 시간 측정용)

---

## 3. Phase 1 MVP 상세 계획 (1~2일)

### 3.1 기술 결정 사항 (기획안 보완)

기획안에 명시되지 않았지만 Phase 1이 의도대로 재현되려면 아래를 고정해야 합니다.

| ID | 결정 사항 | 이유 |
| :---: | :--- | :--- |
| **D-01** | 2 VM을 같은 NAT 네트워크 `10.10.30.0/24`에 배치 (`CORP-FS-01`=`10.10.30.20`, `CORP-PC-001`=`10.10.30.101`, 게이트웨이=`.1`) | 진단 스크립트의 "게이트웨이 Ping" 단계가 의미를 가지려면 게이트웨이가 실제로 존재해야 함. Phase 2 주소 체계(`HQ_CORP`)와도 혼동이 적음 |
| **D-02** | 이름 해석은 PC의 `hosts` 파일(`CORP-FS-01 → 10.10.30.20`)로 고정 | DC/DNS 서버가 없는 워크그룹 환경. 원인 A(DNS 오설정)는 `hosts` 오기재로 재현 |
| **D-03** | `prod01`/`design01` 로컬 계정을 **PC와 FS 양쪽에 같은 이름·같은 비밀번호로 생성** (Pass-through 인증) | 워크그룹에서는 PC 로그인 계정과 서버 계정이 자동 연결되지 않음. 불일치 시 인증 프롬프트가 떠 "권한 누락" 시나리오가 오염됨 |
| **D-04** | 공유 루트 폴더(`D:\Shares\CAD_Release`, `D:\Shares\CAD_Source`)는 **NTFS 상속 해제 후 명시 ACE만 부여** (`BUILTIN\Users`, `Everyone` 제거) | 상속된 `Users: 읽기`가 남아 있으면 `prod01` ACE를 지워도 열람이 계속 되어 장애가 재현되지 않고, `CAD_Source` 차단도 무력화됨 |
| **D-05** | SMB 공유 권한은 `Everyone` 기본값을 제거하고 `prod01`, `design01`, `Administrators`를 명시 | 기획 2.2의 "공유 권한 vs NTFS 권한 분리 점검"을 시연할 수 있도록 두 계층을 모두 의도된 값으로 고정 |

> 테스트 계정 비밀번호는 저장소에 커밋하지 않습니다. 스크립트는 `Read-Host -AsSecureString` 또는 실행 시 파라미터로만 받습니다.

### 3.2 WBS

| ID | 작업 | 산출물 | 예상 | 완료 기준 |
| :---: | :--- | :--- | :---: | :--- |
| P1-01 | VM 2대 생성, OS 설치, 호스트명·고정 IP·`hosts` 설정 (D-01, D-02) | VM 2대 | 3h | 두 VM 상호 Ping 및 이름 해석 성공 |
| P1-02 | `lab_setup.ps1` 작성: 로컬 계정, 폴더, SMB 공유, NTFS ACL을 정상 상태로 구성 (D-03~D-05) | `phase1-mvp/scripts/lab_setup.ps1` | 2h | 재실행해도 같은 결과(멱등), `prod01` Release 읽기 OK / Source 거부 |
| P1-03 | `check_share_acl.ps1` 작성(서버 측): 공유 권한과 NTFS ACL을 각각 출력하고 기대 매트릭스와 비교 | `phase1-mvp/scripts/check_share_acl.ps1`, `expected_acl.json` | 2h | 정상 상태에서 "불일치 0건", 장애 주입 후 "NTFS: prod01 Read 누락 1건" 출력 |
| P1-04 | `diagnose_access.ps1` 작성(클라이언트 측, 3.3절 명세) | `phase1-mvp/diagnose_access.ps1` | 3h | 원인 A·B·C 3가지 모두에서 올바른 분기 결과와 종료 코드 반환 |
| P1-05 | `inject_fault.ps1` / `reset_lab.ps1` 작성: 원인 A·B·C 주입 및 원상 복구 | `phase1-mvp/scripts/` | 1h | 주입 → 진단 → 리셋을 연속 3회 반복해도 동일 결과 |
| P1-06 | 원인 A·B 리허설 (메인 촬영 외 검증용) | 진단 로그 2건 | 1h | 분기표(`기획 2.3`)와 실제 결과 일치 |
| P1-07 | 원인 C 리허설 2회 + 본 촬영 1회 (해결 소요 시간 측정) | 3장면 캡처, 터미널 로그, 영상 원본 | 3h | 장면 3에서 Release 성공 / Source 거부 동시 확인 |
| P1-08 | (선택) `icacls /save` → 폴더 삭제 → 복원 → `icacls /restore` 리허설 | 복원 로그 | 1h | 복원 후 `icacls` 출력이 백업 시점과 일치 |
| P1-09 | `incident_report_INC-2026-001.md` 작성 (기획 2.4 템플릿) | 보고서 | 1h | 모든 `__` 칸 실측값으로 채움, AI 제안 채택/배제 근거 기재 |
| P1-10 | 2페이지 요약서 작성 및 마스킹 점검 | `phase1-mvp/summary.pdf`(또는 `.md`) | 2h | 1p/2p 구성이 기획 2.4와 일치 |

**합계:** 약 19시간 (실작업 1.5~2일)

### 3.3 `diagnose_access.ps1` 명세

* **실행 위치:** `CORP-PC-001` (일반 사용자 권한으로 실행 가능해야 함)
* **파라미터:** `-ServerName CORP-FS-01`, `-ExpectedIP 10.10.30.20`, `-ShareName CAD_Release`, `-LogDir .\evidence`
* **점검 순서와 분기**

| 단계 | 점검 | 사용 명령 | 실패 시 판정 | 종료 코드 |
| :---: | :--- | :--- | :--- | :---: |
| 0 | IP 구성 수집 | `Get-NetIPConfiguration` | (정보 수집만) | — |
| 1 | 게이트웨이 Ping | `Test-Connection -Count 2` | 네트워크 기본 장애 (분기표 밖, 에스컬레이션) | `40` |
| 2 | 이름 해석 | `[System.Net.Dns]::GetHostAddresses()` 결과와 `ExpectedIP` 비교 | **원인 A: DNS/이름 해석 오설정** | `10` |
| 3 | IP 기준 TCP `445` | `Test-NetConnection -ComputerName <ExpectedIP> -Port 445` | **원인 B: TCP 445 차단** | `20` |
| 4 | 공유 응답 | `Get-ChildItem \\<Server>\<Share>` 예외 유형 확인 | `UnauthorizedAccessException` → **원인 C 후보: 권한** (서버 측 `check_share_acl.ps1` 실행 안내) | `30` |
| — | 모두 정상 | — | 정상 | `0` |

* **출력:** 콘솔 요약(단계별 OK/FAIL) + `evidence/diag_<yyyyMMdd-HHmmss>.json` (단계별 결과, 소요 시간, 판정)
* **설계 원칙:** 4단계에서 "권한 문제 확정"이라고 출력하지 않고 "권한 후보 — 서버에서 공유/NTFS 분리 점검 필요"로 출력합니다 (`기획 2.2` 주의 사항 반영). 클라이언트에서는 공유 권한 거부와 NTFS 거부가 같은 오류로 보이기 때문입니다.

### 3.4 해결 소요 시간 측정 방법

* 측정 시작: 장면 1에서 `prod01`로 `\\CORP-FS-01\CAD_Release` 열기 실패 화면이 뜬 시각
* 측정 종료: 장면 3에서 Release 열람 성공과 Source 거부를 모두 확인한 시각
* 구간: 진단 / 권한 확인·복구 / 세션 초기화·검증 3구간으로 나눠 기록 (보고서 템플릿 칸과 일치)
* 화면 녹화에 시스템 시계를 노출하고, 편집 영상 길이는 별도 칸에 기재

---

## 4. Phase 2 상세 계획 (5~7일)

기획 7장 로드맵의 일차 구분을 유지하고, 각 일차를 작업 단위로 쪼갰습니다.

### 4.1 WBS

| ID | 일차 | 작업 | 산출물 | 완료 기준 |
| :---: | :---: | :--- | :--- | :--- |
| P2-01 | 1 | Proxmox 설치, `vmbr0` VLAN-aware, VLAN 10/20/25/30/40/50/60 태그 구성 | Proxmox 네트워크 설정 캡처 | 각 VLAN 테스트 VM이 해당 게이트웨이까지 Ping |
| P2-02 | 1 | OPNsense 설치, 인터페이스 8개(VLAN 7 + WG) 할당, DHCP 범위 설정 (`기획 3.2`) | `configs/opnsense/config.masked.xml` | DHCP 구역별 주소 할당 확인 |
| P2-03 | 1~2 | 인터페이스별 IN 규칙 입력 (`기획 4.1~4.6`), 각 표 하단 Default Deny + 로그 | 규칙표 캡처 | 4.2절 방화벽 테스트 매트릭스 100% 일치 |
| P2-04 | 2 | WireGuard `sales_vpn`/`admin_vpn` Split Tunnel (`기획 4.7`) | `configs/wireguard/*.conf.example` (키 제거) | 피어별 허용 대역 외 접근 차단 확인 |
| P2-05 | 3 | `CORP-DC-01` 승격 (`corp.internal`), DNS 포워더, NTP | 구성 캡처 | `nslookup`, `w32tm /query /status` 정상 |
| P2-06 | 3 | `CORP-FS-01`, `CORP-DB-01`(SQL Server 2022), `CORP-PC-001` 도메인 가입, 기본 GPO 1건 | 가입·로그인·`gpresult /r` 캡처 | VLAN 25·30에서 도메인 로그인 및 GPO 적용 확인 |
| P2-07 | 4 | 보안 그룹 생성(`G_IT`~`G_Admin`, `svc_backup`), 공유폴더 7개 및 매트릭스 적용 (`기획 5.2`) | `scripts/setup_shares.ps1`, `expected_acl.json` | `check_share_acl.ps1` 불일치 0건 |
| P2-08 | 4 | `G_IT` 일상 계정과 `Domain Admin` 계정 분리, `HR_Finance` SACL(읽기·소유권·권한 변경) 활성화 | 감사 정책 캡처 | 접근 시도 후 보안 이벤트 4663/4670 등 기록 확인 |
| P2-09 | 4 | `SRV → YARD_OT:4840` OPC UA 경로 확인 (HMI-MES 수집기 또는 테스트 클라이언트) | 연결 로그 | 4840 허용, 역방향 및 기타 포트 차단 |
| P2-10 | 5 | Uptime Kuma 배치(`VLAN 10`), DC `53/389/445` 등 모니터 등록, Webhook 알림 | 대시보드 캡처 | 테스트 장애 시 알림 수신 |
| P2-11 | 5 | `MGMT`에서 WinRM/SSH Pull 방식 디스크 사용률 점검 스크립트 | `scripts/disk_check_pull.ps1` | `SRV → MGMT` 차단 상태에서 수집 성공 |
| P2-12 | 5 | `backup_pull.ps1`(`robocopy /B /COPYALL` + `icacls /save`, 도메인 비가입 `CORP-BK-01`에서 `svc_backup` 자격 증명으로 접속), `backup_mssql.ps1`(`sqlcmd BACKUP DATABASE`), 보존 정책(일일 7·주간 4) | `scripts/` 2종, 예약 작업 export | 1회 정상 종료 + 보존 회전 로직 단위 테스트 + 알림 수신 |
| P2-13 | 5 | (선택) `rclone crypt` 주간 오프사이트 전송 | `configs/rclone.conf.example` | 암호화 전송 1회 성공 |
| P2-14 | 6 | DR-01 파일 삭제 → 복원 + `icacls` 일치 검증 | DR 로그 | RTO 30분 이내 여부 기록 |
| P2-15 | 6 | DR-02 QC Trace 테스트 DB 손상 → `RESTORE DATABASE` → 앱 조회 | DR 로그 | RTO 45분 이내 여부 기록 |
| P2-16 | 6 | DR-03 `HQ_CORP ↔ SRV` 오설정 → Kuma 알림 → `config.xml` 복원 | DR 로그 | RTO 15분 이내 여부 기록 |
| P2-17 | 7 | (선택) Snipe-IT, GLPI SLA, `onboard_user.ps1`, FAQ RAG | 각 설정·스크립트 | 기능별 시연 캡처 1건 |
| P2-18 | 7 | 증적 마스킹 및 패키징 (7장) | `phase2-full/docs/`, PDF | 마스킹 점검 스크립트 통과 |

### 4.2 방화벽 테스트 매트릭스 (P2-03 완료 기준)

규칙표(`기획 4장`)의 각 행을 테스트 케이스 1건으로 변환해 `phase2-full/tests/fw_test_matrix.csv`로 관리합니다.

* **열 구성:** `case_id, src_vlan, src_host, dst, proto, port, expected(ALLOW/DENY), actual, evidence`
* **최소 케이스:** 허용 규칙 행마다 1건 + 구역 간 차단 규칙 행마다 대표 1건 + 각 인터페이스 Default Deny 1건 (예상 약 45~55건)
* **실행:** 각 VLAN의 테스트 단말에서 `test_connectivity.ps1`(Windows: `Test-NetConnection`) 또는 `test_connectivity.sh`(Linux: `nc -zvw2`, `dig`)로 실행하고 결과를 CSV에 기록
* **필수 포함 케이스:** `GUEST_WIFI → 1.1.1.1:53 ALLOW`, `GUEST_WIFI → 10.10.20.10:53 DENY`, `SRV → MGMT DENY`, `HQ_CORP → SRV_DB:1433 DENY`, `SRV → YARD_OT:4840 ALLOW`, `YARD_OT → 인터넷 DENY`

---

## 5. 스크립트 개발 표준

| 항목 | 기준 |
| :--- | :--- |
| 언어 | Windows: PowerShell 5.1 호환 (서버 기본 버전), Linux: Bash |
| 정적 분석 | `Invoke-ScriptAnalyzer -Severity Warning,Error` 경고 0건 |
| 멱등성 | 구성 스크립트(`lab_setup`, `setup_shares` 등)는 재실행해도 결과가 같아야 함 |
| 비밀 정보 | 비밀번호·키·토큰은 파라미터 또는 `SecureString` 입력, 저장소에는 `*.example`만 커밋 |
| 로그 | 모든 진단·백업·DR 스크립트는 `evidence/` 하위에 타임스탬프 JSON 또는 텍스트 로그 저장 |
| 종료 코드 | 성공 `0`, 판정 가능한 실패는 고유 코드, 예기치 못한 오류는 `1` |
| 주석 | 스크립트 상단에 `.SYNOPSIS`, `.PARAMETER`, `.EXAMPLE` 작성 |

---

## 6. 저장소·형상 관리·CI

### 6.1 저장소 구조

기획 8장 구조를 따르고, 아래 항목을 추가합니다.

```text
corp-it-ops-lab/
├── README.md
├── development-plan.md                    # 본 문서
├── shipyard-it-ops-lab-plan_2.md          # 기획안 (기준 문서)
├── phase1-mvp/
│   ├── diagnose_access.ps1
│   ├── incident_report_INC-2026-001.md
│   ├── scripts/                           # lab_setup, check_share_acl, inject_fault, reset_lab
│   ├── expected_acl.json
│   └── evidence/
├── phase2-full/
│   ├── docs/
│   ├── configs/                           # *.masked.xml, *.example 만 커밋
│   ├── scripts/
│   ├── tests/                             # fw_test_matrix.csv, test_connectivity.*
│   └── evidence/
├── tools/
│   └── mask_check.ps1                     # 공인 IP·키·토큰·비밀번호 패턴 점검
└── .github/workflows/lint.yml
```

### 6.2 브랜치·커밋 규칙

* `main`은 항상 시연 가능한 상태 유지, 작업은 `feat/p1-diagnose`, `feat/p2-firewall` 식의 작업 단위 브랜치에서 진행 후 PR 병합
* 커밋 메시지 접두어: `feat:`, `fix:`, `docs:`, `evidence:`, `config:`
* 증적(캡처·로그)은 마스킹 점검을 통과한 뒤에만 커밋

### 6.3 CI (GitHub Actions)

| 잡 | 내용 | 실패 시 |
| :--- | :--- | :--- |
| `ps-lint` | `windows-latest`에서 PSScriptAnalyzer 실행 | 로컬에서 `Invoke-ScriptAnalyzer -Path . -Recurse`로 동일 검증 후 결과를 PR에 기재 |
| `md-lint` | markdownlint-cli | 로컬 `npx markdownlint-cli "**/*.md"` |
| `secret-scan` | gitleaks | 로컬 `gitleaks detect --source .` |
| `mask-check` | `tools/mask_check.ps1` (공인 IP, `PrivateKey =`, 토큰 패턴) | 로컬 동일 스크립트 실행 |

> 운영 원칙: GitHub Actions가 실패하거나 사용할 수 없으면 같은 명령을 로컬에서 실행해 검증하고, 그 출력 결과를 PR 본문에 첨부합니다.

---

## 7. 일정 및 마일스톤

| 마일스톤 | 기간 | 포함 작업 | 산출물 |
| :---: | :---: | :--- | :--- |
| **M0 준비** | D0 (0.5일) | ISO·평가판 확보, 저장소 골격·CI 구성 | 디렉터리 구조, `lint.yml` |
| **M1 Phase 1 데모 완결** | D1~D2 | P1-01~P1-10 | 3장면 캡처, `INC-2026-001`, 2페이지 요약서 |
| **M2 네트워크 세그멘테이션** | D3~D4 | P2-01~P2-04 | 방화벽 테스트 매트릭스 100% |
| **M3 AD·파일서버·권한** | D5~D6 | P2-05~P2-09 | 도메인 가입·GPO·SACL 증적 |
| **M4 모니터링·백업** | D7 | P2-10~P2-13 | 백업 1회 성공 로그, 알림 캡처 |
| **M5 DR 리허설** | D8 | P2-14~P2-16 | RTO/RPO 실측표 3건 |
| **M6 선택 확장·패키징** | D9~D10 | P2-17~P2-18 | 최종 README, PDF |

* Phase 1(M1)만 완료해도 면접 제출이 가능한 상태가 되도록 M1 직후 README를 먼저 정리합니다.
* 버퍼: Phase 2 전체에 1~2일 예비일을 둡니다 (평가판 설치·도메인 가입 문제 대응).

---

## 8. 리스크 및 대응

| ID | 리스크 | 영향 | 대응 |
| :---: | :--- | :--- | :--- |
| R-01 | 상속 ACL(`Users` 읽기)이 남아 장애가 재현되지 않음 | Phase 1 메인 시연 불가 | D-04 적용, `check_share_acl.ps1`로 촬영 전 사전 점검 |
| R-02 | 워크그룹 계정 불일치로 인증 프롬프트 발생 | 장애 원인이 오염됨 | D-03 적용, 리허설 시 `net use`로 연결 계정 확인 |
| R-03 | SMB 세션·자격 증명 캐시로 복구 후에도 실패 지속 | 해결 시간 왜곡 | `net use * /delete /y` 후 재시도, 필요 시 로그오프 절차를 시연에 포함 (`기획 2.2`) |
| R-04 | PC 한 대의 RAM 부족으로 Phase 2 VM 동시 기동 불가 | 일정 지연 | 2.2절 단계별 기동 묶음 적용, Kuma·GLPI·Snipe-IT를 하나의 Docker 호스트로 통합, Windows Server는 Core 설치로 메모리 절감 |
| R-05 | Windows 평가판 기간 만료 | 재구축 필요 | 설치일 기록, 주요 단계마다 VM 스냅샷·Proxmox 백업 |
| R-06 | 동적 RPC(`49152–65535`) 누락으로 도메인 가입·GPO 실패 | M3 지연 | AD 포트 테스트 케이스를 4.2절 매트릭스에 포함, 실패 시 OPNsense 로그로 차단 포트 확인 |
| R-07 | Linux에서 SMB 마운트로 백업 시 NTFS ACL 손실 | DR-01 실패 | 기획 6.2대로 Windows `CORP-BK-01`에서 `robocopy /B /COPYALL` 사용, 복원 후 `icacls` 비교를 완료 기준에 포함 |
| R-08 | 증적에 공인 IP·키·비밀번호 노출 | 포트폴리오 공개 불가 | `mask_check.ps1` + gitleaks를 CI와 로컬 양쪽에서 실행 |

---

## 9. 기획안 대비 보완·확인 필요 사항

개발 과정에서 결정하거나 기획안을 수정해야 할 수 있는 항목입니다.

1. **Phase 1 네트워크·이름 해석 방식 미지정:** 기획안에는 Phase 1의 IP 대역과 이름 해석 수단이 없습니다. 본 계획은 D-01·D-02(NAT `10.10.30.0/24` + `hosts` 파일)로 가정했습니다.
2. **원인 C 진단 경계:** 클라이언트 스크립트만으로는 공유 권한 거부와 NTFS 거부를 구분할 수 없으므로, 서버 측 `check_share_acl.ps1`을 Phase 1 산출물에 추가했습니다. 기획 8장 저장소 구조에도 반영이 필요합니다.
3. **외근 영업 VPN의 AD 포트 범위 (`기획 4.7`) — 확정:** 포트폴리오용 단일 PC 랩이라 실물 영업 노트북이 없으므로 VPN 피어는 **도메인 비가입 테스트 단말**로 둡니다. 기획안의 `53/88/636` 허용 규칙을 그대로 유지합니다.
4. **`WH_BONDED`의 도메인 가입 여부 (`기획 4.6`) — 확정:** 같은 이유로 창고망 단말은 **도메인 비가입 테스트 VM**이며, 기획안대로 DC에는 DNS(`53`)만 허용합니다.
5. **Phase 2 `prod01`:** 기획 7장 4일차의 `prod01`은 Phase 1 로컬 계정이 아니라 `G_Prod` 소속 **도메인 계정**으로 새로 만듭니다.

---

## 10. 작업지시서 (로컬 IDE 에이전트용)

모든 VM이 사장님 PC 한 대 안에 있으므로, VM 생성, Windows 내부 명령 실행, OPNsense·Proxmox 설정처럼 그 PC의 가상화 환경 접근이 필요한 작업은 아래 작업지시서 단위로 로컬 IDE 에이전트(또는 직접 수행)에 전달합니다. 스크립트 작성과 문서화는 저장소에서 진행하고, 실행·증적 수집만 로컬에서 수행합니다.

| WO ID | 대상 WBS | 수행 위치 | 입력 | 출력(저장소 반영) |
| :---: | :--- | :--- | :--- | :--- |
| WO-01 | P1-01 | 하이퍼바이저 + 두 VM | D-01·D-02 값 | 설정 캡처 `phase1-mvp/evidence/setup/` |
| WO-02 | P1-02, P1-03, P1-05 실행 검증 | `CORP-FS-01` (관리자 PowerShell) | 저장소의 `phase1-mvp/scripts/` | `check_share_acl` 정상/장애 출력 로그 |
| WO-03 | P1-06, P1-07 | `CORP-PC-001` (`prod01` 로그인) + `CORP-FS-01` | `diagnose_access.ps1`, 측정 절차(3.4절) | 진단 JSON 3종, 3장면 캡처, 측정 시간 |
| WO-04 | P2-01~P2-04 | Proxmox, OPNsense 웹 UI | 기획 3.2·4장, 4.2절 매트릭스 | 마스킹 `config.xml`, 매트릭스 결과 CSV |
| WO-05 | P2-05~P2-09 | DC/FS/DB/PC VM | `setup_shares.ps1`, `expected_acl.json` | 가입·GPO·SACL 증적 |
| WO-06 | P2-10~P2-16 | MGMT·BK-01·DB-01 | 백업·DR 스크립트 | 백업 로그, DR 타임라인 3건 |

### 10.1 작업지시서 양식

```markdown
# 작업지시서 WO-__ : <작업명>

- 대상 WBS: P_-__
- 수행 환경: <VM/호스트명, 계정 종류(관리자/prod01 등)>
- 사전 조건: <스냅샷 생성 여부, 선행 WO>
- 수행 단계:
  1. ...
  2. ...
- 완료 기준: <개발계획서 WBS의 완료 기준 그대로 기재>
- 수집할 증적: <캡처/로그 파일명 규칙: <WO-ID>_<단계>_<yyyyMMdd-HHmm>.png>
- 금지 사항: 실제 비밀번호·공인 IP를 로그/캡처에 남기지 말 것, 기획안에 없는 권한 확대 금지
- 결과 보고: 완료 기준 충족 여부, 실패 시 오류 메시지 원문과 직전 단계
```

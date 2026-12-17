# `corp-it-ops-lab` 작업 계획서 (v1.0)

> **기준 문서:** [`development-plan.md`](./development-plan.md) (개발계획서 v1.1), [`shipyard-it-ops-lab-plan_2.md`](./shipyard-it-ops-lab-plan_2.md) (기획안 v3)\
> **작성일:** 2026-12-17\
> **문서 목적:** 개발계획서의 WBS(P1-01~P1-10, P2-01~P2-18)를 **실제로 손을 움직이는 순서**로 재배열하고, 작업마다 담당·선행 조건·수행 절차·검증·산출 파일을 정한 실행 문서입니다. 진행하면서 체크박스와 실측값을 이 문서에 직접 채워 갑니다.\
> **전제:** 포트폴리오용 홈랩, PC 한 대에서 전부 진행.

---

## 1. 작업 방식

### 1.1 담당 구분

| 표기 | 담당 | 하는 일 |
| :---: | :--- | :--- |
| **[저장소]** | 저장소 작업 에이전트(Claude) | 스크립트·문서·CI·테스트 매트릭스 작성, PR 생성. VM에는 접근하지 못함 |
| **[로컬]** | 사장님 PC의 로컬 IDE 에이전트 | 작업지시서(WO)를 받아 VM 안에서 스크립트 실행, 설정 적용, 로그·캡처 수집 |
| **[직접]** | 사장님 | ISO 다운로드, VM 최초 설치 화면 조작, 시연 촬영, 웹 UI 조작 중 에이전트가 못 하는 부분, PR 검토·병합 |

### 1.2 작업 한 건의 흐름

1. **[저장소]** 가 스크립트·문서를 작성해 PR로 올린다.
2. **[직접]** 이 PR을 검토·병합하고 PC에서 `git pull` 한다.
3. **[로컬]** 이 해당 작업지시서(WO)대로 VM에서 실행하고, 증적을 `evidence/` 에 저장해 커밋한다.
4. 실패하면 오류 메시지 원문과 직전 단계를 그대로 전달하고, **[저장소]** 가 스크립트를 고쳐 1번부터 반복한다.
5. 완료 기준을 충족하면 이 문서의 체크박스를 채운다.

### 1.3 공통 규칙

* VM에 변경을 가하기 전에는 스냅샷을 만든다 (이름 규칙: `<VM명>_<작업ID>_before`).
* 비밀번호·키·공인 IP는 저장소와 캡처에 남기지 않는다. 커밋 전 `tools/mask_check.ps1` 을 실행한다.
* GitHub Actions가 실패하거나 못 쓰면 같은 검사를 로컬에서 실행하고 결과를 PR에 적는다.
* 브랜치는 작업 묶음 단위(`feat/s1-scaffold`, `feat/s2-phase1-scripts` 등)로 만든다.

---

## 2. 전체 작업 순서 한눈에 보기

| 단계 | 작업 묶음 | 담당 | 개발계획서 WBS | 예상 | 선행 |
| :---: | :--- | :---: | :--- | :---: | :---: |
| **S0** | 사전 확인 (PC 사양, 하이퍼바이저 결정, ISO 확보) | 직접 | M0 | 0.5일 | — |
| **S1** | 저장소 골격·CI·마스킹 점검 도구 | 저장소 | M0 | 2h | — |
| **S2** | Phase 1 스크립트 5종 + 보고서 템플릿 | 저장소 | P1-02~05, P1-09 템플릿 | 0.5일 | S1 |
| **S3** | Phase 1 VM 2대 구축 | 직접 + 로컬 | P1-01 (WO-01) | 3h | S0 |
| **S4** | Phase 1 스크립트 실행 검증 | 로컬 | P1-02~06 (WO-02) | 3h | S2, S3 |
| **S5** | Phase 1 리허설·본 촬영·시간 측정 | 직접 | P1-07, P1-08 (WO-03) | 3h | S4 |
| **S6** | 장애 보고서·2페이지 요약서·README | 저장소 | P1-09, P1-10 | 3h | S5 |
| **S7** | Phase 2 문서·스크립트·테스트 매트릭스 선작성 | 저장소 | P2 전체의 저장소 측 산출물 | 1일 | S6 |
| **S8** | Phase 2 네트워크 구축·방화벽 검증 | 직접 + 로컬 | P2-01~04 (WO-04) | 2일 | S7 |
| **S9** | Phase 2 AD·파일서버·권한·감사 | 로컬 | P2-05~09 (WO-05) | 2일 | S8 |
| **S10** | Phase 2 모니터링·백업 | 로컬 | P2-10~13 (WO-06 전반) | 1일 | S9 |
| **S11** | Phase 2 DR 리허설 3건 | 직접 + 로컬 | P2-14~16 (WO-06 후반) | 1일 | S10 |
| **S12** | 선택 확장·마스킹·최종 패키징 | 저장소 + 직접 | P2-17~18 | 1~2일 | S11 |

* **S1·S2는 S0·S3과 병행**할 수 있습니다. VM을 설치하는 동안 저장소 쪽 스크립트를 먼저 준비합니다.
* **S6까지 끝나면 Phase 1만으로 제출 가능한 상태**입니다. S7 이후는 Phase 2입니다.

---

## 3. 단계별 작업 상세

### S0. 사전 확인 — [직접]

- [ ] PC의 RAM·남은 SSD 용량 확인 (Phase 1: RAM 8GB 이상, Phase 2: 24GB 이상 권장)
- [ ] 하이퍼바이저 결정: Phase 1은 Hyper-V 또는 VirtualBox / Phase 2는 Proxmox 전용 설치 가능 여부, 어려우면 Hyper-V 유지
- [ ] ISO 확보: Windows Server 2022/2025 평가판, Windows 10/11 클라이언트, (Phase 2) OPNsense, SQL Server 2022 Developer
- [ ] 평가판 설치일을 아래 표에 기록

| VM | 설치일 | 평가판 만료 예정일 |
| :--- | :---: | :---: |
| `CORP-FS-01` | `____-__-__` | `____-__-__` |
| `CORP-PC-001` | `____-__-__` | `____-__-__` |

**완료 기준:** 하이퍼바이저가 정해지고 ISO가 PC에 내려받아져 있다.

### S1. 저장소 골격·CI — [저장소]

| 순서 | 작업 | 산출 파일 |
| :---: | :--- | :--- |
| 1 | 디렉터리 구조 생성 (개발계획서 6.1) | `phase1-mvp/`, `phase2-full/`, `tools/` 및 각 `README.md` |
| 2 | 마스킹 점검 도구 | `tools/mask_check.ps1` (공인 IP, `PrivateKey =`, 토큰·비밀번호 패턴 검사) |
| 3 | CI 워크플로 | `.github/workflows/lint.yml` (`ps-lint`, `md-lint`, `secret-scan`, `mask-check`) |
| 4 | 루트 README 초안 | `README.md` (홈랩 고지, Phase 1/2 안내, 문서 링크) |
| 5 | `.gitignore` | 비밀 파일(`*.conf`, `config.xml`, `*.bak`, 영상 원본) 제외, `*.example`·`*.masked.*`만 허용 |

- [ ] PR 생성 및 CI 통과 (실패 시 로컬 검증 결과 첨부)

**완료 기준:** 빈 골격 상태에서 CI 4개 잡이 모두 통과한다.

### S2. Phase 1 스크립트 — [저장소]

| 순서 | 파일 | 핵심 요구 사항 | 정적 검증 |
| :---: | :--- | :--- | :--- |
| 1 | `phase1-mvp/expected_acl.json` | `CAD_Release`/`CAD_Source`의 공유 권한·NTFS 권한 기대값 (D-04, D-05) | JSON 파싱 확인 |
| 2 | `phase1-mvp/scripts/lab_setup.ps1` | 로컬 계정·폴더·공유·ACL 구성, 상속 해제, 멱등, 비밀번호는 `SecureString` 입력, `-ClientOnly`(PC용: 계정만 생성) 지원 | PSScriptAnalyzer |
| 3 | `phase1-mvp/scripts/check_share_acl.ps1` | `Get-SmbShareAccess` + `Get-Acl` 결과를 기대값과 비교, 불일치 건수 출력 | PSScriptAnalyzer |
| 4 | `phase1-mvp/diagnose_access.ps1` | 개발계획서 3.3 명세 (5단계 점검, 종료 코드 0/10/20/30/40, JSON 로그) | PSScriptAnalyzer + Pester 단위 테스트(판정 로직) |
| 5 | `phase1-mvp/scripts/inject_fault.ps1` | `-Cause A\|B\|C` 로 장애 주입 (A: hosts 오기재, B: 445 인바운드 차단, C: NTFS 읽기 ACE 제거) | PSScriptAnalyzer |
| 6 | `phase1-mvp/scripts/reset_lab.ps1` | A·B·C 주입을 모두 원상 복구 | PSScriptAnalyzer |
| 7 | `phase1-mvp/incident_report_INC-2026-001.md` | 기획 2.4 템플릿, 실측값 칸은 비워 둠 | markdownlint |
| 8 | `phase1-mvp/docs/WO-01.md` ~ `WO-03.md` | 작업지시서 3건 (개발계획서 10.1 양식) | markdownlint |

- [ ] PR 생성, CI 통과
- [ ] 스크립트는 VM에서 실행해 보기 전이므로 PR 본문에 "실기 검증 전"이라고 명시

**완료 기준:** 8개 산출물이 병합되고 정적 검사가 통과한다. 실제 동작 검증은 S4에서 한다.

### S3. Phase 1 VM 구축 — [직접] + [로컬] (WO-01)

| 순서 | 작업 | 담당 | 확인 |
| :---: | :--- | :---: | :--- |
| 1 | NAT 네트워크 `10.10.30.0/24` (게이트웨이 `.1`) 생성 | 직접 | 하이퍼바이저 설정 캡처 |
| 2 | `CORP-FS-01` 설치 (Windows Server, 2 vCPU / 4GB / 60GB), 데이터 디스크 `D:` 추가 | 직접 | — |
| 3 | `CORP-PC-001` 설치 (Windows 클라이언트, 2 vCPU / 4GB / 60GB) | 직접 | — |
| 4 | 호스트명 변경, 고정 IP(`FS=.20`, `PC=.101`), 워크그룹 동일화 | 로컬 | `hostname`, `ipconfig /all` |
| 5 | `CORP-PC-001`의 `hosts` 에 `10.10.30.20 CORP-FS-01` 추가 | 로컬 | `ping CORP-FS-01` |
| 6 | 양쪽 VM 방화벽에서 파일 및 프린터 공유(SMB-In) 프로필 확인 | 로컬 | `Test-NetConnection 10.10.30.20 -Port 445` |
| 7 | 두 VM 스냅샷 `*_S3_clean` 생성 | 직접 | — |

- [ ] 완료 기준: 두 VM이 서로 Ping되고 PC에서 이름 해석과 TCP `445` 연결이 성공한다.

### S4. Phase 1 스크립트 실행 검증 — [로컬] (WO-02)

| 순서 | 실행 위치 | 명령 | 기대 결과 |
| :---: | :--- | :--- | :--- |
| 1 | `CORP-FS-01` (관리자) | `lab_setup.ps1` | 계정 2개, 공유 2개 생성 |
| 2 | `CORP-PC-001` (관리자) | `lab_setup.ps1 -ClientOnly` | 동일 이름·비밀번호 로컬 계정 2개 생성 (D-03) |
| 3 | `CORP-FS-01` | `check_share_acl.ps1` | 불일치 0건 |
| 4 | `CORP-PC-001` (`prod01`) | `diagnose_access.ps1` | 종료 코드 `0`, Release 열람 성공, Source 거부 |
| 5 | 원인 A 주입 → 진단 → 리셋 | `inject_fault.ps1 -Cause A` 등 | 종료 코드 `10` |
| 6 | 원인 B 주입 → 진단 → 리셋 | 동일 | 종료 코드 `20` |
| 7 | 원인 C 주입 → 진단 → 서버 점검 | 동일 + `check_share_acl.ps1` | 종료 코드 `30`, "NTFS: prod01 Read 누락 1건" |
| 8 | 5~7을 연속 3회 반복 | — | 매번 같은 결과 |
| 9 | `lab_setup.ps1` 재실행 | — | 오류 없이 같은 상태 유지(멱등) |

- [ ] 진단 JSON 로그를 `phase1-mvp/evidence/verify/` 에 저장
- [ ] 실패 항목이 있으면 오류 원문을 전달 → **[저장소]** 수정 → 해당 순서만 재실행

**완료 기준:** 9개 순서가 모두 기대 결과와 일치한다.

### S5. Phase 1 리허설·본 촬영 — [직접] (WO-03)

1. `reset_lab.ps1` 로 정상 상태 복귀 → 스냅샷 `*_S5_ready`
2. 화면 녹화 시작, 시스템 시계가 보이게 배치
3. `inject_fault.ps1 -Cause C` (촬영 화면 밖에서 실행)
4. **장면 1:** `prod01` 로그인 → `\\CORP-FS-01\CAD_Release` 열기 실패 → **측정 시작**
5. **장면 2:** `diagnose_access.ps1` → 서버에서 공유 권한·NTFS 권한 각각 확인 → 누락된 NTFS 읽기 권한 1건만 복구 → `net use * /delete /y`
6. **장면 3:** Release 열람 성공 + Source 거부 확인 → **측정 종료**
7. 리허설 2회 후 본 촬영 1회. 구간별 시간을 아래 표에 기록

| 회차 | 진단 | 권한 확인·복구 | 세션 초기화·검증 | 합계 |
| :---: | :---: | :---: | :---: | :---: |
| 리허설 1 | `__`분 | `__`분 | `__`분 | `__`분 |
| 리허설 2 | `__`분 | `__`분 | `__`분 | `__`분 |
| **본 촬영** | `__`분 | `__`분 | `__`분 | `__`분 |

- [ ] 3장면 캡처를 `phase1-mvp/evidence/scene1~3_*.png` 로 저장 (마스킹 점검 후 커밋)
- [ ] (선택) P1-08 백업 복원 리허설: `icacls /save` → 폴더 삭제 → 복원 → `icacls /restore` → 권한 비교
- [ ] AI에게 비식별 진단 로그를 보여 주고 받은 제안과, 채택·배제 근거를 메모 (보고서 2번 항목용)

**완료 기준:** 본 촬영 영상 원본, 캡처 3장, 구간별 시간 실측값이 확보된다.

### S6. 보고서·요약서·README — [저장소]

| 순서 | 작업 | 입력 | 산출 |
| :---: | :--- | :--- | :--- |
| 1 | 장애 보고서 실측값 기입 | S5 측정표, 진단 JSON, AI 제안 메모 | `incident_report_INC-2026-001.md` 완성본 |
| 2 | 2페이지 요약서 | 구성도, 권한 분리표, 캡처 3장, 분기표 | `phase1-mvp/summary.md` (PDF 변환은 [직접]) |
| 3 | README 갱신 | — | Phase 1 데모 요약, 증적 링크 |

- [ ] **마일스톤 M1 달성 확인:** README에서 3클릭 이내에 3장면 캡처와 보고서에 도달한다.

### S7. Phase 2 저장소 측 선작성 — [저장소]

VM 작업 전에 문서와 스크립트를 먼저 만들어 둡니다.

| 순서 | 산출 파일 | 내용 |
| :---: | :--- | :--- |
| 1 | `phase2-full/docs/topology.md` | VLAN/IP 표, 구성도, VM 사양·기동 묶음 |
| 2 | `phase2-full/docs/firewall-rules.md` | 기획 4장 규칙을 OPNsense 입력 순서대로 정리 |
| 3 | `phase2-full/tests/fw_test_matrix.csv` + `test_connectivity.ps1`/`.sh` | 규칙 행 → 테스트 케이스(약 45~55건) |
| 4 | `phase2-full/scripts/setup_shares.ps1` + `expected_acl.json` | 보안 그룹 7개, 공유 7개, 권한 매트릭스 |
| 5 | `phase2-full/scripts/enable_hr_audit.ps1` | `HR_Finance` SACL 및 감사 정책 |
| 6 | `phase2-full/scripts/disk_check_pull.ps1` | WinRM/SSH Pull 디스크 점검 |
| 7 | `phase2-full/scripts/backup_pull.ps1`, `backup_mssql.ps1` | `robocopy /B /COPYALL` + `icacls /save`, `sqlcmd` 백업, 보존 회전(일일 7·주간 4) |
| 8 | `phase2-full/docs/dr-runbook.md` | DR-01~03 주입·복구 절차와 측정표 |
| 9 | `phase2-full/docs/WO-04.md` ~ `WO-06.md` | 작업지시서 3건 |

- [ ] 보존 회전 로직은 Pester 단위 테스트 포함

### S8. 네트워크 구축·방화벽 검증 — [직접] + [로컬] (WO-04)

- [ ] Proxmox(또는 Hyper-V) VLAN 10/20/25/30/40/50/60 구성 — 직접
- [ ] OPNsense 설치, 인터페이스 할당, DHCP 범위 — 직접
- [ ] `firewall-rules.md` 순서대로 규칙 입력, 인터페이스마다 Default Deny + 로그 — 직접(웹 UI)
- [ ] WireGuard 피어 2개(`sales_vpn`, `admin_vpn`) — 직접
- [ ] 테스트 VM의 VLAN 태그를 바꿔 가며 `test_connectivity` 실행, 결과를 CSV에 기록 — 로컬
- [ ] `config.xml` 마스킹 export 커밋 — 로컬

**완료 기준 (M2):** 테스트 매트릭스의 기대값과 실제값이 100% 일치한다.

### S9. AD·파일서버·권한·감사 — [로컬] (WO-05)

- [ ] `CORP-DC-01` 승격(`corp.internal`), DNS 포워더, NTP
- [ ] `CORP-FS-01`, `CORP-DB-01`, `CORP-PC-001` 도메인 가입 (`CORP-BK-01`은 비가입)
- [ ] 기본 GPO 1건 적용, `gpresult /r` 캡처
- [ ] `setup_shares.ps1` 실행 → `check_share_acl.ps1` 불일치 0건
- [ ] `G_IT` 일상 계정과 `Domain Admin` 계정 분리
- [ ] `enable_hr_audit.ps1` 실행 → 접근 시도 후 보안 이벤트 로그 확인
- [ ] `SRV → YARD_OT:4840` 허용, 역방향 차단 확인

**완료 기준 (M3):** 도메인 계정 `prod01` 로 Release 열람·Source 거부, `HR_Finance` 감사 이벤트 캡처 확보.

### S10. 모니터링·백업 — [로컬] (WO-06 전반)

- [ ] Uptime Kuma 배치(`VLAN 10`), 모니터 등록, Webhook 알림 수신 확인
- [ ] `disk_check_pull.ps1` — `SRV → MGMT` 차단 상태에서 수집 성공
- [ ] `backup_pull.ps1`, `backup_mssql.ps1` 1회 정상 종료, 예약 작업 등록
- [ ] (선택) `rclone crypt` 오프사이트 전송 1회

**완료 기준 (M4):** 백업 로그 1건과 알림 캡처가 확보된다.

### S11. DR 리허설 — [직접] + [로컬] (WO-06 후반)

| ID | 목표 RPO / RTO | 실측 RPO / RTO | 로그 파일 |
| :---: | :---: | :---: | :--- |
| DR-01 파일 삭제 복원 | 24시간 / 30분 | `__` / `__`분 | `evidence/dr01_*.log` |
| DR-02 DB 복원 | 24시간 / 45분 | `__` / `__`분 | `evidence/dr02_*.log` |
| DR-03 방화벽 오설정 복원 | 0 / 15분 | `__` / `__`분 | `evidence/dr03_*.log` |

- [ ] 각 리허설 전 스냅샷 생성
- [ ] DR-01 복원 후 `icacls` 출력이 백업 시점과 일치하는지 비교

**완료 기준 (M5):** 실측표 3행이 모두 채워지고 복구 로그 3건이 커밋된다.

### S12. 선택 확장·패키징 — [저장소] + [직접]

- [ ] (선택) Snipe-IT, GLPI SLA, `onboard_user.ps1`, FAQ RAG 중 진행할 항목 결정
- [ ] 전체 증적 마스킹 점검 (`mask_check.ps1`, gitleaks)
- [ ] `phase2-full/docs/` DR 리포트·SoD/SACL 문서 완성
- [ ] 최종 README, 2페이지 요약서 갱신, PDF 변환

**완료 기준 (M6):** CI 전체 통과, 저장소 공개 가능한 상태.

---

## 4. PR 계획

| PR | 단계 | 내용 | 비고 |
| :---: | :---: | :--- | :--- |
| 1 | — | 개발계획서, 작업 계획서 | 현재 PR |
| 2 | S1 | 저장소 골격·CI·마스킹 도구 | |
| 3 | S2 | Phase 1 스크립트·템플릿·WO-01~03 | 실기 검증 전 |
| 4 | S4 | S4 검증에서 나온 스크립트 수정 + 검증 로그 | 필요 시 여러 번 |
| 5 | S5~S6 | Phase 1 증적·보고서·요약서 | M1 |
| 6 | S7 | Phase 2 문서·스크립트·테스트 매트릭스·WO-04~06 | 실기 검증 전 |
| 7~ | S8~S12 | 단계별 증적과 수정 | 단계마다 1건 |

---

## 5. 진행 현황

| 단계 | 상태 | 시작일 | 완료일 | 메모 |
| :---: | :---: | :---: | :---: | :--- |
| S0 | 대기 | | | PC 사양·하이퍼바이저 미확정 |
| S1 | 대기 | | | |
| S2 | 대기 | | | |
| S3 | 대기 | | | |
| S4 | 대기 | | | |
| S5 | 대기 | | | |
| S6 | 대기 | | | |
| S7 | 대기 | | | |
| S8 | 대기 | | | |
| S9 | 대기 | | | |
| S10 | 대기 | | | |
| S11 | 대기 | | | |
| S12 | 대기 | | | |

---

## 6. 바로 시작할 수 있는 일

1. **[직접] S0:** PC의 RAM 용량과 사용할 하이퍼바이저를 정하고 ISO를 내려받는다.
2. **[저장소] S1 → S2:** 사장님 승인 후 저장소 골격과 Phase 1 스크립트 작성을 시작한다. S0·S3과 병행할 수 있다.

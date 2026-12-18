# Phase 2 재해 복구(DR) 리허설 런북

> **기준 문서:** `shipyard-it-ops-lab-plan_2.md` §6.3 · `development-plan.md` P2-14 ~ P2-16 (`WO-06` 후반)

모든 DR 리허설은 **사전 Hyper-V 체크포인트 생성** 후 진행하며, 시작 시각(`T0`)부터 검증 완료 시각(`T_end`)까지의 실측 타임라인과 터미널 로그(`phase2-full/evidence/dr01_*.log` ~ `dr03_*.log`)를 저장합니다.

---

## 1. DR-01 : 파일서버 데이터·NTFS ACL 손실 복원

- **목표 RPO / RTO:** 24시간 / **30분 이내**
- **사전 조건:** `backup_pull.ps1`로 최소 1회 이상 `CORP-BK-01`에 백업 스냅샷과 `icacls` 파일이 저장되어 있고, 두 VM 체크포인트(`*_M4_ready`)가 존재함.
- **장애 주입 (측정 시작 `T0`):**
  - `CORP-FS-01`에서 테스트 파일이 포함된 `D:\Shares\CAD_Release` 또는 `D:\Shares\Sales_Quotes` 내부 파일 삭제 및 임의 권한 훼손 (또는 테스트 폴더 삭제).
- **복구 절차 (`CORP-BK-01` 및 `CORP-FS-01`):**
  1. `CORP-BK-01`에서 `.backup_complete.json` 완료 마커가 있는 최신 정상 타임스탬프 전체 스냅샷(`D:\Backups\Files\Daily\<최신>\`) 확인.
  2. `robocopy` 또는 관리자 세션으로 삭제된 파일을 `\\CORP-FS-01\D$\Shares\<Share>`로 복원 (`robocopy "D:\Backups\Files\Daily\<최신>\<Share>" "\\CORP-FS-01\D$\Shares\<Share>" /E /R:2 /W:5`).
  3. **`CORP-BK-01`의 ACL 스냅샷 파일(`D:\Backups\Files\Daily\<최신>\_acl\acl_<Share>.txt`)을 `CORP-FS-01`의 `C:\BackupStaging\acl_<Share>.txt`로 복사.**
  4. `CORP-FS-01`에서 복사한 `acl_<Share>.txt`를 **상위 폴더(`D:\Shares`) 기준**으로 복원:

     ```powershell
     icacls "D:\Shares" /restore "C:\BackupStaging\acl_CAD_Release.txt"
     ```

  5. `CORP-FS-01`에서 백업 시점 `icacls "D:\Shares\<Share>"` 출력과 복원 후 출력 비교 + `prod01` 계정 열람/쓰기 제한 이중 검증. (**측정 종료 `T_end`**)
- **완료 기준:** 파일 내용 복원 완료, `icacls` 출력이 백업 시점과 일치, 실측 RTO 기록.

---

## 2. DR-02 : `QC Trace` SQL Server 2022 테스트 DB 손상 복원

- **목표 RPO / RTO:** 24시간 / **45분 이내**
- **사전 조건:** `CORP-DB-01`에 테스트 DB(예: `QC_Trace_Lab`)가 생성돼 있고 `backup_mssql.ps1`로 생성된 `.bak` 파일이 `CORP-BK-01`(`D:\Backups\MSSQL\Daily\`)에 인출되어 있음.
- **장애 주입 (측정 시작 `T0`):**
  - `CORP-DB-01`에서 테스트 테이블 데이터 손상(`DELETE`/`DROP TABLE`) 또는 DB `OFFLINE`·손상 시뮬레이션 후 `sqlcmd` 조회 실패 확인.
- **복구 절차 (`CORP-BK-01` → `CORP-DB-01`):**
  1. `CORP-BK-01`에서 최신 정상 `.bak` 파일을 `CORP-DB-01` 스테이징 폴더(예: `D:\SQLBackups\Restore\`)로 복사.
  2. `CORP-DB-01`에서 기존 연결 종료 및 `sqlcmd` 복원 실행:

     ```powershell
     sqlcmd -S localhost -E -Q "ALTER DATABASE [QC_Trace_Lab] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; RESTORE DATABASE [QC_Trace_Lab] FROM DISK = N'D:\SQLBackups\Restore\QC_Trace_Lab_latest.bak' WITH REPLACE, RECOVERY; ALTER DATABASE [QC_Trace_Lab] SET MULTI_USER;"
     ```

  3. `sqlcmd`로 핵심 테이블 행 수 조회 및 `SRV`(`VLAN 20`) 앱/테스트 클라이언트에서 TCP `1433` 조회 정상 확인. (**측정 종료 `T_end`**)
- **완료 기준:** `RESTORE DATABASE` 오류 없이 완료, 데이터 정합성 및 앱 조회 정상 확인, 실측 RTO 기록.

---

## 3. DR-03 : `HQ_CORP ↔ SRV` 방화벽 차단 오설정 복원

- **목표 RPO / RTO:** 0 (`config.xml` 직전 백업) / **15분 이내**
- **사전 조건:** `CORP-FW-01`(OPNsense) 정상 `config.xml` 백업 확보, Uptime Kuma 알림 연동 및 `CORP-PC-001` 정상 접속 확인.
- **장애 주입 (측정 시작 `T0`):**
  - OPNsense `HQ_CORP` 인터페이스 규칙 상단에 `HQ_CORP net → SRV net ANY DENY` 임시 오설정 규칙 추가 후 Apply.
- **복구 절차:**
  1. `CORP-PC-001`에서 `\\CORP-FS-01\CAD_Release` 및 사내 앱(`TCP 443`) 접속 실패 확인 + Uptime Kuma 대시보드/Webhook 알림 또는 OPNsense Live View 차단 로그 확인.
  2. `MGMT` 또는 `admin_vpn`(`TCP 443` OPNsense 웹 UI)으로 접속해 `System → Configuration → History / Backups`에서 오설정 직전 리비전으로 복원 (또는 백업된 정상 `config.xml` 복원).
  3. `CORP-PC-001`에서 `\\CORP-FS-01\CAD_Release` 및 웹 앱(`TCP 443`) 접속 재성공 확인. (**측정 종료 `T_end`**)
- **완료 기준:** Kuma/로그 증적 및 OPNsense 복원 후 `HQ_CORP → SRV` 접속 정상화 확인, 실측 RTO 기록.

---

## 4. 실측 결과 기록표 (2026-12-18 실측 완료)

| 시나리오 | 목표 RPO / RTO | 실측 RPO / RTO | 검증 요약 | 증적 로그 |
| :---: | :---: | :---: | :--- | :--- |
| **DR-01** | 24시간 / 30분 | `48.1분` / `11.8초 (0.20분)` | `CAD_Release` 파일 삭제·권한 훼손 → `CORP-BK-01` 스냅샷(`20261218-021659`) 복원 + `icacls /restore` 일치, `check_share_acl.ps1` `EXIT=0`, `prod01` Release 읽기 허용·쓰기 차단·`CAD_Source` 거부 확인 | [`dr01_20261218.log`](../evidence/dr01_20261218.log) |
| **DR-02** | 24시간 / 45분 | `56.2분` / `9.3초 (0.16분)` | `QC_Trace_Lab.dbo.InspectionLots` `DROP` 후 조회 실패(`Exit=1`) → `CORP-BK-01` `.bak` SHA-256·`VERIFYONLY`·`RESTORE DATABASE`(538 pages) 복원 → 5/5행 일치 + `CORP-FS-01`(`SRV`) TCP `1433` SQL 조회 5행 확인 | [`dr02_20261218.log`](../evidence/dr02_20261218.log) |
| **DR-03** | 0 / 15분 | `0` / `149.2초 (2.49분)` | OPNsense `opt4`(`HQ_CORP→SRV`) 차단 오설정 주입 → PC SMB/443 차단 및 Live View `block` 로그·Kuma Webhook 2건 확인 → 직전 `config.xml` SHA-256 원복 → PC 접속 정상화(`True,True,True`) | [`dr03_20261218.log`](../evidence/dr03_20261218.log) · [`kuma_webhook_alerts_20261218.json`](../evidence/monitoring/kuma_webhook_alerts_20261218.json) |

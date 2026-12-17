# 통합 IT 인프라·헬프데스크 운영 랩 기획안 (v3 최종 확정본)

> **프로젝트명:** `corp-it-ops-lab`\
> **내부 도메인 / 네이밍 규칙:** `corp.internal` (`.local` mDNS 충돌 방지) / `CORP-<역할>-<번호>` (예: `CORP-PC-001`, `CORP-FS-01`, NetBIOS 15자 이하 준수)\
> **구성 개념:** **단일 사업장 3구역 세그멘테이션** (본사 사무 구역 · 현장 작업장/도크 구역 · 보세창고 구역 — 물리적 3거점 WAN 아님)\
> **검증 환경 고지:** 본 문서는 실제 기업 상용망이 아닌 **가상화 홈랩 검증 환경**의 설계·구축 최종 계획입니다. AI 업무자동화 역량은 기존 **TradeFlow AI**에서 이미 증명했으므로, 사내 IT 장애 FAQ RAG는 **Phase 2 선택 확장**으로 분리합니다.

---

## 1. 기존 4개 포트폴리오와의 연결 지점

| 기존 포트폴리오 | 핵심 영역 | `corp-it-ops-lab` 연결 지점 |
| :--- | :--- | :--- |
| **TradeFlow AI** | 선박 부품 해외영업 자동화 (OCR/RAG/Mock ERP) | 사무망(`VLAN 30`) 배치, 대외 API 아웃바운드 통제, 견적서 공유폴더 권한 분리 |
| **WMS Lite** | 창고 운영관리 SaaS (RLS/불변 원장) | 보세창고망(`VLAN 50`) 단말 분리, 바코드/라벨 프린터 장애 대응 |
| **QC Trace** | .NET 8 + SQL Server 2022 LOT 검사·출하 이력 | DB 구역(`VLAN 25`) 분리, `sqlcmd` 기반 `.bak` 백업·복원 검증 |
| **HMI-MES** | OPC UA 암호화 설비 감시·제어 | 현장 OT망(`VLAN 40`) 인터넷 차단 및 `SRV → YARD_OT:4840` 수집 방향 통제 |
| **`corp-it-ops-lab` (신규)** | **온프레미스 네트워크·보안·AD·백업·헬프데스크** | **위 4개 시스템을 지탱하는 인프라 기반과 장애 대응 절차 검증** |

---

## 2. \[최우선\] Phase 1 MVP (1\~2일, 2 VM 로컬 계정 완결형 데모)

단기간에 여러 도구를 얕게 설치하는 대신, **면접에서 바로 보여줄 수 있는 핵심 장애 1건을 끝까지 완결**합니다. Phase 1에서는 도메인 컨트롤러(DC)를 두지 않고 **Windows 파일서버 로컬 테스트 계정**만 사용해 구축 부담을 줄입니다.

### 2.1 최소 구성 및 표준 경로

* **가상머신(총 2대):**
  * `CORP-PC-001` (Windows 클라이언트 PC — 테스트 시 직원 계정 로그인)
  * `CORP-FS-01` (Windows 파일서버 — 로컬 테스트 계정 `prod01` \[생산팀\], `design01` \[설계팀\])
* **표준 공유 경로:**
  * 배포본: `\\CORP-FS-01\CAD_Release` (`prod01` 읽기 허용, `design01` 수정 허용)
  * 원본: `\\CORP-FS-01\CAD_Source` (`prod01` 차단, `design01` 수정 허용)
* **고정 장애 원인:** **`CAD_Release` 폴더의 NTFS 파일 권한에서 생산팀(`prod01`) 읽기 권한만 누락**

### 2.2 결정적 3장면 시연 흐름 (피해 직원 PC 기준)

1. **장면 1 — 실패 재현:** `CORP-PC-001`에 생산팀 로컬 계정(`prod01`)으로 로그인해 `\\CORP-FS-01\CAD_Release` 열기 실패 화면을 확인합니다. (**해결 소요 시간 측정 시작**)
2. **장면 2 — 원인 분리 및 최소 복구:**
   * 직원 PC에서 `diagnose_access.ps1`을 실행해 IP/DNS/게이트웨이/TCP `445`/공유폴더 응답을 수집합니다.
   * **주의:** DNS와 TCP `445`가 정상이라고 해서 곧바로 "권한 문제"라고 단정하지 않습니다. 반드시 `CORP-FS-01`에서 **① SMB 공유 권한(Share Permissions)** 과 **② NTFS 파일 권한(보안 탭)** 을 각각 분리 확인한 뒤, 누락된 **`CAD_Release` NTFS 읽기 권한 1개만** 복구합니다.
   * 권한/그룹 변경 후 **재로그인 또는 SMB 세션 초기화(`net use * /delete /y`)** 를 수행합니다. (이 시간까지 측정에 포함)
3. **장면 3 — 이중 검증:** 같은 `prod01` 계정으로 ① `\\CORP-FS-01\CAD_Release`(배포본) 정상 열람, ② `\\CORP-FS-01\CAD_Source`(원본) **액세스 거부(Access Denied)** 유지를 동시에 확인합니다. (**해결 소요 시간 측정 종료**)

> **용어 구분 및 선택 항목:** Phase 1의 측정치는 DR 지표인 RTO가 아니라 **"해결 소요 시간 (모의 장애 복구 실측)"** 으로 표기하며, 포트폴리오 제출용 **"편집된 시연 영상 길이"** 와 구분해 기재합니다. 파일 백업 복원 실습은 **Phase 1 선택 사항**으로, 실제로 리허설한 경우에만 증적에 포함합니다.

### 2.3 `diagnose_access.ps1`의 3가지 원인 분기 기준

메인 데모는 3번(권한 누락) 단일 케이스로 촬영하되, 진단 스크립트 자체가 아래 3가지 원인을 구분할 수 있도록 설계합니다.

| 점검 항목 (`diagnose_access.ps1`) | 원인 A: DNS 오설정 | 원인 B: TCP `445` 차단 | 원인 C: 권한 누락 (메인 데모) |
| :--- | :---: | :---: | :---: |
| 게이트웨이 Ping | 정상 | 정상 | 정상 |
| `CORP-FS-01` 이름 해석 (DNS) | **실패** | 정상 | 정상 |
| IP 기준 TCP `445` 연결 | 정상 | **실패** | 정상 |
| SMB 공유 권한 / NTFS 권한 확인 | 미도달 | 미도달 | **공유·NTFS 분리 점검 후 누락 1건 특정** |

### 2.4 Phase 1 산출물 (2페이지 요약서 + 1페이지 장애 보고서)

* **면접용 2페이지 요약서:** `1p` 2 VM 최소 구성·권한 분리표·3장면 핵심 캡처 / `2p` `diagnose_access.ps1` 분기표·장애 보고서 요약·해결 소요 시간
* **1페이지 장애 보고서 템플릿 (`INC-2026-001`):**

```markdown
# 모의 장애 조치 보고서 — [INC-2026-001] 생산팀 배포 도면 접근 불가

- **재현 일시 / 계정 / 단말:** YYYY-MM-DD HH:MM / `prod01` (로컬) / `CORP-PC-001`
- **해결 소요 시간 (모의 장애 복구 실측):** `__`분 (진단 `__`분 + 권한 확인·복구 `__`분 + 재로그인/세션 초기화·검증 `__`분)
- **편집된 시연 영상 길이:** `__`분 `__`초 (실측 해결 시간과 별도 표기)

## 1. 진단 결과 (`diagnose_access.ps1` + 서버 점검)
- DNS / TCP `445` 응답: `[정상 / 이상 상세]`
- `CORP-FS-01` SMB 공유 권한 vs. NTFS 파일 권한: `[각각 확인 결과 기입]`
- 확정 원인: `\\CORP-FS-01\CAD_Release` NTFS 파일 권한에서 생산팀 읽기 권한 누락

## 2. AI 진단 보조 및 최종 인간 판단
- **AI가 제시한 가설/점검 순서:** `[비식별 로그 기반 제안 요약]`
- **사람이 채택·배제한 근거:** `[최소 권한 원칙에 따라 누락된 NTFS 읽기 권한만 복구하고, 과다 권한 제안 배제]`

## 3. 조치 및 이중 검증
- **조치:** `CAD_Release` NTFS 읽기 권한 1건 복구 → `net use * /delete /y` / 재로그인
- **검증(`prod01`):** `\\CORP-FS-01\CAD_Release` 열람 `[성공]` / `\\CORP-FS-01\CAD_Source` 접근 `[거부 유지]`
- **백업 복원(선택):** `[미수행 / 수행 시 복원 결과 및 icacls 권한 일치 여부 기입]`
```

---

## 3. Phase 2 전체 랩 아키텍처 (5\~7일, 수정 확정본)

### 3.1 호스트 요구 사양 및 하이퍼바이저

* **권장 하이퍼바이저:** **Proxmox VE** (VLAN-aware Linux Bridge `vmbr0`로 802.1Q 트렁킹 구성이 VirtualBox보다 안정적)
* **권장 하드웨어:** **RAM 24\~32GB**, SSD 256GB 이상 (OPNsense + `CORP-DC-01` + `CORP-FS-01` + `CORP-DB-01` + `CORP-BK-01` + Docker 호스트 + Windows 클라이언트 동시 기동 기준)
* **DC와 FS VM 분리:** `CORP-DC-01`(도메인 컨트롤러/DNS/NTP)과 `CORP-FS-01`(파일서버/공유폴더)은 **별도 VM으로 분리**합니다.

### 3.2 단일 사업장 3구역(+관리·서버·DB·게스트·VPN) VLAN / IP 설계

| VLAN ID | 구역명 | 서브넷 (CIDR) | 게이트웨이 | DHCP 범위 | 주요 자산 (호스트명 규칙 `CORP-<역할>-<번호>`) |
| :---: | :--- | :--- | :--- | :--- | :--- |
| **10** | `MGMT` (관리·백업) | `10.10.10.0/24` | `10.10.10.1` | 고정 IP | Proxmox, Uptime Kuma/Zabbix, `CORP-BK-01` (`10.10.10.20`, Pull 백업) |
| **20** | `SRV` (서버/앱) | `10.10.20.0/24` | `10.10.20.1` | 고정 IP | `CORP-DC-01` (`.10`), `CORP-FS-01` (`.20`), HMI-MES 수집기, GLPI, Snipe-IT |
| **25** | `SRV_DB` (내부 DB) | `10.10.25.0/24` | `10.10.25.1` | 고정 IP | `CORP-DB-01` (`.10`, SQL Server 2022, **`corp.internal` 도메인 가입**) |
| **30** | `HQ_CORP` (사무 구역) | `10.10.30.0/24` | `10.10.30.1` | `.100 – .220` | 영업/설계/관리 PC (`CORP-PC-001` 등), 복합기, TradeFlow AI 단말 |
| **40** | `YARD_OT` (현장/도크) | `10.10.40.0/24` | `10.10.40.1` | `.100 – .150` | 설비 OPC UA 서버, 현장 검사 단말, 산업용 프린터 |
| **50** | `WH_BONDED` (보세창고) | `10.10.50.0/24` | `10.10.50.1` | `.100 – .180` | WMS Lite 단말, 바코드 PDA, 라벨 프린터 |
| **60** | `GUEST_WIFI` (방문객) | `10.10.60.0/24` | `10.10.60.1` | `.50 – .240` | 외부 방문객/선주 감독관 무선망 (사내 RFC1918 전면 차단) |
| **99** | `WG_VPN` (원격 접속) | `10.10.99.0/24` | `10.10.99.1` | 정적 피어 | 외근 영업(`10.10.99.10/32`), IT 관리자(`10.10.99.2/32`) |

### 3.3 ASCII 네트워크 구성도

```text
                       [ Internet / ISP Modem ]
                                  |
                             (WAN / DHCP)
                                  |
               +-----------------------------------+
               |     OPNsense Firewall / Router    |
               |  - Source Interface Ingress ACL   |
               |  - WireGuard VPN (UDP 51820)      |
               +-----------------------------------+
                  |              |
       [802.1Q Trunk]     [Logical VPN: VLAN 99]
                  |              10.10.99.x
          +---------------+
          | Proxmox Linux |
          | VLAN-Aware    |
          | Bridge (vmbr0)|
          +---------------+
    +-------+-------+-------+-------+-------+-------+-------+
    |       |       |       |       |       |       |       |
[VLAN 10][VLAN 20][VLAN 25][VLAN 30][VLAN 40][VLAN 50][VLAN 60]
  MGMT     SRV     SRV_DB   HQ_CORP  YARD_OT  WH_BOND  GUEST
.10.0/24 .20.0/24 .25.0/24 .30.0/24 .40.0/24 .50.0/24 .60.0/24
- Kuma   - DC-01  - DB-01  - 사무PC - OPC UA - WMS    - DNS:
- BK-01  - FS-01  (MSSQL,    (PC-001) (4840)   단말     1.1.1.1
  (Pull) - App    도메인가입) - 설계PC - 현장PC - PDA   - 사내차단
```

---

## 4. OPNsense 인터페이스별 방화벽 규칙 (Ingress 기준 확정)

> **규칙 배치 원칙:** OPNsense는 **패킷이 처음 들어오는 출발지 인터페이스의 인바운드(IN) 규칙표**에서 허용·차단을 판별합니다. 따라서 인터넷 아웃바운드 허용(`dest != RFC1918`)도 `WAN OUT`이 아니라 **각 출발지 인터페이스 표 하단**에 배치합니다. 모든 인터페이스는 마지막에 **Default Deny (로그 기록)** 를 둡니다.

### 4.1 `WAN` (외부 유입 수신만 정의)

| 출발지 | 목적지 | 프로토콜 / 포트 | 동작 | 용도 |
| :--- | :--- | :--- | :---: | :--- |
| ANY | `WAN Address` | UDP `51820` | **ALLOW** | WireGuard VPN 터널 수신 |
| ANY | ANY | ANY | **DENY** | 외부 직접 인입 전면 차단 |

### 4.2 `MGMT` (`VLAN 10`) — 관리·모니터링·백업(Pull)

| 출발지 | 목적지 | 프로토콜 / 포트 | 동작 | 용도 |
| :--- | :--- | :--- | :---: | :--- |
| `VLAN 10` | `CORP-DC-01` (`10.10.20.10`) | UDP/TCP `53`, TCP `389, 445` | **ALLOW** | 관리망 DNS 해석 및 Uptime Kuma DC 헬스체크 |
| `Uptime Kuma / Zabbix` | `VLAN 20, 25, 30, 40, 50` | TCP `22, 5985` (SSH/WinRM), ICMP | **ALLOW** | **Pull 방식** 디스크 사용률·호스트 상태 수집 (`SRV → MGMT` 차단 유지) |
| `CORP-BK-01` (`10.10.10.20`) | `CORP-FS-01` (`10.10.20.20`), `CORP-DB-01` (`10.10.25.10`) | TCP `445` (`svc_backup`), `5985` | **ALLOW** | **Pull 방식** 파일 및 `.bak` 백업 인출 |
| `VLAN 10` | `!RFC1918` (외부 인터넷) | TCP `443` | **ALLOW** | 알림 Webhook 및 `rclone` 오프사이트 전송 |

### 4.3 `SRV` (`VLAN 20`) — `CORP-DC-01`, `CORP-FS-01`, 앱 서버

| 출발지 | 목적지 | 프로토콜 / 포트 | 동작 | 용도 |
| :--- | :--- | :--- | :---: | :--- |
| `CORP-DC-01` (`10.10.20.10`) | `!RFC1918` (외부 인터넷) | UDP/TCP `53`, UDP `123` | **ALLOW** | 외부 DNS 포워딩 및 NTP 시각 동기화 |
| `VLAN 20` (QC/App) | `CORP-DB-01` (`10.10.25.10`) | TCP `1433` | **ALLOW** | SQL Server 2022 업무 데이터 조회·저장 |
| `VLAN 20` (HMI-MES) | `VLAN 40` (`YARD_OT`) | TCP `4840` | **ALLOW** | **암호화 OPC UA 설비 수집 (`SRV → OT:4840`)** |
| `VLAN 20` | `VLAN 10` (`MGMT`/`BK-01`) | ANY | **DENY** | 침해된 서버가 백업·모니터링 저장소로 역접근하는 것 차단 |
| `VLAN 20` | `!RFC1918` (외부 인터넷) | TCP `80, 443` | **ALLOW** | OS 업데이트, Docker 이미지 Pull, 패키지 설치 |

### 4.4 `SRV_DB` (`VLAN 25`) — `CORP-DB-01` (도메인 가입)

| 출발지 | 목적지 | 프로토콜 / 포트 | 동작 | 용도 |
| :--- | :--- | :--- | :---: | :--- |
| `CORP-DB-01` (`10.10.25.10`) | `CORP-DC-01` (`10.10.20.10`) | AD 필수 포트 일체 (4.5절 참조) | **ALLOW** | `corp.internal` 도메인 가입·인증·DNS/NTP·GPO |
| `VLAN 25` | `VLAN 10, 30, 40, 50, 60` | ANY | **DENY** | DB 구역에서 관리·백업·사무·현장망 직접 접속 차단 |
| `VLAN 25` | `!RFC1918` (외부 인터넷) | TCP `443` | **ALLOW** | 보안 패치 (필요 시에만 개방, 평시 차단 권장) |

### 4.5 `HQ_CORP` (`VLAN 30`) — 사무/설계 PC

> **Active Directory 필수 포트(MS 기준):** `UDP/TCP 53`(DNS), `UDP 123`(NTP), `UDP/TCP 88`(Kerberos), `TCP 135`(RPC), `UDP/TCP 389`(LDAP), `TCP 445`(SMB/SYSVOL), `UDP/TCP 464`(비밀번호 변경), `TCP 636`(LDAPS), `TCP 3268`(Global Catalog), **`TCP 49152–65535`(동적 RPC)**. 구축 후 도메인 가입·로그인·GPO를 직접 검증합니다.

| 출발지 | 목적지 | 프로토콜 / 포트 | 동작 | 용도 |
| :--- | :--- | :--- | :---: | :--- |
| `VLAN 30` | `CORP-DC-01` (`10.10.20.10`) | AD 필수 포트 일체 | **ALLOW** | 내부 DNS/NTP·인증·GPO (외부 `53/123` 직접 허용 제거) |
| `VLAN 30` | `CORP-FS-01` (`10.10.20.20`) | TCP `445` | **ALLOW** | **도메인 사용자 파일서버 공유폴더 접속** |
| `VLAN 30` | `VLAN 20` (GLPI/Snipe-IT/App) | TCP `443` | **ALLOW** | 헬프데스크·자산 조회·TradeFlow AI 앱 접속 |
| `VLAN 30` | `VLAN 25, 40, 50` | ANY | **DENY** | 사무 PC의 DB·OT·창고망 직접 접근 차단 |
| `VLAN 30` | `!RFC1918` (외부 인터넷) | TCP `80, 443` | **ALLOW** | 업무 웹·API 및 `winget` (`UDP/TCP 53`, `UDP 123` 제외) |

### 4.6 `YARD_OT` (`VLAN 40`), `WH_BONDED` (`VLAN 50`), `GUEST_WIFI` (`VLAN 60`)

| 인터페이스 | 출발지 | 목적지 | 프로토콜 / 포트 | 동작 | 용도 |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `YARD_OT` | `VLAN 40` (검사 PC) | `CORP-DC-01` / QC App | `AD 필수 포트`, TCP `443` | **ALLOW** | 도메인 인증 및 QC 웹 접속 (DB `1433` 불허) |
| `YARD_OT` | `VLAN 40` | `!RFC1918` / 타 사내망 | ANY | **DENY** | 현장 설비망 외부 인터넷 차단 |
| `WH_BONDED` | `VLAN 50` | `CORP-DC-01` (`10.10.20.10`) | UDP/TCP `53` | **ALLOW** | 창고망 내부 DNS 질의 |
| `WH_BONDED` | `VLAN 50` | `VLAN 20` (WMS Lite) | TCP `443` | **ALLOW** | 보세창고 단말 WMS 접속 |
| `WH_BONDED` | `VLAN 50` | `VLAN 25, 30, 40` | ANY | **DENY** | 창고망 횡적 이동 차단 |
| **`GUEST_WIFI`** | **`VLAN 60`** | **`1.1.1.1` (외부 DNS)** | **UDP/TCP `53`** | **ALLOW** | **내부 DC 차단, 외부 DNS만 허용** |
| **`GUEST_WIFI`** | **`VLAN 60`** | **`RFC1918` 전체** | **ANY** | **DENY** | **사내망 전면 차단** |
| **`GUEST_WIFI`** | **`VLAN 60`** | **`!RFC1918` (외부 인터넷)** | **TCP `80, 443`** | **ALLOW** | **방문객 일반 웹만 허용** |

### 4.7 `WG_VPN` (`VLAN 99`) — Split Tunnel과 규칙 일치

* **외근 영업 (`sales_vpn`, `10.10.99.10/32`):** `AllowedIPs = 10.10.20.0/24`
  * 방화벽 규칙: `CORP-DC-01` `UDP/TCP 53` + `TCP 88, 636`(인증) / `CORP-FS-01` `TCP 445` / 업무 앱 `TCP 443`만 허용 (`VLAN 10, 25, 40, 50` 차단)
* **IT 관리자 (`admin_vpn`, `10.10.99.2/32`):** `AllowedIPs = 10.10.10.0/24, 10.10.20.0/24, 10.10.25.0/24`
  * 방화벽 규칙: 위 대역에 대해 `TCP 22, 443, 3389, 5985, 8006` 허용

---

## 5. 계정·권한·자산·헬프데스크 운영 (AD 정합성 & SoD 한계 명시)

### 5.1 AD 플랫폼 및 자동화 도구

* **Samba AD는 PowerShell ActiveDirectory 모듈(`Get-ADUser`, `New-ADUser`)이 요구하는 ADWS를 지원하지 않습니다.**
* **Phase 2 기본:** **Windows Server 2022/2025 평가판(180일)** + PowerShell AD 모듈(`onboard_user.ps1`). (저사양 대안: Samba AD + `samba-tool` Bash 스크립트)

### 5.2 부서별 공유폴더 권한 매트릭스 및 SoD 현실적 한계

| 공유폴더 경로 (`\\CORP-FS-01\...`) | 보관 자료 | `G_IT` (일상) | `svc_backup` | `G_Sales` | `G_Design` | `G_Prod` | `G_WH` | `G_Admin` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `\Common_Notice` | 공지·SOP | F | R | R | R | R | R | M |
| `\Sales_Quotes` | 견적서·RFQ | \- | R | M | R | \- | \- | R |
| `\CAD_Source` | **원본 도면** | \- | R | \- | **M** | \- | \- | \- |
| `\CAD_Release` | **배포용 PDF** | \- | R | R | M | R | \- | \- |
| `\QC_Reports` | LOT 검사 성적서 | \- | R | R | R | M | R | \- |
| `\WH_Bonded` | 보세 반출입 대장 | \- | R | R | \- | \- | M | R |
| `\HR_Finance` | **인사·급여·계약** | **-** | **R** | \- | \- | \- | \- | **F** |

> **직무 분리(SoD)의 현실적 한계 명시:** `G_IT`에 `HR_Finance` 읽기 권한이 없더라도 **도메인 관리자(`Domain Admin`) 계정은 파일 소유권을 가져와 열람할 수 있습니다.** 실무적인 SoD를 갖추려면 ① **일상 업무 계정(`G_IT`)과 도메인 관리자 계정을 분리**하고, ② `HR_Finance` 폴더에 **접근 감사 로그(SACL — 읽기/소유권 변경/권한 변경 기록)** 를 반드시 활성화해야 합니다.

### 5.3 Snipe-IT 및 GLPI SLA (Phase 2 선택 확장)

* **Snipe-IT:** `CORP-PC-001` 자산번호, 시리얼, 사양, 소속 구역, 구매일/보증만료일, SW 라이선스 좌석 수/만료일 관리.
* **GLPI SLA:** P1(응답 15분 / 복구 2시간) · P2(30분 / 4시간) · P3(2시간 / 1영업일) · P4(1영업일 / 3영업일).

---

## 6. 모니터링·백업(NTFS ACL 보존)·DR 리허설

### 6.1 모니터링 (Pull 기반 수집)

* **Uptime Kuma (`VLAN 10`):** `OPNsense`, `CORP-DC-01`(`53/389/445`), `GLPI`, `Snipe-IT` 가용성 감시 + Webhook 알림.
* **디스크 사용률 수집:** `SRV → VLAN 10` 차단 정책을 깨뜨리지 않기 위해 서버에서 Push하지 않고, **`MGMT`에서 SSH(Linux)/WinRM(Windows)으로 Pull 점검**하거나 Zabbix로 전환합니다.

### 6.2 NTFS ACL 보존 Pull 백업 & SQL Server 네이티브 백업

> **중요 기술 제약:** **Linux `rsync -aX`를 SMB 마운트 위로 실행하면 Windows NTFS ACL이 보존되지 않습니다.** 또한 SMB 공유 권한과 NTFS 파일 권한은 별도로 관리됩니다.

* **보존 정책 (단일 기준 통일):** **일일 증분 7일 보존 + 주간 전체 4주 보존**
* **3-2-1 구성 (Phase 2 목표):** 원본(`VLAN 20/25`) → 로컬 Pull 백업(`CORP-BK-01`, `10.10.10.20`) → 오프사이트 주간 암호화 전송(`rclone crypt`). (※ 로컬 외장 디스크는 *오프라인*, 물리적 분리 시 *오프사이트*)
* **대상별 정확한 백업 도구:**
  * **파일서버 (`CORP-FS-01`):** Windows 백업 서버(`CORP-BK-01`)에서 **`robocopy /B /COPYALL`** 로 Pull 하거나, 백업 전 **`icacls /save`** 로 권한을 별도 내보내고 복원 시 **`icacls /restore`** 적용.
  * **SQL Server 2022 (`CORP-DB-01`):** DB 서버 로컬 예약 작업에서 **`sqlcmd`로 `BACKUP DATABASE ... TO DISK = '...bak'`** 생성 → `CORP-BK-01`이 Pull 인출.
  * **GLPI / Snipe-IT (MariaDB):** `mariadb-dump` / `mysqldump` 논리 덤프 후 Pull 인출.

### 6.3 Phase 2 DR 시나리오 및 RTO/RPO 실측표

| ID | 장애 주입 내용 | 복구 방식 | 목표 RPO / RTO | 실측 RPO / RTO |
| :---: | :--- | :--- | :---: | :--- |
| **DR-01** | `CAD_Release` / `Sales_Quotes` 파일 삭제 | `CORP-BK-01` 복원 + `icacls` NTFS 권한 보존 검증 | 24시간 / 30분 | `__` / `__`분 |
| **DR-02** | `QC Trace` 테스트 DB 손상 | `sqlcmd`로 **`RESTORE DATABASE ... FROM DISK = '...bak'`** 실행 + 앱 조회 확인 | 24시간 / 45분 | `__` / `__`분 |
| **DR-03** | `HQ_CORP ↔ SRV` 방화벽 차단 오설정 | Kuma 알림 → OPNsense 설정 복원 → 직원 PC 접속 확인 | 0 / 15분 | `__` / `__`분 |

---

## 7. Phase 2 구축 로드맵 (5\~7일, 일차별 완료 기준 포함)

| 일차 | 핵심 작업 항목 | 완료 기준 (Done Criteria) |
| :---: | :--- | :--- |
| **1\~2일차** | Proxmox VLAN-aware 브리지, OPNsense 인터페이스별 IN 규칙(4장), `GUEST_WIFI` DNS `1.1.1.1` 및 사내망 차단, WireGuard Split Tunnel | 각 구역 허용/차단 테스트 100% 일치 + `config.xml` 백업 완료 |
| **3일차** | `CORP-DC-01`(Windows Server 평가판 `corp.internal`) + `CORP-FS-01` + `CORP-DB-01` 분리 구축 및 도메인 가입 | `CORP-PC-001` 및 `CORP-DB-01` 도메인 가입·로그인·GPO 적용 검증 캡처 |
| **4일차** | 공유폴더 매트릭스(5.2), `G_IT` vs `Domain Admin` 분리, `HR_Finance` SACL 감사 로그, `SRV → OT:4840` 확인 | `prod01` 배포본 열람/원본 차단 + `HR_Finance` 접근 감사 이벤트 로그 확인 |
| **5일차** | Uptime Kuma(DC `53/389/445`) + `MGMT` Pull 디스크 점검, `CORP-BK-01` Pull 백업(`robocopy /B /COPYALL` 또는 `icacls`, `sqlcmd`) | 일일 7일·주간 4주 보존 정책 스크립트 1회 정상 종료 및 알림 수신 |
| **6일차** | `DR-01`, `DR-02`, `DR-03` 장애 주입 및 복구 리허설 | **RTO/RPO 실측 타임라인 및 복구 터미널 로그 3건** 확보 |
| **7일차** | (선택) Snipe-IT, GLPI SLA, `onboard_user.ps1`, FAQ RAG, 증적 마스킹 및 GitHub/PDF 패키징 | 민감정보 마스킹 완료(사설 IP `10.10.x.x` 유지, 공인 IP·키·토큰·비번 마스킹) |

---

## 8. GitHub 저장소 권장 구조

```text
corp-it-ops-lab/
├── README.md                              # Phase 1 MVP 요약, 홈랩 고지, Phase 2 안내
├── phase1-mvp/                            # 2 VM 로컬 계정 3장면 완결형 데모
│   ├── diagnose_access.ps1                # IP/DNS/445/공유 응답 진단 스크립트
│   ├── incident_report_INC-2026-001.md    # 1페이지 보고서 (해결 소요 시간·AI보조·인간판단)
│   └── evidence/                          # 장면 1~3 캡처 (영상 길이와 실측 시간 분리 표기)
└── phase2-full/                           # 단일 사업장 3구역 전체 랩
    ├── docs/                              # 토폴로지, 인터페이스별 방화벽표, SoD/SACL, DR 리포트
    ├── configs/                           # OPNsense 마스킹 export, WireGuard 예시, compose
    ├── scripts/                           # backup_pull.ps1, backup_mssql.ps1, onboard_user.ps1
    └── evidence/                          # 도메인 가입/GPO, Guest 1.1.1.1 격리, sqlcmd 복구 로그
```
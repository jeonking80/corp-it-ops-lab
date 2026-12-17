# OPNsense 인터페이스별 방화벽 규칙표 (Ingress 기준)

> **기준 문서:** `shipyard-it-ops-lab-plan_2.md` §4\
> **규칙 평가 원칙:** OPNsense는 **패킷이 처음 유입되는 출발지 인터페이스의 인바운드(IN) 규칙표**를 위에서 아래 순서로 평가합니다. 따라서 외부 인터넷 허용(`!RFC1918`)도 `WAN OUT`이 아니라 **각 출발지 인터페이스 표 하단**에 배치하며, 모든 표의 마지막 규칙은 **Default Deny (로그 기록)** 입니다.\
> **차단 동작 원칙 (`Block` vs `Reject`):** 모든 `DENY` 규칙의 OPNsense Action은 반드시 TCP RST/ICMP 오류를 되돌리지 않는 **`Block`** 으로 설정합니다(`Reject` 사용 시 `test_connectivity`에서 `REFUSED` 실패 판정). 타임아웃(`DENY`)만으로는 Windows 호스트 방화벽 드롭과 OPNsense 드롭을 구분할 수 없으므로 **OPNsense Live View** 차단 로그를 함께 확인합니다.

---

## 1. OPNsense 별칭 (Firewall → Aliases)

| 별칭 이름 | 유형 | 값 |
| :--- | :--- | :--- |
| `RFC1918` | Network(s) | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` |
| `AD_REQUIRED_PORTS` | Port(s) | `53, 88, 123, 135, 389, 445, 464, 636, 3268, 49152:65535` |
| `MGMT_PULL_TARGETS` | Network(s) | `10.10.20.0/24`, `10.10.25.0/24`, `10.10.30.0/24`, `10.10.40.0/24`, `10.10.50.0/24` |

> `AD_REQUIRED_PORTS`는 DNS(`53` TCP/UDP), Kerberos(`88` TCP/UDP), NTP(`123` UDP), RPC(`135` TCP), LDAP(`389` TCP/UDP), SMB/SYSVOL(`445` TCP), 비밀번호 변경(`464` TCP/UDP), LDAPS(`636` TCP), Global Catalog(`3268` TCP), 동적 RPC(`49152–65535` TCP)를 모두 포함해야 하므로 규칙 입력 시 프로토콜을 **TCP/UDP**로 지정합니다.

---

## 2. 인터페이스별 입력 순서 규칙표

### 2.1 `WAN`

| 순서 | 동작 | 프로토콜 | 출발지 | 목적지 | 목적지 포트 | 로그 | 용도 |
| :---: | :---: | :---: | :--- | :--- | :--- | :---: | :--- |
| 1 | **ALLOW** | UDP | `ANY` | `WAN address` | `51820` | — | WireGuard VPN 터널 수신 |
| 2 | **DENY** | ANY | `ANY` | `ANY` | `ANY` | Log | Default Deny (외부 직접 인입 차단) |

### 2.2 `MGMT` (`VLAN 10`, `10.10.10.0/24`)

| 순서 | 동작 | 프로토콜 | 출발지 | 목적지 | 목적지 포트 | 로그 | 용도 |
| :---: | :---: | :---: | :--- | :--- | :--- | :---: | :--- |
| 1 | **ALLOW** | ICMP | `MGMT net` | `MGMT address` (`10.10.10.1`) | `Echo Request` | — | 자기 VLAN 게이트웨이 Ping 확인 (`WO-04` 기준) |
| 2 | **ALLOW** | TCP/UDP | `MGMT net` | `10.10.20.10` (`CORP-DC-01`) | `53` | — | 관리망 DNS 해석 및 Kuma DNS 헬스체크 |
| 3 | **ALLOW** | TCP | `MGMT net` | `10.10.20.10` (`CORP-DC-01`) | `389, 445` | — | Uptime Kuma LDAP/SMB 헬스체크 |
| 4 | **ALLOW** | TCP | `10.10.10.15` (Kuma/Zabbix) | `MGMT_PULL_TARGETS` | `22, 5985` | — | Pull 방식 디스크·호스트 상태 수집 (`SRV → MGMT` 차단 유지) |
| 5 | **ALLOW** | ICMP | `10.10.10.15` (Kuma/Zabbix) | `MGMT_PULL_TARGETS` | `Echo Request` | — | 관리망 호스트 생존 확인 |
| 6 | **ALLOW** | TCP | `10.10.10.20` (`CORP-BK-01`) | `10.10.20.10` (`CORP-DC-01`) | `5985` | — | **`CORP-BK-01` Pull 디스크 점검 WinRM 허용** (SMB `445` 미확장) |
| 7 | **ALLOW** | TCP | `10.10.10.20` (`CORP-BK-01`) | `10.10.20.20`, `10.10.25.10` | `445, 5985` | — | **Pull 백업** (`icacls /save` WinRM + `robocopy`/`.bak` SMB 인출) |
| 8 | **ALLOW** | TCP | `MGMT net` | `!RFC1918` | `443` | — | Webhook 알림 및 `rclone` 오프사이트 전송 |
| 9 | **DENY** | ANY | `ANY` | `ANY` | `ANY` | Log | Default Deny |

### 2.3 `SRV` (`VLAN 20`, `10.10.20.0/24`)

| 순서 | 동작 | 프로토콜 | 출발지 | 목적지 | 목적지 포트 | 로그 | 용도 |
| :---: | :---: | :---: | :--- | :--- | :--- | :---: | :--- |
| 1 | **ALLOW** | ICMP | `SRV net` | `SRV address` (`10.10.20.1`) | `Echo Request` | — | 자기 VLAN 게이트웨이 Ping 확인 (`WO-04` 기준) |
| 2 | **ALLOW** | TCP/UDP | `10.10.20.10` (`CORP-DC-01`) | `!RFC1918` | `53` | — | 외부 DNS 포워딩 |
| 3 | **ALLOW** | UDP | `10.10.20.10` (`CORP-DC-01`) | `!RFC1918` | `123` | — | 외부 NTP 시각 동기화 |
| 4 | **ALLOW** | TCP | `SRV net` | `10.10.25.10` (`CORP-DB-01`) | `1433` | — | QC Trace / 앱 서버 MSSQL 조회·저장 |
| 5 | **ALLOW** | TCP | `SRV net` | `YARD_OT net` (`10.10.40.0/24`) | `4840` | — | **암호화 OPC UA 설비 수집 (`SRV → YARD_OT:4840`)** |
| 6 | **DENY** | ANY | `SRV net` | `MGMT net` (`10.10.10.0/24`) | `ANY` | Log | 침해된 서버가 백업·모니터링 저장소로 역접근 차단 |
| 7 | **ALLOW** | TCP | `SRV net` | `!RFC1918` | `80, 443` | — | OS 업데이트, Docker 이미지 Pull, 패키지 설치 |
| 8 | **DENY** | ANY | `ANY` | `ANY` | `ANY` | Log | Default Deny |

### 2.4 `SRV_DB` (`VLAN 25`, `10.10.25.0/24`)

| 순서 | 동작 | 프로토콜 | 출발지 | 목적지 | 목적지 포트 | 로그 | 용도 |
| :---: | :---: | :---: | :--- | :--- | :--- | :---: | :--- |
| 1 | **ALLOW** | ICMP | `SRV_DB net` | `SRV_DB address` (`10.10.25.1`) | `Echo Request` | — | 자기 VLAN 게이트웨이 Ping 확인 (`WO-04` 기준) |
| 2 | **ALLOW** | TCP/UDP | `10.10.25.10` (`CORP-DB-01`) | `10.10.20.10` (`CORP-DC-01`) | `AD_REQUIRED_PORTS` | — | `corp.internal` 도메인 가입·인증·GPO·DNS/NTP |
| 3 | **DENY** | ANY | `SRV_DB net` | `MGMT`, `HQ_CORP`, `YARD_OT`, `WH_BONDED`, `GUEST_WIFI` | `ANY` | Log | DB 구역에서 타 구역 직접 접속 차단 |
| 4 | **ALLOW** | TCP | `SRV_DB net` | `!RFC1918` | `443` | — | 보안 패치 (필요 시에만 개방, 평시 비활성화 권장) |
| 5 | **DENY** | ANY | `ANY` | `ANY` | `ANY` | Log | Default Deny |

### 2.5 `HQ_CORP` (`VLAN 30`, `10.10.30.0/24`)

| 순서 | 동작 | 프로토콜 | 출발지 | 목적지 | 목적지 포트 | 로그 | 용도 |
| :---: | :---: | :---: | :--- | :--- | :--- | :---: | :--- |
| 1 | **ALLOW** | ICMP | `HQ_CORP net` | `HQ_CORP address` (`10.10.30.1`) | `Echo Request` | — | 자기 VLAN 게이트웨이 Ping 확인 (`WO-04` 기준) |
| 2 | **ALLOW** | TCP/UDP | `HQ_CORP net` | `10.10.20.10` (`CORP-DC-01`) | `AD_REQUIRED_PORTS` | — | 내부 DNS/NTP·AD 인증·GPO (외부 `53/123` 직접 허용 제거) |
| 3 | **ALLOW** | TCP | `HQ_CORP net` | `10.10.20.20` (`CORP-FS-01`) | `445` | — | 도메인 사용자 파일서버 공유폴더 접속 |
| 4 | **ALLOW** | TCP | `HQ_CORP net` | `SRV net` (`10.10.20.0/24`) | `443` | — | GLPI·Snipe-IT·TradeFlow AI 앱 접속 |
| 5 | **DENY** | ANY | `HQ_CORP net` | `SRV_DB`, `YARD_OT`, `WH_BONDED` | `ANY` | Log | 사무 PC의 DB·OT·창고망 직접 접근 차단 |
| 6 | **ALLOW** | TCP | `HQ_CORP net` | `!RFC1918` | `80, 443` | — | 업무 웹·API 및 `winget` (`53/123` 제외) |
| 7 | **DENY** | ANY | `ANY` | `ANY` | `ANY` | Log | Default Deny |

### 2.6 `YARD_OT` (`VLAN 40`, `10.10.40.0/24`)

| 순서 | 동작 | 프로토콜 | 출발지 | 목적지 | 목적지 포트 | 로그 | 용도 |
| :---: | :---: | :---: | :--- | :--- | :--- | :---: | :--- |
| 1 | **ALLOW** | ICMP | `YARD_OT net` | `YARD_OT address` (`10.10.40.1`) | `Echo Request` | — | 자기 VLAN 게이트웨이 Ping 확인 (`WO-04` 기준) |
| 2 | **ALLOW** | TCP/UDP | `YARD_OT net` | `10.10.20.10` (`CORP-DC-01`) | `AD_REQUIRED_PORTS` | — | 현장 검사 PC 도메인 인증 |
| 3 | **ALLOW** | TCP | `YARD_OT net` | `SRV net` (`10.10.20.0/24`) | `443` | — | QC 웹 앱 접속 (DB `1433` 불허) |
| 4 | **DENY** | ANY | `YARD_OT net` | `!RFC1918` | `ANY` | Log | 현장 설비망 외부 인터넷 전면 차단 |
| 5 | **DENY** | ANY | `ANY` | `ANY` | `ANY` | Log | Default Deny (타 사내망 횡적 이동 차단) |

### 2.7 `WH_BONDED` (`VLAN 50`, `10.10.50.0/24`)

| 순서 | 동작 | 프로토콜 | 출발지 | 목적지 | 목적지 포트 | 로그 | 용도 |
| :---: | :---: | :---: | :--- | :--- | :--- | :---: | :--- |
| 1 | **ALLOW** | ICMP | `WH_BONDED net` | `WH_BONDED address` (`10.10.50.1`) | `Echo Request` | — | 자기 VLAN 게이트웨이 Ping 확인 (`WO-04` 기준) |
| 2 | **ALLOW** | TCP/UDP | `WH_BONDED net` | `10.10.20.10` (`CORP-DC-01`) | `53` | — | 창고망 내부 DNS 질의 (도메인 비가입) |
| 3 | **ALLOW** | TCP | `WH_BONDED net` | `SRV net` (`10.10.20.0/24`) | `443` | — | 보세창고 단말 WMS Lite 접속 |
| 4 | **DENY** | ANY | `WH_BONDED net` | `SRV_DB`, `HQ_CORP`, `YARD_OT` | `ANY` | Log | 창고망 횡적 이동 차단 |
| 5 | **DENY** | ANY | `ANY` | `ANY` | `ANY` | Log | Default Deny |

### 2.8 `GUEST_WIFI` (`VLAN 60`, `10.10.60.0/24`)

| 순서 | 동작 | 프로토콜 | 출발지 | 목적지 | 목적지 포트 | 로그 | 용도 |
| :---: | :---: | :---: | :--- | :--- | :--- | :---: | :--- |
| 1 | **ALLOW** | ICMP | `GUEST_WIFI net` | `GUEST_WIFI address` (`10.10.60.1`) | `Echo Request` | — | 자기 VLAN 게이트웨이 Ping 확인 (`RFC1918` 차단 전 예외 배치) |
| 2 | **ALLOW** | TCP/UDP | `GUEST_WIFI net` | `1.1.1.1` (외부 DNS) | `53` | — | 내부 DC 차단, 외부 DNS만 허용 |
| 3 | **DENY** | ANY | `GUEST_WIFI net` | `RFC1918` | `ANY` | Log | **사내망 전체 전면 차단** |
| 4 | **ALLOW** | TCP | `GUEST_WIFI net` | `!RFC1918` | `80, 443` | — | 방문객 일반 웹만 허용 |
| 5 | **DENY** | ANY | `ANY` | `ANY` | `ANY` | Log | Default Deny |

### 2.9 `WG_VPN` (`VLAN 99`, `10.10.99.0/24`)

> 피어별 Split Tunnel(`AllowedIPs`)과 방화벽 규칙을 일치시킵니다. 피어는 모두 도메인 비가입 테스트 단말입니다.

| 순서 | 동작 | 프로토콜 | 출발지 | 목적지 | 목적지 포트 | 로그 | 용도 |
| :---: | :---: | :---: | :--- | :--- | :--- | :---: | :--- |
| 1 | **ALLOW** | TCP/UDP | `10.10.99.10` (`sales_vpn`) | `10.10.20.10` (`CORP-DC-01`) | `53` | — | 외근 영업 내부 DNS 질의 |
| 2 | **ALLOW** | TCP | `10.10.99.10` (`sales_vpn`) | `10.10.20.10` (`CORP-DC-01`) | `88, 636` | — | 외근 영업 인증 (Kerberos/LDAPS) |
| 3 | **ALLOW** | TCP | `10.10.99.10` (`sales_vpn`) | `10.10.20.20` (`CORP-FS-01`) | `445` | — | 외근 영업 파일서버 공유폴더 접속 |
| 4 | **ALLOW** | TCP | `10.10.99.10` (`sales_vpn`) | `SRV net` (`10.10.20.0/24`) | `443` | — | 외근 영업 업무 웹 앱 접속 |
| 5 | **ALLOW** | TCP/UDP | `10.10.99.2` (`admin_vpn`) | `10.10.20.10` (`CORP-DC-01`) | `53` | — | IT 관리자 원격 내부 DNS 해석 (`admin_vpn.conf.example` 일치) |
| 6 | **ALLOW** | TCP | `10.10.99.2` (`admin_vpn`) | `MGMT`, `SRV`, `SRV_DB` | `22, 443, 3389, 5985, 8006` | — | IT 관리자 원격 관리 |
| 7 | **DENY** | ANY | `ANY` | `ANY` | `ANY` | Log | Default Deny (`sales_vpn`의 `MGMT`/`SRV_DB`/`OT`/`WH` 접근 차단) |

---

## 3. 기획안(v3 §4) 대비 보강 변경 이력

| 추가 규칙 | 변경 사유 | 보안 영향 통제 |
| :--- | :--- | :--- |
| **`MGMT` (`CORP-BK-01` `.20` → `CORP-DC-01` `.10`, TCP `5985`)** | Windows 백업 서버(`CORP-BK-01`)에서 `disk_check_pull.ps1` 실행 시 DC 디스크 수집 허용 | SMB `445` 미허용, `SRV → MGMT` 차단 및 `CORP-BK-01` 도메인 비가입 유지 |
| **`WG_VPN` (`admin_vpn` `.2` → `CORP-DC-01` `.10`, TCP/UDP `53`)** | `admin_vpn.conf.example`의 `DNS = 10.10.20.10` 내부 이름 해석 정합성 확보 | `admin_vpn` 피어에 한정, `sales_vpn` 분리 터널(`VLAN 20`) 불변 |
| **내부 VLAN별 게이트웨이 ICMP `Echo Request`** | `WO-04` 완료 기준("각 VLAN 테스트 VM이 해당 게이트웨이까지 Ping 성공") 충족 | 자기 인터페이스 게이트웨이(`.x.1`)로만 제한 (`GUEST_WIFI`도 타 `RFC1918` 차단 유지) |

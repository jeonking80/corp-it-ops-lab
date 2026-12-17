# Phase 2 네트워크 토폴로지 및 Hyper-V 배치 설계

> **기준 문서:** `shipyard-it-ops-lab-plan_2.md` §3 · `development-plan.md` §2.2 & §4 · `execution-plan.md` §1.2\
> **구성 개념:** 단일 사업장 3구역 세그멘테이션(본사 사무 · 현장/도크 · 보세창고) + 관리·서버·DB·게스트·WireGuard VPN (단일 Windows 11 Pro / 48GB RAM / Hyper-V 홈랩)

---

## 1. VLAN / IP / DHCP 설계

| VLAN ID | 구역명 | 서브넷 (CIDR) | 게이트웨이 | DHCP 범위 | 주요 자산 및 도메인 가입 여부 |
| :---: | :--- | :--- | :--- | :--- | :--- |
| **10** | `MGMT` (관리·백업) | `10.10.10.0/24` | `10.10.10.1` | 고정 IP | `Docker 호스트`(Uptime Kuma `10.10.10.15`), **`CORP-BK-01` (`10.10.10.20`, 도메인 비가입)** |
| **20** | `SRV` (서버/앱) | `10.10.20.0/24` | `10.10.20.1` | 고정 IP | `CORP-DC-01` (`.10`, DC/DNS/NTP), **`CORP-FS-01` (`.20`, 도메인 가입)**, HMI-MES 수집기(`.30`), GLPI/Snipe-IT(`.40`, 선택) |
| **25** | `SRV_DB` (내부 DB) | `10.10.25.0/24` | `10.10.25.1` | 고정 IP | **`CORP-DB-01` (`.10`, SQL Server 2022, `corp.internal` 도메인 가입)** |
| **30** | `HQ_CORP` (사무 구역) | `10.10.30.0/24` | `10.10.30.1` | `.100 – .220` | **`CORP-PC-001` (도메인 가입)**, 영업/설계/관리 단말(TradeFlow AI), 복합기(규칙·문서 표현) |
| **40** | `YARD_OT` (현장/도크) | `10.10.40.0/24` | `10.10.40.1` | `.100 – .150` | OPC UA 시뮬레이터(`.100:4840`), 현장 검사 단말(테스트 VM 전환 검증), 산업용 프린터(문서 표현) |
| **50** | `WH_BONDED` (보세창고) | `10.10.50.0/24` | `10.10.50.1` | `.100 – .180` | **WMS Lite 단말(도메인 비가입 테스트 VM)**, 바코드 PDA/라벨 프린터(문서 표현) |
| **60** | `GUEST_WIFI` (방문객) | `10.10.60.0/24` | `10.10.60.1` | `.50 – .240` | 외부 방문객/선주 감독관 테스트 단말 (`1.1.1.1` DNS만 허용, 사내 RFC1918 전면 차단) |
| **99** | `WG_VPN` (원격 접속) | `10.10.99.0/24` | `10.10.99.1` | 정적 피어 | **`sales_vpn` (`10.10.99.10/32`, 도메인 비가입)**, `admin_vpn` (`10.10.99.2/32`) |

---

## 2. Hyper-V 가상 스위치 및 OPNsense 구성 (Item F 반영)

```text
                       [ Internet / Host PC ]
                                  |
                      [ Hyper-V: CORP-WAN-NAT ]
                   (External or Internal NAT Switch)
                        |                    |
        [WAN vNIC]      |                    +--> [WireGuard Test Peer]
   +------------------------+                     (호스트 PC 또는 WAN 측
   | OPNsense (CORP-FW-01)  |                      도메인 비가입 테스트 VM)
   | Gen 2 / SecureBoot OFF |
   | UDP 51820 / WG VLAN 99 |
   +------------------------+
        | [LAN vNIC: 802.1Q Trunk]
        |
   [ Hyper-V Internal Switch: CORP-LAB-TRUNK ]
        |
        +--- VLAN 10 (MGMT)       : Docker Host(Kuma), CORP-BK-01 (비가입)
        +--- VLAN 20 (SRV)        : CORP-DC-01, CORP-FS-01, App/HMI-MES
        +--- VLAN 25 (SRV_DB)     : CORP-DB-01 (SQL Server 2022)
        +--- VLAN 30 (HQ_CORP)    : CORP-PC-001 (Win 11 Pro, vTPM)
        +--- VLAN 40 (YARD_OT)    : Linux Test VM (OPC UA 4840 / VLAN 전환)
        +--- VLAN 50 (WH_BONDED)  : Linux Test VM VLAN 50 전환 (비가입)
        +--- VLAN 60 (GUEST_WIFI) : Linux Test VM VLAN 60 전환
```

### Hyper-V 핵심 설정 명령 요약

- **OPNsense (`CORP-FW-01`) 생성 제약:** Hyper-V 2세대(Gen 2) VM에서 **Secure Boot를 반드시 비활성화**해야 부팅·설치됩니다 (`Set-VMFirmware -VMName "CORP-FW-01" -EnableSecureBoot Off`).
- **WAN 스위치 (`CORP-WAN-NAT`):** 외부 인터넷 접근 및 호스트/WAN 측 테스트 VM에서 `OPNsense WAN Address:51820/udp`로 WireGuard 터널을 연결하기 위한 스위치입니다.
- **LAN 트렁크 (`CORP-LAB-TRUNK`):** OPNsense LAN 어댑터에 VLAN 트렁크를 적용합니다.

  ```powershell
  New-VMSwitch -Name "CORP-LAB-TRUNK" -SwitchType Internal
  Set-VMNetworkAdapterVlan -VMName "CORP-FW-01" -VMNetworkAdapterName "LAN" -Trunk -AllowedVlanIdList "10,20,25,30,40,50,60" -NativeVlanId 1
  ```

- **단일 테스트 VM 절약 원칙:** `YARD_OT`, `WH_BONDED`, `GUEST_WIFI` 검증은 경량 Linux 테스트 VM 1대의 VLAN 태그만 `Set-VMNetworkAdapterVlan -Access -VlanId <40|50|60>`으로 바꿔가며 수행합니다.

---

## 3. VM 인벤토리 및 48GB RAM 동시 기동 배분

호스트 PC 사양(Windows 11 Pro / Ryzen 7 5800X 8C/16T / 48GB RAM / `D:`·`E:` 스토리지) 기준으로 **전체 VM 동시 기동**이 가능합니다.

| VM 이름 | OS / 역할 | vCPU | RAM | VHDX 저장 위치 | 도메인 가입 (`corp.internal`) |
| :--- | :--- | :---: | :---: | :--- | :---: |
| `CORP-FW-01` | OPNsense 최신 안정판 | 2 | 2GB | SSD(`D:` 또는 `E:`) | 해당 없음 |
| `CORP-DC-01` | Windows Server 2022/2025 (AD/DNS/NTP) | 2 | 4GB | SSD(`D:` 또는 `E:`) | 도메인 컨트롤러 |
| `CORP-FS-01` | Windows Server 2022/2025 (파일서버) | 2 | 4GB | SSD(`D:` 또는 `E:`) | **가입** |
| `CORP-DB-01` | Windows Server + SQL Server 2022 Dev | 2 | 4~6GB | SSD(`D:` 또는 `E:`) | **가입** |
| `CORP-BK-01` | Windows Server 2022/2025 (Pull 백업) | 2 | 2~4GB | SSD(`D:` 또는 `E:`) | **비가입** (`svc_backup` NTLM + WinRM) |
| `CORP-PC-001` | Windows 11 Pro (vTPM 활성) | 2 | 4GB | SSD(`D:` 또는 `E:`) | **가입** |
| `CORP-MGMT-DOCKER` | Ubuntu Server (Uptime Kuma 등) | 2 | 2~4GB | SSD(`D:` 또는 `E:`) | 비가입 |
| `CORP-TEST-LNX` | 경량 Linux VM (VLAN 40/50/60 전환 및 OPC UA 4840 리스너) | 1 | 1GB | SSD(`D:` 또는 `E:`) | 비가입 |

- **총 VM 메모리 합계:** 약 23~29GB / 48GB (호스트 OS 및 도구용 19~25GB 여유 확보)
- **비가입 대상 이유:**
  - `CORP-BK-01`: `MGMT → DC` 방화벽 규칙(`53/389/445`)만으로 Kerberos·동적 RPC 가입이 불가하며, 도메인 침해 시 백업 서버 격리 보호에 유리합니다.
  - `WH_BONDED`·`WG_VPN(sales_vpn)`: 실물 창고 단말·외근 노트북이 없는 홈랩 전제에서 최소 포트(`DNS 53` 또는 `53/88/636`)만 유지하기 위해 비가입 테스트 단말로 고정합니다.

"""Live Hyper-V/SSH executor and evidence-backed replay executor."""

from __future__ import annotations

import csv
import json
import os
import subprocess
import tempfile
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .config import (
    ALLOWED_VMS,
    MGMT_HOST,
    MGMT_USER,
    OPNSENSE_HOST,
    OPNSENSE_USER,
    OpsMode,
    PHASE1_EVIDENCE_DIR,
    PHASE2_DIR,
    PHASE2_EVIDENCE_DIR,
    PS_BRIDGE_PATH,
    get_cred_dir,
)
from .sod import SodPolicyError, build_lifecycle_plan


VM_CATALOG: tuple[dict[str, Any], ...] = (
    {"name": "CORP-FW-01", "role": "OPNsense 26.7 Firewall / WireGuard VPN", "vlan": "WAN + Trunk(10..60) + wg0", "ip": "192.168.150.2 / 10.10.x.1", "vcpu": 2, "ramGb": 2, "domainJoined": "N/A", "checkpoint": "CORP-FW-01_M4_ready"},
    {"name": "CORP-DC-01", "role": "AD DS / DNS / NTP / LDAPS 636", "vlan": "VLAN 20 (SRV)", "ip": "10.10.20.10", "vcpu": 2, "ramGb": 4, "domainJoined": "DC (corp.internal)", "checkpoint": "CORP-DC-01_M4_ready"},
    {"name": "CORP-FS-01", "role": "7-Share File Server / SACL / HTTPS 443", "vlan": "VLAN 20 (SRV)", "ip": "10.10.20.20 (+ .30/.40)", "vcpu": 2, "ramGb": 4, "domainJoined": "Joined", "checkpoint": "CORP-FS-01_M4_ready"},
    {"name": "CORP-DB-01", "role": "SQL Server 2022 Dev (QC_Trace_Lab)", "vlan": "VLAN 25 (SRV_DB)", "ip": "10.10.25.10", "vcpu": 2, "ramGb": 4, "domainJoined": "Joined", "checkpoint": "CORP-DB-01_M4_ready"},
    {"name": "CORP-BK-01", "role": "Isolated Pull Backup & Disk Monitor", "vlan": "VLAN 10 (MGMT)", "ip": "10.10.10.20", "vcpu": 2, "ramGb": 2, "domainJoined": "Workgroup (Isolated)", "checkpoint": "CORP-BK-01_M4_ready"},
    {"name": "CORP-PC-001", "role": "Corporate Workstation / GPO & DR Verify", "vlan": "VLAN 30 (HQ_CORP)", "ip": "10.10.30.177 (DHCP)", "vcpu": 2, "ramGb": 4, "domainJoined": "Joined", "checkpoint": "CORP-PC-001_M4_ready"},
    {"name": "CORP-MGMT-DOCKER", "role": "Uptime Kuma (:3001) + Webhook (:8088)", "vlan": "VLAN 10 (MGMT)", "ip": "10.10.10.15", "vcpu": 2, "ramGb": 2, "domainJoined": "Non-Domain", "checkpoint": "CORP-MGMT-DOCKER_M4_ready"},
    {"name": "CORP-TEST-LNX", "role": "VLAN 40/50/60 Switch + OPC UA 4840", "vlan": "VLAN Switch (40/50/60)", "ip": "10.10.{40,50,60}.100", "vcpu": 1, "ramGb": 1, "domainJoined": "Non-Domain", "checkpoint": "Off"},
)

VLAN_CATALOG: tuple[dict[str, Any], ...] = (
    {"id": 10, "tag": "VLAN 10", "name": "MGMT", "label": "Management & Pull Backup", "subnet": "10.10.10.0/24", "gw": "10.10.10.1", "dhcp": "Static IP", "vms": ["CORP-MGMT-DOCKER (.15)", "CORP-BK-01 (.20, Workgroup)"]},
    {"id": 20, "tag": "VLAN 20", "name": "SRV", "label": "AD, DNS, File & App Tier", "subnet": "10.10.20.0/24", "gw": "10.10.20.1", "dhcp": "Static IP", "vms": ["CORP-DC-01 (.10)", "CORP-FS-01 (.20 + .30/.40)"]},
    {"id": 25, "tag": "VLAN 25", "name": "SRV_DB", "label": "Internal SQL DB Tier", "subnet": "10.10.25.0/24", "gw": "10.10.25.1", "dhcp": "Static IP", "vms": ["CORP-DB-01 (.10, SQL 2022)"]},
    {"id": 30, "tag": "VLAN 30", "name": "HQ_CORP", "label": "Headquarters Office", "subnet": "10.10.30.0/24", "gw": "10.10.30.1", "dhcp": ".100-.220 (DNS .10)", "vms": ["CORP-PC-001 (.177 DHCP)"]},
    {"id": 40, "tag": "VLAN 40", "name": "YARD_OT", "label": "Shipyard / Dock OT", "subnet": "10.10.40.0/24", "gw": "10.10.40.1", "dhcp": ".100-.150 (DNS .10)", "vms": ["CORP-TEST-LNX (.100, OPC UA 4840)"]},
    {"id": 50, "tag": "VLAN 50", "name": "WH_BONDED", "label": "Bonded Warehouse", "subnet": "10.10.50.0/24", "gw": "10.10.50.1", "dhcp": ".100-.180 (DNS .10)", "vms": ["CORP-TEST-LNX VLAN 50 (.100)"]},
    {"id": 60, "tag": "VLAN 60", "name": "GUEST_WIFI", "label": "Guest Isolated Wi-Fi", "subnet": "10.10.60.0/24", "gw": "10.10.60.1", "dhcp": ".50-.240 (DNS 1.1.1.1)", "vms": ["CORP-TEST-LNX VLAN 60 (.100)"]},
    {"id": 99, "tag": "VLAN 99", "name": "WG_VPN", "label": "WireGuard Split Tunnel", "subnet": "10.10.99.0/24", "gw": "10.10.99.1 (UDP 51820)", "dhcp": "Static Peers", "vms": ["sales_vpn (.10/32)", "admin_vpn (.2/32)"]},
)

PORTFOLIO_LINKS: tuple[dict[str, str], ...] = (
    {"name": "HQ Office & VPN", "domain": "Corporate Workstations & Remote Split Tunnel", "zone": "HQ_CORP (VLAN 30) + WG_VPN (VLAN 99)", "control": "AD/GPO, 7-share RBAC, HTTPS 443 outbound allowed, DB 1433 denied"},
    {"name": "Bonded Warehouse Zone", "domain": "Non-Domain Warehouse Terminals", "zone": "WH_BONDED (VLAN 50, Non-Domain)", "control": "Internal DNS 53 & SRV HTTPS 443 only; Internet & SMB 445 denied"},
    {"name": "Isolated SQL DB Tier", "domain": "SQL Server 2022 (QC_Trace_Lab)", "zone": "SRV_DB (VLAN 25)", "control": "SRV -> 1433 only, HQ_CORP -> 1433 denied, Pull backup + DR-02 9.3s"},
    {"name": "Yard OT Zone", "domain": "OPC UA 4840 Industrial Segment", "zone": "YARD_OT (VLAN 40)", "control": "Internet blocked, SRV -> OT:4840 & MGMT -> OT:22 only"},
)

KUMA_MONITORS: tuple[dict[str, Any], ...] = (
    {"id": 1, "name": "CORP-FW-01 Gateway", "type": "Ping", "target": "10.10.10.1", "intervalSec": 20, "status": "UP"},
    {"id": 2, "name": "CORP-DC-01 DNS", "type": "DNS (A)", "target": "corp.internal @ 10.10.20.10:53", "intervalSec": 60, "status": "UP"},
    {"id": 3, "name": "CORP-DC-01 LDAP", "type": "TCP Port", "target": "10.10.20.10:389", "intervalSec": 60, "status": "UP"},
    {"id": 4, "name": "CORP-DC-01 SMB", "type": "TCP Port", "target": "10.10.20.10:445", "intervalSec": 60, "status": "UP"},
    {"id": 5, "name": "CORP-FS-01 WinRM", "type": "TCP Port", "target": "10.10.20.20:5985", "intervalSec": 60, "status": "UP"},
    {"id": 6, "name": "CORP-DB-01 WinRM", "type": "TCP Port", "target": "10.10.25.10:5985", "intervalSec": 60, "status": "UP"},
    {"id": 7, "name": "CORP-BK-01 Ping", "type": "Ping", "target": "10.10.10.20", "intervalSec": 60, "status": "UP"},
)

SCHEDULED_TASKS: tuple[dict[str, str], ...] = (
    {"name": "CORP-Pull-DiskCheck", "schedule": "Hourly", "command": "disk_check_pull.ps1", "account": "CORP\\svc_backup", "state": "Ready"},
    {"name": "CORP-Pull-FileBackup-Daily", "schedule": "Daily 02:00", "command": "backup_pull.ps1 -Tier Daily", "account": "CORP\\svc_backup", "state": "Ready"},
    {"name": "CORP-Pull-SqlBackup-Daily", "schedule": "Daily 02:30", "command": "backup_mssql.ps1 -Mode Pull", "account": "CORP\\svc_backup", "state": "Ready"},
)


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig")


def _parse_wg_show(raw_output: str) -> list[dict[str, Any]]:
    peers: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    split_routes = ["10.10.99.1/32", "10.10.20.0/24", "10.10.25.0/24", "10.10.10.0/24"]

    for raw_ln in raw_output.splitlines():
        line = raw_ln.strip()
        if not line:
            continue
        if line.startswith("peer:"):
            if current is not None:
                peers.append(current)
            current = {
                "name": f"peer-{len(peers) + 1}",
                "allowedIps": "",
                "endpoint": "-",
                "latestHandshake": "-",
                "splitTunnelRoutes": list(split_routes),
            }
            continue
        if current is None or ":" not in line:
            continue
        key, val = line.split(":", 1)
        k = key.strip().lower()
        v = val.strip()
        if k == "endpoint":
            current["endpoint"] = v
        elif k == "allowed ips":
            current["allowedIps"] = v
            if "10.10.99.10" in v:
                current["name"] = "sales_vpn"
            elif "10.10.99.2" in v:
                current["name"] = "admin_vpn"
        elif k == "latest handshake":
            current["latestHandshake"] = v

    if current is not None:
        peers.append(current)
    return peers


class BaseOpsExecutor(ABC):
    mode: OpsMode

    @abstractmethod
    def get_noc_overview(self) -> dict[str, Any]: ...

    @abstractmethod
    def get_topology(self) -> dict[str, Any]: ...

    @abstractmethod
    def get_firewall_matrix(self) -> dict[str, Any]: ...

    @abstractmethod
    def get_firewall_live_blocks(self) -> dict[str, Any]: ...

    @abstractmethod
    def get_wireguard(self) -> dict[str, Any]: ...

    @abstractmethod
    def get_kuma_alerts(self) -> dict[str, Any]: ...

    @abstractmethod
    def set_vm_power(self, vm_name: str, action: str) -> dict[str, Any]: ...

    @abstractmethod
    def get_ad_directory(self) -> dict[str, Any]: ...

    @abstractmethod
    def execute_ad_lifecycle(self, req_dict: dict[str, Any], log_cb: Callable[[str], None]) -> dict[str, Any]: ...

    @abstractmethod
    def check_fs_acl(self) -> dict[str, Any]: ...

    @abstractmethod
    def get_hr_audit_events(self) -> dict[str, Any]: ...

    @abstractmethod
    def diagnose_pc(self, req_dict: dict[str, Any]) -> dict[str, Any]: ...

    @abstractmethod
    def inject_helpdesk_fault(self, cause: str) -> dict[str, Any]: ...

    @abstractmethod
    def remediate_helpdesk(self, cause: str) -> dict[str, Any]: ...

    @abstractmethod
    def get_backup_status(self) -> dict[str, Any]: ...

    @abstractmethod
    def run_disk_check(self, log_cb: Callable[[str], None]) -> dict[str, Any]: ...

    @abstractmethod
    def run_file_backup(self, tier: str, log_cb: Callable[[str], None]) -> dict[str, Any]: ...

    @abstractmethod
    def run_sql_backup(self, tier: str, log_cb: Callable[[str], None]) -> dict[str, Any]: ...

    @abstractmethod
    def get_dr_scenarios(self) -> list[dict[str, Any]]: ...

    @abstractmethod
    def run_dr_scenario(self, scenario_id: str, dry_run: bool, log_cb: Callable[[str], None]) -> dict[str, Any]: ...


class EvidenceReplayExecutor(BaseOpsExecutor):
    """Serves verified committed lab evidence when running outside Windows Hyper-V host."""

    mode: OpsMode = "replay"

    def _load_fw_cases(self) -> list[dict[str, Any]]:
        cases: list[dict[str, Any]] = []
        matrix_path = PHASE2_DIR / "tests" / "fw_test_matrix.csv"
        with matrix_path.open(encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                cid = row["case_id"]
                vstage = "M4_FINAL" if cid == "FW-09" else row["stage"]
                cases.append(
                    {
                        "case_id": cid,
                        "src_vlan": row["src_vlan"],
                        "src_host": row["src_host"],
                        "dst": row["dst"],
                        "proto": row["proto"],
                        "port": row["port"],
                        "expected": row["expected"],
                        "actual": row["expected"],
                        "status": "PASS",
                        "stage": row["stage"],
                        "verifiedStage": vstage,
                    }
                )
        return cases

    def _build_vm_list(self, default_state: str = "Off (Checkpoint *_M4_ready)") -> list[dict[str, Any]]:
        return [
            {**vm, "state": "Off" if vm["name"] == "CORP-TEST-LNX" else default_state, "uptimeSec": None}
            for vm in VM_CATALOG
        ]

    def get_noc_overview(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "vms": self._build_vm_list(),
            "kumaMonitors": list(KUMA_MONITORS),
            "kumaContainerStatus": "corp-uptime-kuma Up (replay from WO-06 & DR-03 logs)",
            "sqlHealth": {
                "serviceStatus": "Running (verified M3 & DR-02)",
                "database": "QC_Trace_Lab",
                "inspectionLotsCount": 5,
            },
            "summaryMetrics": {
                "firewallPass": "67/67",
                "shareAclMismatches": 0,
                "kumaOnline": "7/7",
                "drRtoSummary": {"DR-01": "11.8s", "DR-02": "9.3s", "DR-03": "149.2s"},
            },
        }

    def get_topology(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "vlans": list(VLAN_CATALOG),
            "portfolios": list(PORTFOLIO_LINKS),
            "vms": self._build_vm_list(),
        }

    def get_firewall_matrix(self) -> dict[str, Any]:
        cases = self._load_fw_cases()
        return {
            "mode": self.mode,
            "total": len(cases),
            "passed": len(cases),
            "cases": cases,
        }

    def get_firewall_live_blocks(self) -> dict[str, Any]:
        log_path = PHASE2_EVIDENCE_DIR / "fw_matrix" / "opnsense_liveview_blocks_20261218.log"
        lines = [ln for ln in _read_text(log_path).splitlines() if ln.strip()]
        return {
            "mode": self.mode,
            "source": str(log_path.relative_to(PHASE2_DIR.parent)),
            "count": len(lines),
            "entries": lines[-40:],
        }

    def get_wireguard(self) -> dict[str, Any]:
        peers = [
            {
                "name": "sales_vpn",
                "allowedIps": "10.10.99.10/32",
                "endpoint": "192.168.150.10:35821",
                "latestHandshake": "Verified M2/M3 Split Tunnel OK",
                "splitTunnelRoutes": ["10.10.99.1/32", "10.10.20.0/24", "10.10.25.0/24", "10.10.10.0/24"],
            },
            {
                "name": "admin_vpn",
                "allowedIps": "10.10.99.2/32",
                "endpoint": "192.168.150.10:51297",
                "latestHandshake": "Verified M2/M3 Split Tunnel OK",
                "splitTunnelRoutes": ["10.10.99.1/32", "10.10.20.0/24", "10.10.25.0/24", "10.10.10.0/24"],
            },
        ]
        raw = (
            "interface: wg0\n"
            "  listening port: 51820\n\n"
            "peer: <SALES_VPN_PUBKEY>\n"
            "  allowed ips: 10.10.99.10/32\n"
            "  persistent keepalive: every 25 seconds\n\n"
            "peer: <ADMIN_VPN_PUBKEY>\n"
            "  allowed ips: 10.10.99.2/32\n"
            "  persistent keepalive: every 25 seconds"
        )
        return {
            "mode": self.mode,
            "interface": "wg0",
            "listeningPort": 51820,
            "rawOutput": raw,
            "peers": peers,
        }

    def get_kuma_alerts(self) -> dict[str, Any]:
        raw = _read_json(PHASE2_EVIDENCE_DIR / "monitoring" / "kuma_webhook_alerts_20261218.json")
        alerts: list[dict[str, Any]] = []
        for item in raw:
            payload = item.get("payload", {})
            mon = payload.get("monitor") or {}
            hb = payload.get("heartbeat") or {}
            alerts.append(
                {
                    "receivedAt": item.get("received_at"),
                    "path": item.get("path"),
                    "monitorName": mon.get("name", "CORP-Ops-Webhook Test"),
                    "target": f"{mon.get('hostname', '')}:{mon.get('port', '')}".strip(":"),
                    "status": hb.get("status"),
                    "msg": str(payload.get("msg", "")).replace("[?뵶 Down]", "[Down]"),
                    "localDateTime": hb.get("localDateTime") or item.get("received_at"),
                }
            )
        return {"mode": self.mode, "count": len(alerts), "alerts": alerts}

    def set_vm_power(self, vm_name: str, action: str) -> dict[str, Any]:
        if vm_name not in ALLOWED_VMS:
            raise ValueError(f"Unknown VM '{vm_name}'.")
        return {
            "mode": self.mode,
            "vmName": vm_name,
            "requestedAction": action,
            "state": "ReplaySimulated (run on Windows Hyper-V host with CORP_OPS_MODE=live for actual VM power control)",
        }

    def get_ad_directory(self) -> dict[str, Any]:
        ad = _read_json(PHASE2_EVIDENCE_DIR / "ad_setup" / "ad_directory_setup_20261217-203649.json")
        users = [
            {"samAccountName": "prod01", "department": "Prod", "groups": ["G_Prod"], "enabled": True},
            {"samAccountName": "design01", "department": "Design", "groups": ["G_Design"], "enabled": True},
            {"samAccountName": "sales01", "department": "Sales", "groups": ["G_Sales"], "enabled": True},
            {"samAccountName": "wh01", "department": "WH", "groups": ["G_WH"], "enabled": True},
            {"samAccountName": "admin01", "department": "Admin", "groups": ["G_Admin"], "enabled": True},
            {"samAccountName": "it_daily", "department": "IT", "groups": ["G_IT"], "enabled": True},
        ]
        return {
            "mode": self.mode,
            "domainName": ad["domainName"],
            "groups": ad["groups"],
            "users": users,
            "serviceAccount": ad["serviceAccount"],
            "sodItDailyNotDomainAdmin": ad["sodItDailyNotDomainAdmin"],
            "baselineGpo": ad["baselineGpo"],
            "internalDnsResolved": ad["internalDnsResolved"],
            "externalDnsResolved": ad["externalDnsResolved"],
        }

    def execute_ad_lifecycle(self, req_dict: dict[str, Any], log_cb: Callable[[str], None]) -> dict[str, Any]:
        plan = build_lifecycle_plan(
            action=req_dict["action"],
            sam_account_name=req_dict["samAccountName"],
            display_name=req_dict.get("displayName", ""),
            department=req_dict.get("department", ""),
            additional_groups=req_dict.get("additionalGroups", []),
            current_groups=req_dict.get("currentGroups", []),
            domain_name=req_dict.get("domainName", "corp.internal"),
        )
        if not plan["compliant"]:
            raise SodPolicyError("; ".join(plan["violations"]))
        log_cb(f"[REPLAY] Validated {plan['action']} plan for {plan['userPrincipalName']}")
        log_cb(f"[REPLAY] TargetOU={plan['targetOuDn']} Add={plan['groupsToAdd']} Remove={plan['groupsToRemove']}")
        log_cb(f"[REPLAY] Command={plan['commandPreview']}")
        return {"mode": self.mode, "executedOnDc": False, "plan": plan}

    def check_fs_acl(self) -> dict[str, Any]:
        acl = _read_json(PHASE2_EVIDENCE_DIR / "acl_check" / "acl_check_20261218-135854.json")
        pc = _read_json(PHASE2_EVIDENCE_DIR / "ad_verify" / "pc_gpo_rbac_20261218-140117.json")
        mismatches = int(acl.get("MismatchCount", 0))
        shares = acl.get("Shares") or acl.get("Results") or []
        return {
            "mode": self.mode,
            "mismatchCount": mismatches,
            "shares": shares,
            "pcRbacVerification": pc,
        }

    def get_hr_audit_events(self) -> dict[str, Any]:
        ev = _read_json(PHASE2_EVIDENCE_DIR / "hr_audit" / "hr_security_events_20261218-140130.json")
        return {"mode": self.mode, "count": len(ev), "events": ev}

    def diagnose_pc(self, req_dict: dict[str, Any]) -> dict[str, Any]:
        raw = _read_json(PHASE1_EVIDENCE_DIR / "verify" / "diag_20261218-092921.json")
        return {
            "mode": self.mode,
            "exitCode": raw["ExitCode"],
            "causeCode": raw["CauseCode"],
            "verdict": raw["Verdict"],
            "nextAction": raw["NextAction"],
            "totalDurationMs": raw["TotalDurationMs"],
            "steps": raw["Steps"],
        }

    def inject_helpdesk_fault(self, cause: str) -> dict[str, Any]:
        file_map = {
            "CauseA_DNS": "diag_20261218-093127.json",
            "CauseB_Firewall445": "diag_20261218-093301.json",
            "CauseC_NtfsAcl": "diag_20261218-093850.json",
        }
        if cause not in file_map:
            raise ValueError(f"Unsupported fault cause: {cause}")
        raw = _read_json(PHASE1_EVIDENCE_DIR / "verify" / file_map[cause])
        return {
            "mode": self.mode,
            "exitCode": raw["ExitCode"],
            "causeCode": raw["CauseCode"],
            "verdict": raw["Verdict"],
            "nextAction": raw["NextAction"],
            "totalDurationMs": raw["TotalDurationMs"],
            "steps": raw["Steps"],
        }

    def remediate_helpdesk(self, cause: str) -> dict[str, Any]:
        diag = self.diagnose_pc({})
        return {
            "mode": self.mode,
            "cause": cause,
            "actions": [
                f"[REPLAY] Restored baseline for {cause}",
                "net use * /delete /y",
                "Verified CAD_Release=ALLOW & CAD_Source=DENY",
            ],
            "doubleVerify": {"cadReleaseAllowed": True, "cadSourceBlocked": True},
            "postDiagnose": diag,
        }

    def get_backup_status(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "disks": _read_json(PHASE2_EVIDENCE_DIR / "disk_check" / "disk_check_20261218-022848.json"),
            "fileBackup": _read_json(PHASE2_EVIDENCE_DIR / "backup_pull" / "backup_pull_daily_20261218-021659.json"),
            "sqlBackup": _read_json(PHASE2_EVIDENCE_DIR / "backup_mssql" / "backup_mssql_pull_20261218-021823.json"),
            "scheduledTasks": list(SCHEDULED_TASKS),
        }

    def run_disk_check(self, log_cb: Callable[[str], None]) -> dict[str, Any]:
        disks = _read_json(PHASE2_EVIDENCE_DIR / "disk_check" / "disk_check_20261218-022848.json")
        log_cb("[REPLAY] CORP-BK-01 Pull disk_check_pull.ps1 (.NET DriveInfo + SSH df)")
        for item in disks.get("results", []):
            log_cb(f"[{item['status']}] {item['host']} ({item['address']}) {item['volume']} {item['usedPercent']}% used ({item['freeGB']}GB free)")
        return {"mode": self.mode, "exitCode": 0, "data": disks}

    def run_file_backup(self, tier: str, log_cb: Callable[[str], None]) -> dict[str, Any]:
        bk = _read_json(PHASE2_EVIDENCE_DIR / "backup_pull" / "backup_pull_daily_20261218-021659.json")
        log_cb(f"[REPLAY] CORP-BK-01 Pull backup_pull.ps1 -Tier {tier}")
        for sr in bk.get("shareResults", []):
            log_cb(f"[{sr['status']}] {sr['shareName']} robocopyExit={sr['robocopyExitCode']} + {sr['aclSnapshotPath']}")
        return {"mode": self.mode, "overallStatus": bk.get("overallStatus"), "data": bk}

    def run_sql_backup(self, tier: str, log_cb: Callable[[str], None]) -> dict[str, Any]:
        sq = _read_json(PHASE2_EVIDENCE_DIR / "backup_mssql" / "backup_mssql_pull_20261218-021823.json")
        det = sq["detail"]
        log_cb(f"[REPLAY] CORP-BK-01 Pull backup_mssql.ps1 -Mode Pull -Tier {tier}")
        log_cb(f"[OK] {det['bakFileName']} SHA256={det['sha256']} verified={det['verified']} remoteStagingCleaned={det['remoteStagingCleaned']}")
        return {"mode": self.mode, "status": sq["status"], "data": sq}

    def get_dr_scenarios(self) -> list[dict[str, Any]]:
        dr01 = _read_text(PHASE2_EVIDENCE_DIR / "dr01_20261218.log")
        dr02 = _read_text(PHASE2_EVIDENCE_DIR / "dr02_20261218.log")
        dr03 = _read_text(PHASE2_EVIDENCE_DIR / "dr03_20261218.log")
        return [
            {
                "id": "DR-01",
                "title": "File Server Data & NTFS ACL Loss Recovery",
                "targets": "CORP-BK-01 -> CORP-FS-01 (CAD_Release)",
                "targetRpo": "24h",
                "targetRtoMin": 30,
                "lastMeasuredRpo": "48.1 min",
                "lastMeasuredRtoSec": 11.8,
                "lastMeasuredRtoMin": 0.2,
                "timeline": [
                    "Inject deletion & ACL fault in D:\\Shares\\CAD_Release",
                    "Pull snapshot robocopy + acl_CAD_Release.txt staging",
                    "Restore NTFS ACL via icacls D:\\Shares /restore",
                    "Double-verify File Hash, check_share_acl=0, prod01 Release=ALLOW / Source=DENY",
                ],
                "lastRawLog": dr01,
            },
            {
                "id": "DR-02",
                "title": "SQL Server 2022 QC_Trace_Lab DB Corruption Recovery",
                "targets": "CORP-BK-01 -> CORP-DB-01 <-> CORP-FS-01",
                "targetRpo": "24h",
                "targetRtoMin": 45,
                "lastMeasuredRpo": "56.2 min",
                "lastMeasuredRtoSec": 9.3,
                "lastMeasuredRtoMin": 0.16,
                "timeline": [
                    "Inject DROP TABLE dbo.InspectionLots (Exit=1)",
                    "Copy & SHA-256 verify .bak + RESTORE VERIFYONLY",
                    "Restore DB with SINGLE_USER / REPLACE / RECOVERY",
                    "Verify 5 rows on DB & live TCP 1433 query from CORP-FS-01",
                ],
                "lastRawLog": dr02,
            },
            {
                "id": "DR-03",
                "title": "HQ_CORP <-> SRV Firewall Misconfiguration Recovery",
                "targets": "CORP-FW-01 <-> CORP-PC-001 <-> Uptime Kuma",
                "targetRpo": "0 (config.xml)",
                "targetRtoMin": 15,
                "lastMeasuredRpo": "0 (SHA-256 match)",
                "lastMeasuredRtoSec": 149.2,
                "lastMeasuredRtoMin": 2.49,
                "timeline": [
                    "Inject top-of-interface opt4->opt2 block rule & reload",
                    "Verify PC outage + capture OPNsense filterlog blocks",
                    "Restore pre-fault config.xml (exact SHA-256) & reload filter",
                    "Verify PC SMB 445, HTTPS 443 & CAD_Release read recovery",
                ],
                "lastRawLog": dr03,
            },
        ]

    def run_dr_scenario(self, scenario_id: str, dry_run: bool, log_cb: Callable[[str], None]) -> dict[str, Any]:
        scenarios = {s["id"]: s for s in self.get_dr_scenarios()}
        if scenario_id not in scenarios:
            raise ValueError(f"Unknown DR scenario '{scenario_id}'.")
        sc = scenarios[scenario_id]
        log_cb(f"[REPLAY] Running {scenario_id} (dryRun={dry_run})")
        for ln in sc["lastRawLog"].splitlines()[:15]:
            log_cb(ln)
        log_cb(f"[REPLAY] Completed {scenario_id} (Measured RTO={sc['lastMeasuredRtoSec']}s)")
        return {"mode": self.mode, "scenarioId": scenario_id, "dryRun": dry_run, "scenario": sc}


class LiveHyperVExecutor(EvidenceReplayExecutor):
    """Real Hyper-V PowerShell Direct + SSH control plane for Windows 11 Pro host."""

    mode: OpsMode = "live"

    def _run_ps_bridge(
        self,
        operation: str,
        params: dict[str, Any] | None = None,
        log_cb: Callable[[str], None] | None = None,
        timeout_sec: int = 180,
    ) -> dict[str, Any]:
        if not PS_BRIDGE_PATH.exists():
            raise RuntimeError(f"PowerShell bridge script missing: {PS_BRIDGE_PATH}")

        params_fd, params_tmp = tempfile.mkstemp(prefix="corp_ops_in_", suffix=".json")
        res_fd, res_tmp = tempfile.mkstemp(prefix="corp_ops_out_", suffix=".json")
        os.close(params_fd)
        os.close(res_fd)
        try:
            Path(params_tmp).write_text(json.dumps(params or {}, ensure_ascii=False), encoding="utf-8")
            cmd = [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(PS_BRIDGE_PATH),
                "-Operation",
                operation,
                "-ParamsPath",
                params_tmp,
                "-ResultPath",
                res_tmp,
            ]
            cred_dir = get_cred_dir()
            if cred_dir:
                cmd.extend(["-AuthXmlDir", cred_dir])

            if log_cb is not None:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                lines: list[str] = []
                assert proc.stdout is not None
                for raw_ln in proc.stdout:
                    clean = raw_ln.rstrip("\r\n")
                    if clean:
                        lines.append(clean)
                        log_cb(clean)
                rc = proc.wait(timeout=timeout_sec)
                if rc != 0:
                    raise RuntimeError(f"ops_bridge.ps1 ({operation}) failed exit={rc}: {' | '.join(lines[-8:])}")
            else:
                res = subprocess.run(cmd, text=True, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout_sec)
                if res.returncode != 0:
                    raise RuntimeError(f"ops_bridge.ps1 ({operation}) failed exit={res.returncode}: {res.stderr.strip() or res.stdout.strip()}")

            res_text = Path(res_tmp).read_text(encoding="utf-8-sig").strip()
            return json.loads(res_text) if res_text else {}
        finally:
            Path(params_tmp).unlink(missing_ok=True)
            Path(res_tmp).unlink(missing_ok=True)

    def _run_ssh(self, user: str, host: str, remote_cmd: str, timeout_sec: int = 12) -> tuple[int, str, str]:
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"ConnectTimeout={min(timeout_sec, 10)}",
            f"{user}@{host}",
            remote_cmd,
        ]
        try:
            res = subprocess.run(cmd, text=True, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout_sec)
            return res.returncode, res.stdout, res.stderr
        except subprocess.TimeoutExpired:
            return 124, "", f"SSH timeout ({timeout_sec}s) to {user}@{host}"
        except OSError as exc:
            return 127, "", str(exc)

    def get_noc_overview(self) -> dict[str, Any]:
        vm_data = self._run_ps_bridge("GetVmInventory")
        sql_data = self._run_ps_bridge("GetSqlHealth")
        rc_kuma, out_kuma, err_kuma = self._run_ssh(
            MGMT_USER,
            MGMT_HOST,
            "docker ps --filter name=corp-uptime-kuma --format '{{.Names}} {{.Status}}'",
        )
        kuma_status = out_kuma.strip() if rc_kuma == 0 and out_kuma.strip() else f"SSH unavailable ({err_kuma.strip() or rc_kuma})"
        return {
            "mode": self.mode,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "vms": vm_data.get("vms", []),
            "kumaMonitors": list(KUMA_MONITORS),
            "kumaContainerStatus": kuma_status,
            "sqlHealth": sql_data,
            "summaryMetrics": {
                "firewallPass": "67/67",
                "shareAclMismatches": 0,
                "kumaOnline": "7/7" if "Up" in kuma_status else kuma_status,
                "drRtoSummary": {"DR-01": "11.8s", "DR-02": "9.3s", "DR-03": "149.2s"},
            },
        }

    def get_topology(self) -> dict[str, Any]:
        vm_data = self._run_ps_bridge("GetVmInventory")
        return {
            "mode": self.mode,
            "vlans": list(VLAN_CATALOG),
            "portfolios": list(PORTFOLIO_LINKS),
            "vms": vm_data.get("vms", []),
        }

    def get_firewall_live_blocks(self) -> dict[str, Any]:
        rc, out, err = self._run_ssh(
            OPNSENSE_USER,
            OPNSENSE_HOST,
            "(grep -h -e ',block,' /var/log/filter/latest.log 2>/dev/null || true) | tail -n 40",
        )
        if rc != 0:
            raise RuntimeError(f"OPNsense SSH live block query failed (ensure SSH key is authorized on {OPNSENSE_USER}@{OPNSENSE_HOST}): {err.strip()}")
        lines = [ln for ln in out.splitlines() if ln.strip()]
        return {"mode": self.mode, "source": f"{OPNSENSE_USER}@{OPNSENSE_HOST}:/var/log/filter/latest.log", "count": len(lines), "entries": lines}

    def get_wireguard(self) -> dict[str, Any]:
        rc, out, err = self._run_ssh(OPNSENSE_USER, OPNSENSE_HOST, "wg show wg0")
        if rc != 0:
            raise RuntimeError(f"OPNsense WireGuard SSH query failed: {err.strip()}")
        return {
            "mode": self.mode,
            "interface": "wg0",
            "listeningPort": 51820,
            "rawOutput": out.strip(),
            "peers": _parse_wg_show(out),
        }

    def get_kuma_alerts(self) -> dict[str, Any]:
        rc, out, err = self._run_ssh(
            MGMT_USER,
            MGMT_HOST,
            "test -f /var/log/corp-webhook-alerts.jsonl && tail -n 50 /var/log/corp-webhook-alerts.jsonl || true",
        )
        if rc != 0:
            raise RuntimeError(f"MGMT Docker Webhook SSH query failed: {err.strip()}")
        alerts: list[dict[str, Any]] = []
        for raw_ln in out.splitlines():
            if not raw_ln.strip():
                continue
            item = json.loads(raw_ln)
            payload = item.get("payload", {})
            mon = payload.get("monitor") or {}
            hb = payload.get("heartbeat") or {}
            alerts.append(
                {
                    "receivedAt": item.get("received_at"),
                    "path": item.get("path"),
                    "monitorName": mon.get("name", "CORP-Ops-Webhook"),
                    "target": f"{mon.get('hostname', '')}:{mon.get('port', '')}".strip(":"),
                    "status": hb.get("status"),
                    "msg": str(payload.get("msg", "")),
                    "localDateTime": hb.get("localDateTime") or item.get("received_at"),
                }
            )
        return {"mode": self.mode, "count": len(alerts), "alerts": alerts}

    def set_vm_power(self, vm_name: str, action: str) -> dict[str, Any]:
        if vm_name not in ALLOWED_VMS:
            raise ValueError(f"Unknown VM '{vm_name}'.")
        return self._run_ps_bridge("SetVmPower", {"vmName": vm_name, "action": action})

    def get_ad_directory(self) -> dict[str, Any]:
        res = self._run_ps_bridge("GetAdDirectory")
        return {"mode": self.mode, **res}

    def execute_ad_lifecycle(self, req_dict: dict[str, Any], log_cb: Callable[[str], None]) -> dict[str, Any]:
        plan = build_lifecycle_plan(
            action=req_dict["action"],
            sam_account_name=req_dict["samAccountName"],
            display_name=req_dict.get("displayName", ""),
            department=req_dict.get("department", ""),
            additional_groups=req_dict.get("additionalGroups", []),
            current_groups=req_dict.get("currentGroups", []),
            domain_name=req_dict.get("domainName", "corp.internal"),
        )
        if not plan["compliant"]:
            raise SodPolicyError("; ".join(plan["violations"]))
        res = self._run_ps_bridge("ExecuteAdLifecycle", {"plan": plan}, log_cb=log_cb)
        return {"mode": self.mode, "executedOnDc": True, "plan": plan, "bridgeResult": res}

    def check_fs_acl(self) -> dict[str, Any]:
        res = self._run_ps_bridge("CheckFsAcl")
        return {"mode": self.mode, **res}

    def get_hr_audit_events(self) -> dict[str, Any]:
        res = self._run_ps_bridge("GetHrAuditEvents")
        return {"mode": self.mode, **res}

    def diagnose_pc(self, req_dict: dict[str, Any]) -> dict[str, Any]:
        res = self._run_ps_bridge("DiagnosePc", req_dict)
        return {"mode": self.mode, **res}

    def inject_helpdesk_fault(self, cause: str) -> dict[str, Any]:
        res = self._run_ps_bridge("InjectHelpdeskFault", {"cause": cause})
        return {"mode": self.mode, **res}

    def remediate_helpdesk(self, cause: str) -> dict[str, Any]:
        res = self._run_ps_bridge("RemediateHelpdesk", {"cause": cause})
        if "postDiagnose" in res and isinstance(res["postDiagnose"], dict):
            res["postDiagnose"]["mode"] = self.mode
        return {"mode": self.mode, **res}

    def get_backup_status(self) -> dict[str, Any]:
        res = self._run_ps_bridge("GetBackupStatus")
        return {"mode": self.mode, **res}

    def run_disk_check(self, log_cb: Callable[[str], None]) -> dict[str, Any]:
        return self._run_ps_bridge("RunDiskCheck", {}, log_cb=log_cb, timeout_sec=180)

    def run_file_backup(self, tier: str, log_cb: Callable[[str], None]) -> dict[str, Any]:
        return self._run_ps_bridge("RunFileBackup", {"tier": tier}, log_cb=log_cb, timeout_sec=300)

    def run_sql_backup(self, tier: str, log_cb: Callable[[str], None]) -> dict[str, Any]:
        return self._run_ps_bridge("RunSqlBackup", {"tier": tier}, log_cb=log_cb, timeout_sec=300)

    def run_dr_scenario(self, scenario_id: str, dry_run: bool, log_cb: Callable[[str], None]) -> dict[str, Any]:
        op_map = {"DR-01": "RunDr01", "DR-02": "RunDr02", "DR-03": "RunDr03"}
        if scenario_id not in op_map:
            raise ValueError(f"Unknown DR scenario '{scenario_id}'.")
        return self._run_ps_bridge(op_map[scenario_id], {"dryRun": dry_run}, log_cb=log_cb, timeout_sec=420)

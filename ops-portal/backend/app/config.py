"""Configuration and strict allowlists for CORP IT Ops Portal."""

from __future__ import annotations

import os
import platform
from pathlib import Path
from typing import Literal

REPO_ROOT: Path = Path(__file__).resolve().parents[3]
PHASE1_EVIDENCE_DIR: Path = REPO_ROOT / "phase1-mvp" / "evidence"
PHASE2_DIR: Path = REPO_ROOT / "phase2-full"
PHASE2_EVIDENCE_DIR: Path = PHASE2_DIR / "evidence"
PS_BRIDGE_PATH: Path = REPO_ROOT / "ops-portal" / "backend" / "ps_scripts" / "ops_bridge.ps1"
FRONTEND_DIR: Path = REPO_ROOT / "ops-portal" / "frontend"

OpsMode = Literal["live", "replay"]


def get_ops_mode() -> OpsMode:
    raw = os.getenv("CORP_OPS_MODE", "live" if platform.system() == "Windows" else "replay")
    val = raw.strip().lower()
    return "live" if val == "live" else "replay"


def get_cred_dir() -> str:
    return os.getenv("CORP_OPS_CRED_DIR", "").strip()


OPNSENSE_HOST: str = os.getenv("CORP_OPNSENSE_HOST", "192.168.1.1").strip()
OPNSENSE_USER: str = os.getenv("CORP_OPNSENSE_USER", "root").strip()
MGMT_HOST: str = os.getenv("CORP_MGMT_HOST", "10.10.10.15").strip()
MGMT_USER: str = os.getenv("CORP_MGMT_USER", "opsadmin").strip()

ALLOWED_VMS: tuple[str, ...] = (
    "CORP-FW-01",
    "CORP-DC-01",
    "CORP-FS-01",
    "CORP-DB-01",
    "CORP-BK-01",
    "CORP-PC-001",
    "CORP-MGMT-DOCKER",
    "CORP-TEST-LNX",
)

ALLOWED_DEPARTMENTS: tuple[str, ...] = (
    "IT",
    "Sales",
    "Design",
    "Prod",
    "WH",
    "Admin",
)

FORBIDDEN_PRIV_GROUPS: frozenset[str] = frozenset(
    {
        "domain admins",
        "enterprise admins",
        "schema admins",
        "administrators",
        "account operators",
        "backup operators",
    }
)

PROTECTED_ACCOUNTS: frozenset[str] = frozenset(
    {
        "administrator",
        "krbtgt",
        "svc_backup",
    }
)

SCREENSHOT_CATALOG: tuple[dict[str, str], ...] = (
    {
        "filename": "scene1_access_denied_20261218.png",
        "category": "Phase 1",
        "title": "Scene 1 — prod01 CAD_Release Access Denied",
        "caption": "CORP-PC-001 prod01 account access denied reproduction + diagnose_access Exit=30",
        "rel_path": "phase1-mvp/evidence/scene1_access_denied_20261218.png",
    },
    {
        "filename": "scene2_diagnose_and_fix_20261218.png",
        "category": "Phase 1",
        "title": "Scene 2 — SMB/NTFS Check & Minimal Recovery",
        "caption": "check_share_acl.ps1 isolated missing NTFS ReadAndExecute ACE and fixed minimal ACE -> 0 mismatches",
        "rel_path": "phase1-mvp/evidence/scene2_diagnose_and_fix_20261218.png",
    },
    {
        "filename": "scene3_double_verify_20261218.png",
        "category": "Phase 1",
        "title": "Scene 3 — Session Reset & Double Verification",
        "caption": "ExitCode 30 -> 0, CAD_Release allowed and CAD_Source denied preserved",
        "rel_path": "phase1-mvp/evidence/scene3_double_verify_20261218.png",
    },
    {
        "filename": "WO-04_opnsense_liveview_20261218.png",
        "category": "OPNsense & VPN",
        "title": "WO-04 — OPNsense Live View Block Logs",
        "caption": "Real-time Default Deny block packets across GUEST_WIFI / segmented VLANs",
        "rel_path": "phase2-full/evidence/WO-04_opnsense_liveview_20261218.png",
    },
    {
        "filename": "WO-04_wireguard_status_20261218.png",
        "category": "OPNsense & VPN",
        "title": "WO-04 — WireGuard Split Tunnel Status",
        "caption": "sales_vpn (10.10.99.10) and admin_vpn (10.10.99.2) live handshakes",
        "rel_path": "phase2-full/evidence/WO-04_wireguard_status_20261218.png",
    },
    {
        "filename": "WO-06_kuma_dashboard_20261218.png",
        "category": "Uptime Kuma",
        "title": "WO-06 — Uptime Kuma 7/7 Online Monitors",
        "caption": "CORP-MGMT-DOCKER monitoring FW-01, DC-01(DNS/LDAP/SMB), FS-01, DB-01, BK-01",
        "rel_path": "phase2-full/evidence/WO-06_kuma_dashboard_20261218.png",
    },
    {
        "filename": "WO-06_kuma_alert_drill_20261218.png",
        "category": "Uptime Kuma",
        "title": "WO-06 — Uptime Kuma Alert Drill",
        "caption": "TEST-Alert-Drill Down alert & local :8088 webhook dispatch verification",
        "rel_path": "phase2-full/evidence/WO-06_kuma_alert_drill_20261218.png",
    },
)

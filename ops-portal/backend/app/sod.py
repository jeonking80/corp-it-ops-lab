"""SoD and AD lifecycle planning engine matching phase2-full/scripts/onboard_user.ps1."""

from __future__ import annotations

import json
import re
from typing import Any

from .config import (
    ALLOWED_DEPARTMENTS,
    FORBIDDEN_PRIV_GROUPS,
    PHASE2_DIR,
    PROTECTED_ACCOUNTS,
)

SAM_PATTERN = re.compile(r"^[a-zA-Z0-9._-]{3,20}$")

DEPT_TO_GROUP: dict[str, str] = {
    "it": "G_IT",
    "sales": "G_Sales",
    "design": "G_Design",
    "prod": "G_Prod",
    "wh": "G_WH",
    "admin": "G_Admin",
}

CANONICAL_DEPT: dict[str, str] = {
    "it": "IT",
    "sales": "Sales",
    "design": "Design",
    "prod": "Prod",
    "wh": "WH",
    "admin": "Admin",
}

MANAGED_DEPT_GROUPS: tuple[str, ...] = tuple(DEPT_TO_GROUP.values())


class SodPolicyError(ValueError):
    """Raised when an AD lifecycle request violates SoD or validation policy."""


def domain_to_dn(domain_name: str) -> str:
    clean = domain_name.strip()
    if not clean:
        raise SodPolicyError("domainName cannot be empty.")
    parts = [p.strip() for p in clean.split(".") if p.strip()]
    if not parts:
        raise SodPolicyError(f"Invalid domainName: '{domain_name}'.")
    return ",".join(f"DC={p}" for p in parts)


def _compute_share_entitlements(groups: list[str]) -> tuple[list[dict[str, str]], list[str]]:
    acl_path = PHASE2_DIR / "expected_acl.json"
    if not acl_path.exists():
        return [], []
    spec: dict[str, Any] = json.loads(acl_path.read_text(encoding="utf-8-sig"))
    group_set = {g.lower() for g in groups}
    allowed: list[dict[str, str]] = []
    denied: list[str] = []

    for share in spec.get("shares", []):
        sname = str(share.get("shareName", ""))
        disallowed = {str(p).lower() for p in share.get("disallowedPrincipals", [])}
        if group_set & disallowed:
            denied.append(sname)
            continue

        share_rights = [
            str(r.get("accessRight", ""))
            for r in share.get("sharePermissions", [])
            if str(r.get("principal", "")).lower() in group_set
        ]
        ntfs_rights = [
            str(r.get("rights", ""))
            for r in share.get("ntfsPermissions", [])
            if str(r.get("principal", "")).lower() in group_set
        ]
        if not share_rights and not ntfs_rights:
            denied.append(sname)
        else:
            allowed.append(
                {
                    "shareName": sname,
                    "shareAccess": ", ".join(share_rights) if share_rights else "None",
                    "ntfsRights": ", ".join(ntfs_rights) if ntfs_rights else "None",
                }
            )
    return allowed, denied


def check_sod_compliance(groups: list[str]) -> list[str]:
    violations: list[str] = []
    lower_set: set[str] = set()
    for grp in groups:
        clean = grp.strip()
        if not clean:
            continue
        low = clean.lower()
        lower_set.add(low)
        if low in FORBIDDEN_PRIV_GROUPS:
            violations.append(
                f"SoD violation: privileged group '{clean}' cannot be assigned via lifecycle automation."
            )
    if "g_it" in lower_set and "g_admin" in lower_set:
        violations.append(
            "SoD violation: 'G_IT' and 'G_Admin' are mutually exclusive (HR_Finance isolation)."
        )
    return violations


def build_lifecycle_plan(
    *,
    action: str,
    sam_account_name: str,
    display_name: str = "",
    department: str = "",
    additional_groups: list[str] | None = None,
    current_groups: list[str] | None = None,
    domain_name: str = "corp.internal",
) -> dict[str, Any]:
    clean_sam = sam_account_name.strip()
    if not SAM_PATTERN.match(clean_sam):
        raise SodPolicyError(
            f"Invalid samAccountName '{sam_account_name}'. Must match ^[a-zA-Z0-9._-]{{3,20}}$."
        )

    clean_display = display_name.strip() or clean_sam
    dn = domain_to_dn(domain_name)
    users_ou = f"OU=CorpUsers,OU=CorpOps,{dn}"
    disabled_ou = f"OU=CorpDisabled,OU=CorpOps,{dn}"

    cur_clean = [g.strip() for g in (current_groups or []) if g and g.strip()]
    cur_lower = {g.lower() for g in cur_clean}
    extra_clean = [g.strip() for g in (additional_groups or []) if g and g.strip()]

    violations: list[str] = []
    groups_to_add: list[str] = []
    groups_to_remove: list[str] = []
    effective_groups: list[str] = []
    dept_canonical = ""
    dept_group = ""
    account_enabled = True
    target_ou = users_ou

    if action == "Offboard":
        account_enabled = False
        target_ou = disabled_ou
        if clean_sam.lower() in PROTECTED_ACCOUNTS:
            violations.append(
                f"Refusing to offboard protected system or service account '{clean_sam}'."
            )
        if cur_clean:
            groups_to_remove = [g for g in cur_clean if g.lower() != "domain users"]
        else:
            groups_to_remove = list(MANAGED_DEPT_GROUPS) + ["Remote Management Users"]
        allowed_shares: list[dict[str, str]] = []
        denied_shares = [
            "Common_Notice",
            "Sales_Quotes",
            "CAD_Source",
            "CAD_Release",
            "QC_Reports",
            "WH_Bonded",
            "HR_Finance",
        ]
    else:
        dept_key = department.strip().lower()
        if dept_key not in DEPT_TO_GROUP:
            allowed_txt = ", ".join(ALLOWED_DEPARTMENTS)
            raise SodPolicyError(f"Invalid department '{department}'. Allowed: {allowed_txt}.")

        dept_canonical = CANONICAL_DEPT[dept_key]
        dept_group = DEPT_TO_GROUP[dept_key]
        managed_lower = {g.lower() for g in MANAGED_DEPT_GROUPS}

        eff_seen: set[str] = set()
        if action == "Transfer":
            for cg in cur_clean:
                if cg.lower() in managed_lower and cg.lower() != dept_group.lower():
                    groups_to_remove.append(cg)
                elif cg.lower() not in eff_seen:
                    eff_seen.add(cg.lower())
                    effective_groups.append(cg)

        for cand in [dept_group] + extra_clean:
            if cand.lower() not in eff_seen:
                eff_seen.add(cand.lower())
                effective_groups.append(cand)

        for eff in effective_groups:
            if eff.lower() not in cur_lower:
                groups_to_add.append(eff)

        violations = check_sod_compliance(effective_groups)
        allowed_shares, denied_shares = _compute_share_entitlements(effective_groups)

    cmd_parts = [
        r".\phase2-full\scripts\onboard_user.ps1",
        f"-Action {action}",
        f"-SamAccountName {clean_sam}",
    ]
    if action != "Offboard":
        cmd_parts.append(f"-Department {dept_canonical}")
        if extra_clean:
            joined = ",".join(f"'{g}'" for g in extra_clean)
            cmd_parts.append(f"-AdditionalGroups @({joined})")
    if action == "Onboard":
        cmd_parts.append("-InitialPassword $userSecret")

    return {
        "compliant": len(violations) == 0,
        "action": action,
        "samAccountName": clean_sam,
        "userPrincipalName": f"{clean_sam}@{domain_name.strip()}",
        "displayName": clean_display,
        "department": dept_canonical,
        "departmentGroup": dept_group,
        "accountEnabled": account_enabled,
        "targetOuDn": target_ou,
        "groupsToAdd": groups_to_add,
        "groupsToRemove": groups_to_remove,
        "effectiveGroups": effective_groups,
        "violations": violations,
        "allowedShares": allowed_shares,
        "deniedShares": denied_shares,
        "commandPreview": " ".join(cmd_parts),
    }

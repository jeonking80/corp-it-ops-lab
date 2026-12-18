#!/usr/bin/env python3
"""Idempotent OPNsense 26.7 configurator and masked config exporter for Phase 2 WO-04.

Applies the Phase 2 topology (topology.md), firewall matrix rules (firewall-rules.md),
Dnsmasq DHCP ranges and DNS options, and WireGuard split-tunnel configuration onto an
OPNsense 26.7 /conf/config.xml file using Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import base64
import copy
import datetime as dt
import os
import re
import shutil
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

PARENT_LAN_IF = "hn1"
WAN_IF = "hn0"
DEFAULT_ALLOWED_PUBLIC_IPS = frozenset({"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"})

VLANS: Sequence[Tuple[int, str, str, str]] = (
    (10, "opt1", "MGMT", "10.10.10.1"),
    (20, "opt2", "SRV", "10.10.20.1"),
    (25, "opt3", "SRV_DB", "10.10.25.1"),
    (30, "opt4", "HQ_CORP", "10.10.30.1"),
    (40, "opt5", "YARD_OT", "10.10.40.1"),
    (50, "opt6", "WH_BONDED", "10.10.50.1"),
    (60, "opt7", "GUEST_WIFI", "10.10.60.1"),
)

DHCP_RANGES: Sequence[Tuple[str, str, str, str, str]] = (
    ("opt4", "10.10.30.100", "10.10.30.220", "HQ_CORP DHCP", "10.10.20.10"),
    ("opt5", "10.10.40.100", "10.10.40.150", "YARD_OT DHCP", "10.10.20.10"),
    ("opt6", "10.10.50.100", "10.10.50.180", "WH_BONDED DHCP", "10.10.20.10"),
    ("opt7", "10.10.60.50", "10.10.60.240", "GUEST_WIFI DHCP", "1.1.1.1"),
)

ALIASES: Sequence[Tuple[str, str, Sequence[str], str]] = (
    ("RFC1918", "network", ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"), "Private IPv4 RFC1918 ranges"),
    (
        "MGMT_PULL_TARGETS",
        "network",
        ("10.10.20.0/24", "10.10.25.0/24", "10.10.30.0/24", "10.10.40.0/24", "10.10.50.0/24"),
        "Internal VLANs polled by MGMT monitoring",
    ),
    ("BK_PULL_TARGETS", "host", ("10.10.20.20", "10.10.25.10"), "Backup Pull targets (CORP-FS-01, CORP-DB-01)"),
    (
        "SRV_DB_DENY_ZONES",
        "network",
        ("10.10.10.0/24", "10.10.30.0/24", "10.10.40.0/24", "10.10.50.0/24", "10.10.60.0/24"),
        "Zones blocked from SRV_DB",
    ),
    ("HQ_DENY_ZONES", "network", ("10.10.25.0/24", "10.10.40.0/24", "10.10.50.0/24"), "DB/OT/WH zones blocked from HQ_CORP"),
    ("WH_DENY_ZONES", "network", ("10.10.25.0/24", "10.10.30.0/24", "10.10.40.0/24"), "DB/HQ/OT zones blocked from WH_BONDED"),
    ("ADMIN_VPN_TARGETS", "network", ("10.10.10.0/24", "10.10.20.0/24", "10.10.25.0/24"), "Admin VPN target subnets"),
    (
        "AD_REQUIRED_PORTS",
        "port",
        ("53", "88", "123", "135", "389", "445", "464", "636", "3268", "49152:65535"),
        "Active Directory required TCP/UDP ports",
    ),
    ("PORTS_HTTP_HTTPS", "port", ("80", "443"), "Standard HTTP/HTTPS web ports"),
    ("PORTS_LDAP_SMB", "port", ("389", "445"), "DC LDAP and SMB health-check ports"),
    ("PORTS_SSH_WINRM", "port", ("22", "5985"), "MGMT Pull monitoring SSH and WinRM ports"),
    ("PORTS_SMB_WINRM", "port", ("445", "5985"), "CORP-BK-01 Pull backup SMB and WinRM ports"),
    ("PORTS_SALES_AUTH", "port", ("88", "636"), "Sales VPN Kerberos and LDAPS ports"),
    ("PORTS_ADMIN_MGMT", "port", ("22", "443", "3389", "5985", "8006"), "Admin VPN management ports"),
)

# (interface, action, protocol, src_net, src_not, dst_net, dst_not, dst_port, icmptype, log, description)
FIREWALL_RULES: Sequence[Tuple[str, str, str, str, str, str, str, str, str, str, str]] = (
    # 2.1 WAN
    ("wan", "pass", "UDP", "any", "0", "wanip", "0", "51820", "", "0", "[CORP-LAB] WAN allow WireGuard UDP 51820"),
    ("wan", "block", "any", "any", "0", "any", "0", "", "", "1", "[CORP-LAB] WAN default deny all inbound"),
    # 2.2 MGMT (opt1)
    ("opt1", "pass", "ICMP", "opt1", "0", "10.10.10.1", "0", "", "echoreq", "0", "[CORP-LAB] MGMT allow ICMP to gateway"),
    ("opt1", "pass", "TCP/UDP", "opt1", "0", "10.10.20.10", "0", "53", "", "0", "[CORP-LAB] MGMT allow DNS to DC"),
    ("opt1", "pass", "TCP", "opt1", "0", "10.10.20.10", "0", "PORTS_LDAP_SMB", "", "0", "[CORP-LAB] MGMT allow LDAP/SMB to DC"),
    ("opt1", "pass", "TCP", "10.10.10.15", "0", "MGMT_PULL_TARGETS", "0", "PORTS_SSH_WINRM", "", "0", "[CORP-LAB] MGMT Kuma Pull SSH/WinRM"),
    ("opt1", "pass", "ICMP", "10.10.10.15", "0", "MGMT_PULL_TARGETS", "0", "", "echoreq", "0", "[CORP-LAB] MGMT Kuma ICMP ping targets"),
    ("opt1", "pass", "TCP", "10.10.10.20", "0", "10.10.20.10", "0", "5985", "", "0", "[CORP-LAB] MGMT BK-01 WinRM to DC"),
    ("opt1", "pass", "TCP", "10.10.10.20", "0", "BK_PULL_TARGETS", "0", "PORTS_SMB_WINRM", "", "0", "[CORP-LAB] MGMT BK-01 Pull backup SMB/WinRM"),
    ("opt1", "pass", "TCP", "opt1", "0", "RFC1918", "1", "443", "", "0", "[CORP-LAB] MGMT allow HTTPS outbound"),
    ("opt1", "block", "any", "any", "0", "any", "0", "", "", "1", "[CORP-LAB] MGMT default deny"),
    # 2.3 SRV (opt2)
    ("opt2", "pass", "ICMP", "opt2", "0", "10.10.20.1", "0", "", "echoreq", "0", "[CORP-LAB] SRV allow ICMP to gateway"),
    ("opt2", "pass", "TCP/UDP", "10.10.20.10", "0", "RFC1918", "1", "53", "", "0", "[CORP-LAB] SRV DC external DNS forward"),
    ("opt2", "pass", "UDP", "10.10.20.10", "0", "RFC1918", "1", "123", "", "0", "[CORP-LAB] SRV DC external NTP sync"),
    ("opt2", "pass", "TCP", "opt2", "0", "10.10.25.10", "0", "1433", "", "0", "[CORP-LAB] SRV allow MSSQL 1433 to DB-01"),
    ("opt2", "pass", "TCP", "opt2", "0", "opt5", "0", "4840", "", "0", "[CORP-LAB] SRV allow OPC UA 4840 to YARD_OT"),
    ("opt2", "block", "any", "opt2", "0", "opt1", "0", "", "", "1", "[CORP-LAB] SRV deny access to MGMT"),
    ("opt2", "pass", "TCP", "opt2", "0", "RFC1918", "1", "PORTS_HTTP_HTTPS", "", "0", "[CORP-LAB] SRV allow HTTP/HTTPS outbound"),
    ("opt2", "block", "any", "any", "0", "any", "0", "", "", "1", "[CORP-LAB] SRV default deny"),
    # 2.4 SRV_DB (opt3)
    ("opt3", "pass", "ICMP", "opt3", "0", "10.10.25.1", "0", "", "echoreq", "0", "[CORP-LAB] SRV_DB allow ICMP to gateway"),
    ("opt3", "pass", "TCP/UDP", "10.10.25.10", "0", "10.10.20.10", "0", "AD_REQUIRED_PORTS", "", "0", "[CORP-LAB] SRV_DB allow AD ports to DC"),
    ("opt3", "block", "any", "opt3", "0", "SRV_DB_DENY_ZONES", "0", "", "", "1", "[CORP-LAB] SRV_DB deny other internal zones"),
    ("opt3", "pass", "TCP", "opt3", "0", "RFC1918", "1", "443", "", "0", "[CORP-LAB] SRV_DB allow HTTPS patches"),
    ("opt3", "block", "any", "any", "0", "any", "0", "", "", "1", "[CORP-LAB] SRV_DB default deny"),
    # 2.5 HQ_CORP (opt4)
    ("opt4", "pass", "ICMP", "opt4", "0", "10.10.30.1", "0", "", "echoreq", "0", "[CORP-LAB] HQ_CORP allow ICMP to gateway"),
    ("opt4", "pass", "TCP/UDP", "opt4", "0", "10.10.20.10", "0", "AD_REQUIRED_PORTS", "", "0", "[CORP-LAB] HQ_CORP allow AD ports to DC"),
    ("opt4", "pass", "TCP", "opt4", "0", "10.10.20.20", "0", "445", "", "0", "[CORP-LAB] HQ_CORP allow SMB to FS-01"),
    ("opt4", "pass", "TCP", "opt4", "0", "opt2", "0", "443", "", "0", "[CORP-LAB] HQ_CORP allow HTTPS to SRV apps"),
    ("opt4", "block", "any", "opt4", "0", "HQ_DENY_ZONES", "0", "", "", "1", "[CORP-LAB] HQ_CORP deny DB/OT/WH"),
    ("opt4", "pass", "TCP", "opt4", "0", "RFC1918", "1", "PORTS_HTTP_HTTPS", "", "0", "[CORP-LAB] HQ_CORP allow HTTP/HTTPS outbound"),
    ("opt4", "block", "any", "any", "0", "any", "0", "", "", "1", "[CORP-LAB] HQ_CORP default deny"),
    # 2.6 YARD_OT (opt5)
    ("opt5", "pass", "ICMP", "opt5", "0", "10.10.40.1", "0", "", "echoreq", "0", "[CORP-LAB] YARD_OT allow ICMP to gateway"),
    ("opt5", "pass", "TCP/UDP", "opt5", "0", "10.10.20.10", "0", "AD_REQUIRED_PORTS", "", "0", "[CORP-LAB] YARD_OT allow AD ports to DC"),
    ("opt5", "pass", "TCP", "opt5", "0", "opt2", "0", "443", "", "0", "[CORP-LAB] YARD_OT allow HTTPS to SRV QC app"),
    ("opt5", "block", "any", "opt5", "0", "RFC1918", "1", "", "", "1", "[CORP-LAB] YARD_OT deny internet outbound"),
    ("opt5", "block", "any", "any", "0", "any", "0", "", "", "1", "[CORP-LAB] YARD_OT default deny"),
    # 2.7 WH_BONDED (opt6)
    ("opt6", "pass", "ICMP", "opt6", "0", "10.10.50.1", "0", "", "echoreq", "0", "[CORP-LAB] WH_BONDED allow ICMP to gateway"),
    ("opt6", "pass", "TCP/UDP", "opt6", "0", "10.10.20.10", "0", "53", "", "0", "[CORP-LAB] WH_BONDED allow internal DNS to DC"),
    ("opt6", "pass", "TCP", "opt6", "0", "opt2", "0", "443", "", "0", "[CORP-LAB] WH_BONDED allow HTTPS to SRV WMS"),
    ("opt6", "block", "any", "opt6", "0", "WH_DENY_ZONES", "0", "", "", "1", "[CORP-LAB] WH_BONDED deny DB/HQ/OT"),
    ("opt6", "block", "any", "any", "0", "any", "0", "", "", "1", "[CORP-LAB] WH_BONDED default deny"),
    # 2.8 GUEST_WIFI (opt7)
    ("opt7", "pass", "ICMP", "opt7", "0", "10.10.60.1", "0", "", "echoreq", "0", "[CORP-LAB] GUEST_WIFI allow ICMP to gateway"),
    ("opt7", "pass", "TCP/UDP", "opt7", "0", "1.1.1.1", "0", "53", "", "0", "[CORP-LAB] GUEST_WIFI allow external DNS 1.1.1.1"),
    ("opt7", "block", "any", "opt7", "0", "RFC1918", "0", "", "", "1", "[CORP-LAB] GUEST_WIFI deny all RFC1918 internal nets"),
    ("opt7", "pass", "TCP", "opt7", "0", "RFC1918", "1", "PORTS_HTTP_HTTPS", "", "0", "[CORP-LAB] GUEST_WIFI allow HTTP/HTTPS outbound"),
    ("opt7", "block", "any", "any", "0", "any", "0", "", "", "1", "[CORP-LAB] GUEST_WIFI default deny"),
    # 2.9 WG_VPN (opt8)
    ("opt8", "pass", "ICMP", "10.10.99.0/24", "0", "10.10.99.1", "0", "", "echoreq", "0", "[CORP-LAB] WG_VPN allow ICMP to tunnel gateway"),
    ("opt8", "pass", "TCP/UDP", "10.10.99.10", "0", "10.10.20.10", "0", "53", "", "0", "[CORP-LAB] WG_VPN sales_vpn internal DNS"),
    ("opt8", "pass", "TCP", "10.10.99.10", "0", "10.10.20.10", "0", "PORTS_SALES_AUTH", "", "0", "[CORP-LAB] WG_VPN sales_vpn Kerberos/LDAPS"),
    ("opt8", "pass", "TCP", "10.10.99.10", "0", "10.10.20.20", "0", "445", "", "0", "[CORP-LAB] WG_VPN sales_vpn SMB to FS-01"),
    ("opt8", "pass", "TCP", "10.10.99.10", "0", "opt2", "0", "443", "", "0", "[CORP-LAB] WG_VPN sales_vpn HTTPS to SRV apps"),
    ("opt8", "pass", "TCP/UDP", "10.10.99.2", "0", "10.10.20.10", "0", "53", "", "0", "[CORP-LAB] WG_VPN admin_vpn internal DNS"),
    ("opt8", "pass", "TCP", "10.10.99.2", "0", "ADMIN_VPN_TARGETS", "0", "PORTS_ADMIN_MGMT", "", "0", "[CORP-LAB] WG_VPN admin_vpn remote management"),
    ("opt8", "block", "any", "any", "0", "any", "0", "", "", "1", "[CORP-LAB] WG_VPN default deny"),
)

WG_PEERS: Sequence[Tuple[str, str, str]] = (
    ("sales_vpn", "10.10.99.10/32", "10.10.20.0/24"),
    ("admin_vpn", "10.10.99.2/32", "10.10.10.0/24, 10.10.20.0/24, 10.10.25.0/24"),
)

SENSITIVE_XML_TAGS = frozenset({
    "prv",
    "crt",
    "csr",
    "password",
    "bcrypt-hash",
    "privkey",
    "pubkey",
    "psk",
    "sharedkey",
    "apikeys",
    "key",
    "secret",
    "token",
    "otp_seed",
    "authorizedkeys",
})

IPV4_PATTERN = re.compile(r"(?<![0-9.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![0-9.])")


def ensure_child(parent: ET.Element, tag: str, text: Optional[str] = None, attrib: Optional[Dict[str, str]] = None) -> ET.Element:
    child = parent.find(tag)
    if child is None:
        child = ET.SubElement(parent, tag, attrib or {})
    elif attrib:
        for k, v in attrib.items():
            if k not in child.attrib:
                child.set(k, v)
    if text is not None:
        child.text = text
    return child


def set_child_text(parent: ET.Element, tag: str, value: str) -> ET.Element:
    child = parent.find(tag)
    if child is None:
        child = ET.SubElement(parent, tag)
    child.text = value
    return child


def detect_protocol_case() -> str:
    proto_php = Path("/usr/local/opnsense/mvc/app/models/OPNsense/Base/FieldTypes/ProtocolField.php")
    if proto_php.is_file():
        content = proto_php.read_text(encoding="utf-8", errors="ignore")
        if "strtolower" in content and "strtoupper" not in content:
            return "lower"
    return "upper"


def normalize_protocol(proto: str, style: str) -> str:
    if proto in ("any", "TCP/UDP"):
        return proto
    return proto.lower() if style == "lower" else proto.upper()


def make_test_key(label: str) -> str:
    raw = uuid.uuid5(uuid.NAMESPACE_DNS, f"corp-it-ops-lab-{label}").bytes * 2
    return base64.b64encode(raw[:32]).decode("ascii")


def generate_wg_keypair(label: str, use_test_keys: bool) -> Tuple[str, str]:
    if not use_test_keys and shutil.which("wg"):
        priv = subprocess.check_output(["wg", "genkey"], text=True).strip()
        pub = subprocess.check_output(["wg", "pubkey"], input=priv + "\n", text=True).strip()
        return priv, pub
    if not use_test_keys:
        raise RuntimeError("WireGuard binary 'wg' not found on PATH; pass --test-keys only for offline tests.")
    return make_test_key(f"{label}-priv"), make_test_key(f"{label}-pub")


def generate_wg_psk(label: str, use_test_keys: bool) -> str:
    if not use_test_keys and shutil.which("wg"):
        return subprocess.check_output(["wg", "genpsk"], text=True).strip()
    if not use_test_keys:
        raise RuntimeError("WireGuard binary 'wg' not found on PATH; pass --test-keys only for offline tests.")
    return make_test_key(f"{label}-psk")


def configure_system(root: ET.Element) -> None:
    system_el = ensure_child(root, "system")
    set_child_text(system_el, "hostname", "CORP-FW-01")
    set_child_text(system_el, "domain", "corp.internal")
    set_child_text(system_el, "timezone", "Asia/Seoul")
    existing_dns = [el.text for el in system_el.findall("dnsserver") if el.text]
    if "1.1.1.1" not in existing_dns:
        dns_el = ET.SubElement(system_el, "dnsserver")
        dns_el.text = "1.1.1.1"


def configure_vlans_and_interfaces(root: ET.Element) -> None:
    vlans_el = ensure_child(root, "vlans", attrib={"version": "1.0.0"})
    existing_vlans: Dict[str, ET.Element] = {}
    for item in list(vlans_el.findall("vlan")):
        tag_text = (item.findtext("tag") or "").strip()
        if tag_text:
            existing_vlans[tag_text] = item

    for tag_num, _opt, name, _gw in VLANS:
        tag_str = str(tag_num)
        vlan_el = existing_vlans.get(tag_str)
        if vlan_el is None:
            vlan_el = ET.SubElement(vlans_el, "vlan", {"uuid": str(uuid.uuid4())})
        elif not vlan_el.get("uuid"):
            vlan_el.set("uuid", str(uuid.uuid4()))
        set_child_text(vlan_el, "if", PARENT_LAN_IF)
        set_child_text(vlan_el, "tag", tag_str)
        set_child_text(vlan_el, "pcp", "0")
        proto_el = ensure_child(vlan_el, "proto")
        if proto_el.text is None:
            proto_el.text = ""
        set_child_text(vlan_el, "descr", name)
        set_child_text(vlan_el, "vlanif", f"vlan0.{tag_num}")

    interfaces_el = ensure_child(root, "interfaces")
    wan_el = interfaces_el.find("wan")
    if wan_el is not None:
        blockpriv = wan_el.find("blockpriv")
        if blockpriv is not None:
            wan_el.remove(blockpriv)
        set_child_text(wan_el, "blockbogons", "1")
        set_child_text(wan_el, "enable", "1")

    for tag_num, opt_name, descr, gw_ip in VLANS:
        opt_el = ensure_child(interfaces_el, opt_name)
        for child in list(opt_el):
            opt_el.remove(child)
        set_child_text(opt_el, "if", f"vlan0.{tag_num}")
        set_child_text(opt_el, "descr", descr)
        set_child_text(opt_el, "enable", "1")
        set_child_text(opt_el, "ipaddr", gw_ip)
        set_child_text(opt_el, "subnet", "24")

    wg_if = ensure_child(interfaces_el, "opt8")
    for child in list(wg_if):
        wg_if.remove(child)
    set_child_text(wg_if, "if", "wg0")
    set_child_text(wg_if, "descr", "WG_VPN")
    set_child_text(wg_if, "enable", "1")


def configure_dnsmasq(root: ET.Element) -> None:
    dnsmasq_el = ensure_child(root, "dnsmasq", attrib={"version": "1.0.9"})
    set_child_text(dnsmasq_el, "enable", "1")
    set_child_text(dnsmasq_el, "interface", "lan,opt4,opt5,opt6,opt7")
    if not (dnsmasq_el.findtext("port") or "").strip():
        set_child_text(dnsmasq_el, "port", "53053")

    dhcp_cfg = ensure_child(dnsmasq_el, "dhcp")
    set_child_text(dhcp_cfg, "fqdn", "1")
    set_child_text(dhcp_cfg, "local", "1")
    set_child_text(dhcp_cfg, "default_fw_rules", "1")

    managed_ifaces = {row[0] for row in DHCP_RANGES}
    for rng in list(dnsmasq_el.findall("dhcp_ranges")):
        if (rng.findtext("interface") or "").strip() in managed_ifaces:
            dnsmasq_el.remove(rng)

    for opt_el in list(dnsmasq_el.findall("dhcp_options")):
        if (opt_el.findtext("interface") or "").strip() in managed_ifaces and (opt_el.findtext("option") or "").strip() == "6":
            dnsmasq_el.remove(opt_el)

    for iface, start_ip, end_ip, descr, dns_ip in DHCP_RANGES:
        rng = ET.SubElement(dnsmasq_el, "dhcp_ranges", {"uuid": str(uuid.uuid4())})
        set_child_text(rng, "interface", iface)
        ensure_child(rng, "set_tag")
        set_child_text(rng, "start_addr", start_ip)
        set_child_text(rng, "end_addr", end_ip)
        ensure_child(rng, "subnet_mask")
        ensure_child(rng, "constructor")
        ensure_child(rng, "mode")
        ensure_child(rng, "prefix_len")
        ensure_child(rng, "lease_time")
        set_child_text(rng, "domain_type", "range")
        ensure_child(rng, "domain")
        set_child_text(rng, "nosync", "0")
        ensure_child(rng, "ra_mode")
        ensure_child(rng, "ra_priority")
        ensure_child(rng, "ra_mtu")
        ensure_child(rng, "ra_interval")
        ensure_child(rng, "ra_router_lifetime")
        set_child_text(rng, "description", descr)

        opt = ET.SubElement(dnsmasq_el, "dhcp_options", {"uuid": str(uuid.uuid4())})
        set_child_text(opt, "type", "set")
        set_child_text(opt, "option", "6")
        ensure_child(opt, "option6")
        set_child_text(opt, "interface", iface)
        ensure_child(opt, "tag")
        set_child_text(opt, "force", "0")
        set_child_text(opt, "value", dns_ip)
        set_child_text(opt, "description", f"{descr} DNS option 6")


def configure_wireguard(
    root: ET.Element,
    wan_endpoint: str,
    client_conf_dir: Optional[Path],
    use_test_keys: bool,
) -> Dict[str, str]:
    opn_el = ensure_child(root, "OPNsense")
    wg_el = ensure_child(opn_el, "wireguard")

    general_el = ensure_child(wg_el, "general", attrib={"version": "0.0.1"})
    set_child_text(general_el, "enabled", "1")

    client_wrap = ensure_child(wg_el, "client", attrib={"version": "1.0.0"})
    clients_el = ensure_child(client_wrap, "clients")
    existing_clients: Dict[str, ET.Element] = {
        (c.findtext("name") or "").strip(): c for c in clients_el.findall("client")
    }

    server_wrap = ensure_child(wg_el, "server", attrib={"version": "1.0.1"})
    servers_el = ensure_child(server_wrap, "servers")
    existing_server: Optional[ET.Element] = None
    for srv in servers_el.findall("server"):
        if (srv.findtext("name") or "").strip() == "CORP_WG" or (srv.findtext("instance") or "").strip() == "0":
            existing_server = srv
            break

    srv_priv = (existing_server.findtext("privkey") if existing_server is not None else "") or ""
    srv_pub = (existing_server.findtext("pubkey") if existing_server is not None else "") or ""
    if not (srv_priv.strip() and srv_pub.strip()):
        srv_priv, srv_pub = generate_wg_keypair("CORP_WG", use_test_keys)

    if existing_server is None:
        existing_server = ET.SubElement(servers_el, "server", {"uuid": str(uuid.uuid4())})
    elif not existing_server.get("uuid"):
        existing_server.set("uuid", str(uuid.uuid4()))

    peer_uuids: List[str] = []
    client_configs: Dict[str, str] = {}

    for peer_name, tunnel_addr, allowed_ips in WG_PEERS:
        peer_el = existing_clients.get(peer_name)
        existing_pub = (peer_el.findtext("pubkey") if peer_el is not None else "") or ""
        existing_psk = (peer_el.findtext("psk") if peer_el is not None else "") or ""

        peer_priv: Optional[str] = None
        if not existing_pub.strip() or not existing_psk.strip():
            peer_priv, peer_pub = generate_wg_keypair(peer_name, use_test_keys)
            peer_psk = generate_wg_psk(peer_name, use_test_keys)
        else:
            peer_pub = existing_pub.strip()
            peer_psk = existing_psk.strip()

        if peer_el is None:
            peer_el = ET.SubElement(clients_el, "client", {"uuid": str(uuid.uuid4())})
        elif not peer_el.get("uuid"):
            peer_el.set("uuid", str(uuid.uuid4()))

        peer_uuid = peer_el.get("uuid") or str(uuid.uuid4())
        peer_el.set("uuid", peer_uuid)
        peer_uuids.append(peer_uuid)

        set_child_text(peer_el, "enabled", "1")
        set_child_text(peer_el, "name", peer_name)
        set_child_text(peer_el, "pubkey", peer_pub)
        set_child_text(peer_el, "psk", peer_psk)
        set_child_text(peer_el, "tunneladdress", tunnel_addr)
        ensure_child(peer_el, "serveraddress")
        ensure_child(peer_el, "serverport")
        set_child_text(peer_el, "keepalive", "25")

        priv_placeholder = peer_priv if peer_priv else "<EXISTING_CLIENT_PRIVATE_KEY>"
        conf_body = "\n".join([
            f"# WireGuard profile for {peer_name}",
            "[Interface]",
            f"PrivateKey = {priv_placeholder}",
            f"Address = {tunnel_addr}",
            "DNS = 10.10.20.10",
            "",
            "[Peer]",
            f"PublicKey = {srv_pub}",
            f"PresharedKey = {peer_psk}",
            f"AllowedIPs = {allowed_ips}",
            f"Endpoint = {wan_endpoint}:51820",
            "PersistentKeepalive = 25",
            "",
        ])
        client_configs[f"{peer_name}.conf"] = conf_body

    set_child_text(existing_server, "enabled", "1")
    set_child_text(existing_server, "name", "CORP_WG")
    set_child_text(existing_server, "instance", "0")
    set_child_text(existing_server, "pubkey", srv_pub)
    set_child_text(existing_server, "privkey", srv_priv)
    set_child_text(existing_server, "port", "51820")
    ensure_child(existing_server, "mtu")
    ensure_child(existing_server, "dns")
    set_child_text(existing_server, "tunneladdress", "10.10.99.1/24")
    set_child_text(existing_server, "disableroutes", "0")
    ensure_child(existing_server, "gateway")
    ensure_child(existing_server, "carp_depend_on")
    set_child_text(existing_server, "peers", ",".join(peer_uuids))

    if client_conf_dir is not None:
        client_conf_dir.mkdir(parents=True, exist_ok=True)
        for filename, content in client_configs.items():
            out_path = client_conf_dir / filename
            if "<EXISTING_CLIENT_PRIVATE_KEY>" in content and out_path.is_file():
                continue
            out_path.write_text(content, encoding="utf-8")
            try:
                os.chmod(out_path, 0o600)
            except OSError:
                pass

    return client_configs


def configure_aliases(root: ET.Element) -> None:
    opn_el = ensure_child(root, "OPNsense")
    fw_el = ensure_child(opn_el, "Firewall")
    alias_root = ensure_child(fw_el, "Alias", attrib={"version": "1.0.1"})
    geoip_el = ensure_child(alias_root, "geoip")
    ensure_child(geoip_el, "url")
    aliases_el = ensure_child(alias_root, "aliases")

    existing_aliases: Dict[str, ET.Element] = {
        (a.findtext("name") or "").strip(): a for a in aliases_el.findall("alias")
    }

    for name, alias_type, items, descr in ALIASES:
        alias_el = existing_aliases.get(name)
        if alias_el is None:
            alias_el = ET.SubElement(aliases_el, "alias", {"uuid": str(uuid.uuid4())})
        elif not alias_el.get("uuid"):
            alias_el.set("uuid", str(uuid.uuid4()))

        set_child_text(alias_el, "enabled", "1")
        set_child_text(alias_el, "name", name)
        set_child_text(alias_el, "type", alias_type)
        ensure_child(alias_el, "path_expression")
        ensure_child(alias_el, "proto")
        ensure_child(alias_el, "interface")
        set_child_text(alias_el, "counters", "0")
        ensure_child(alias_el, "updatefreq")
        set_child_text(alias_el, "content", "\n".join(items))
        ensure_child(alias_el, "categories")
        set_child_text(alias_el, "description", descr)


def configure_firewall_rules(root: ET.Element, proto_style: str) -> int:
    opn_el = ensure_child(root, "OPNsense")
    fw_el = ensure_child(opn_el, "Firewall")
    filter_el = ensure_child(fw_el, "Filter", attrib={"version": "1.0.5"})
    ensure_child(filter_el, "general")
    rules_el = ensure_child(filter_el, "rules")

    managed_ifaces = {"wan", "opt1", "opt2", "opt3", "opt4", "opt5", "opt6", "opt7", "opt8"}
    for rule_el in list(rules_el.findall("rule")):
        iface_val = (rule_el.findtext("interface") or "").strip()
        if iface_val in managed_ifaces:
            rules_el.remove(rule_el)

    per_iface_seq: Dict[str, int] = {}
    empty_fields = (
        "state-policy",
        "source_port",
        "divert-to",
        "gateway",
        "replyto",
        "statetimeout",
        "udp-first",
        "udp-multiple",
        "udp-single",
        "max-src-nodes",
        "max-src-states",
        "max-src-conn",
        "max",
        "max-src-conn-rate",
        "max-src-conn-rates",
        "overload",
        "adaptivestart",
        "adaptiveend",
        "prio",
        "set-prio",
        "set-prio-low",
        "tag",
        "tagged",
        "tcpflags1",
        "tcpflags2",
        "categories",
        "sched",
        "tos",
        "shaper1",
        "shaper2",
    )

    for iface, action, protocol, src_net, src_not, dst_net, dst_not, dst_port, icmptype, log_flag, descr in FIREWALL_RULES:
        seq = per_iface_seq.get(iface, 90) + 10
        per_iface_seq[iface] = seq

        rule_el = ET.SubElement(rules_el, "rule", {"uuid": str(uuid.uuid4())})
        set_child_text(rule_el, "enabled", "1")
        set_child_text(rule_el, "statetype", "keep")
        set_child_text(rule_el, "sequence", str(seq))
        set_child_text(rule_el, "action", action)
        set_child_text(rule_el, "quick", "1")
        set_child_text(rule_el, "interfacenot", "0")
        set_child_text(rule_el, "interface", iface)
        set_child_text(rule_el, "direction", "in")
        set_child_text(rule_el, "ipprotocol", "inet")
        set_child_text(rule_el, "protocol", normalize_protocol(protocol, proto_style))
        set_child_text(rule_el, "icmptype", icmptype)
        ensure_child(rule_el, "icmp6type")
        set_child_text(rule_el, "source_net", src_net)
        set_child_text(rule_el, "source_not", src_not)
        set_child_text(rule_el, "destination_net", dst_net)
        set_child_text(rule_el, "destination_not", dst_not)
        set_child_text(rule_el, "destination_port", dst_port)
        set_child_text(rule_el, "disablereplyto", "1" if iface == "wan" else "0")
        set_child_text(rule_el, "log", log_flag)
        set_child_text(rule_el, "allowopts", "0")
        set_child_text(rule_el, "nosync", "0")
        set_child_text(rule_el, "nopfsync", "0")
        set_child_text(rule_el, "tcpflags_any", "0")
        for field in empty_fields:
            ensure_child(rule_el, field)
        set_child_text(rule_el, "description", descr)

    ensure_child(filter_el, "snatrules")
    ensure_child(filter_el, "npt")
    ensure_child(filter_el, "onetoone")
    return len(FIREWALL_RULES)


def is_allowed_ipv4(ip_str: str) -> bool:
    if ip_str in DEFAULT_ALLOWED_PUBLIC_IPS:
        return True
    parts = ip_str.split(".")
    if len(parts) != 4:
        return True
    try:
        octets = [int(p) for p in parts]
    except ValueError:
        return True
    if any(o < 0 or o > 255 for o in octets):
        return True

    o1, o2, o3, _o4 = octets
    if o1 in (0, 127, 255):
        return True
    if o1 == 10:
        return True
    if o1 == 172 and 16 <= o2 <= 31:
        return True
    if o1 == 192 and o2 == 168:
        return True
    if o1 == 169 and o2 == 254:
        return True
    if o1 == 100 and 64 <= o2 <= 127:
        return True
    if (o1, o2, o3) in ((192, 0, 2), (198, 51, 100), (203, 0, 113)):
        return True
    if o1 >= 224:
        return True
    return False


def redact_public_ips_in_text(text: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        candidate = match.group(1)
        return candidate if is_allowed_ipv4(candidate) else "<REDACTED_PUBLIC_IP>"

    return IPV4_PATTERN.sub(_repl, text)


def export_masked_config(source_config: Path, target_masked: Path) -> None:
    tree = ET.parse(source_config)
    root = copy.deepcopy(tree.getroot())

    for elem in root.iter():
        tag_lower = elem.tag.lower()
        if tag_lower in SENSITIVE_XML_TAGS and elem.text and elem.text.strip():
            elem.text = "<REDACTED>"
        elif elem.text and elem.text.strip():
            elem.text = redact_public_ips_in_text(elem.text)
        if elem.tail and elem.tail.strip():
            elem.tail = redact_public_ips_in_text(elem.tail)

    target_masked.parent.mkdir(parents=True, exist_ok=True)
    if hasattr(ET, "indent"):
        ET.indent(tree.__class__(root), space="  ")
    ET.ElementTree(root).write(target_masked, encoding="utf-8", xml_declaration=True)


def run_opnsense_apply() -> None:
    commands = (
        ["/usr/local/sbin/configctl", "template", "reload", "OPNsense/Wireguard"],
        ["/usr/local/sbin/configctl", "wireguard", "configure"],
        ["/usr/local/etc/rc.reload_all"],
        ["/usr/local/sbin/configctl", "filter", "reload"],
        ["/usr/local/sbin/configctl", "dnsmasq", "restart"],
    )
    for cmd in commands:
        print(f"[APPLY] Running: {' '.join(cmd)}")
        res = subprocess.run(cmd, text=True, capture_output=True)
        if res.stdout:
            print(res.stdout.strip())
        if res.stderr:
            print(res.stderr.strip(), file=sys.stderr)
        if res.returncode != 0:
            raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}")

    print("=== Interface Verification ===")
    subprocess.run(["/sbin/ifconfig", "-l"], check=False)
    print("=== WireGuard Status ===")
    subprocess.run(["/usr/bin/wg", "show"], check=False)
    rules_debug = Path("/tmp/rules.debug")
    if rules_debug.is_file():
        count = sum(1 for line in rules_debug.read_text(encoding="utf-8", errors="ignore").splitlines() if "[CORP-LAB]" in line)
        print(f"=== Compiled [CORP-LAB] rules in /tmp/rules.debug: {count} ===")


def apply_configuration(
    config_path: Path,
    output_path: Optional[Path],
    wan_endpoint: str,
    client_conf_dir: Optional[Path],
    dry_run: bool,
    no_apply: bool,
    use_test_keys: bool,
    proto_style: Optional[str] = None,
) -> Dict[str, object]:
    tree = ET.parse(config_path)
    root = tree.getroot()

    effective_proto = proto_style or detect_protocol_case()
    configure_system(root)
    configure_vlans_and_interfaces(root)
    configure_dnsmasq(root)
    client_configs = configure_wireguard(root, wan_endpoint, client_conf_dir if not dry_run else None, use_test_keys)
    configure_aliases(root)
    rule_count = configure_firewall_rules(root, effective_proto)

    if hasattr(ET, "indent"):
        ET.indent(tree, space="  ")

    if dry_run:
        if output_path is not None:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            tree.write(output_path, encoding="utf-8", xml_declaration=True)
    else:
        ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        backup_path = config_path.with_name(f"{config_path.name}.bak.{ts}")
        shutil.copy2(config_path, backup_path)
        target_path = output_path or config_path
        tmp_path = target_path.with_name(f"{target_path.name}.tmp.{os.getpid()}")
        tree.write(tmp_path, encoding="utf-8", xml_declaration=True)
        os.replace(tmp_path, target_path)
        if not no_apply:
            if target_path == Path("/conf/config.xml"):
                Path("/tmp/config.cache").unlink(missing_ok=True)
            run_opnsense_apply()

    return {
        "vlans": len(VLANS),
        "dhcpRanges": len(DHCP_RANGES),
        "aliases": len(ALIASES),
        "firewallRules": rule_count,
        "wireguardPeers": len(client_configs),
        "protocolCase": effective_proto,
    }


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="OPNsense 26.7 automated Phase 2 WO-04 configurator")
    parser.add_argument("--config", type=Path, default=Path("/conf/config.xml"), help="Path to OPNsense config.xml")
    parser.add_argument("--output", type=Path, default=None, help="Optional output XML path (default: overwrite --config)")
    parser.add_argument("--wan-endpoint", default="192.168.150.2", help="WAN IP/hostname for WireGuard client profiles")
    parser.add_argument("--client-conf-dir", type=Path, default=Path("/tmp/wg-clients"), help="Directory to write sales_vpn.conf and admin_vpn.conf")
    parser.add_argument("--dry-run", action="store_true", help="Transform in memory (optionally write --output) without modifying --config or reloading services")
    parser.add_argument("--no-apply", action="store_true", help="Write XML without running configctl/rc.reload_all")
    parser.add_argument("--test-keys", action="store_true", help="Generate deterministic test keys when wg CLI is absent")
    parser.add_argument("--export-masked", type=Path, default=None, help="Export masked XML from --config to target file and exit")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    if args.export_masked is not None:
        export_masked_config(args.config, args.export_masked)
        print(f"[EXPORTED] Masked config written to: {args.export_masked}")
        return 0

    summary = apply_configuration(
        config_path=args.config,
        output_path=args.output,
        wan_endpoint=args.wan_endpoint,
        client_conf_dir=args.client_conf_dir,
        dry_run=args.dry_run,
        no_apply=args.no_apply,
        use_test_keys=args.test_keys,
    )
    print(
        "[OK] OPNsense configuration summary: "
        f"VLANs={summary['vlans']}, DHCP_Ranges={summary['dhcpRanges']}, "
        f"Aliases={summary['aliases']}, Rules={summary['firewallRules']}, "
        f"WG_Peers={summary['wireguardPeers']}, ProtoStyle={summary['protocolCase']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Unit tests for phase2-full/scripts/configure_opnsense.py."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
TOOLS_DIR = Path(__file__).resolve().parent.parent.parent / "tools"
sys.path.insert(0, str(SCRIPTS_DIR))

import configure_opnsense as cfg  # noqa: E402


def build_fixture_xml(public_wan_ip: str) -> str:
    fake_pw_hash = "synthetic_" + "hash_" + "value"
    fake_prv = "synthetic_" + "prv_" + "blob"
    fake_crt = "synthetic_" + "crt_" + "blob"
    return f"""<?xml version="1.0"?>
<opnsense>
  <system>
    <hostname>OPNsense</hostname>
    <domain>internal</domain>
    <user uuid="u-1">
      <name>root</name>
      <bcrypt-hash>{fake_pw_hash}</bcrypt-hash>
    </user>
  </system>
  <interfaces>
    <wan>
      <if>hn0</if>
      <enable>1</enable>
      <blockpriv>1</blockpriv>
      <blockbogons>1</blockbogons>
      <ipaddr>{public_wan_ip}</ipaddr>
      <subnet>24</subnet>
      <gateway>WAN_GW</gateway>
    </wan>
    <lan>
      <enable>1</enable>
      <if>hn1</if>
      <ipaddr>192.168.1.1</ipaddr>
      <subnet>24</subnet>
    </lan>
    <lo0>
      <if>lo0</if>
      <ipaddr>127.0.0.1</ipaddr>
      <subnet>8</subnet>
    </lo0>
  </interfaces>
  <dnsmasq version="1.0.9">
    <enable>1</enable>
    <interface>lan</interface>
    <port>53053</port>
    <dhcp>
      <fqdn>1</fqdn>
      <local>1</local>
      <default_fw_rules>1</default_fw_rules>
    </dhcp>
    <dhcp_ranges uuid="lan-r1">
      <interface>lan</interface>
      <start_addr>192.168.1.100</start_addr>
      <end_addr>192.168.1.199</end_addr>
    </dhcp_ranges>
  </dnsmasq>
  <OPNsense>
    <Firewall>
      <Filter version="1.0.5">
        <general/>
        <rules>
          <rule uuid="lan-allow-1">
            <enabled>1</enabled>
            <action>pass</action>
            <quick>1</quick>
            <interface>lan</interface>
            <direction>in</direction>
            <ipprotocol>inet</ipprotocol>
            <protocol>any</protocol>
            <source_net>lan</source_net>
            <destination_net>any</destination_net>
            <description>Default allow LAN to any rule</description>
          </rule>
        </rules>
      </Filter>
      <Alias version="1.0.1">
        <geoip><url/></geoip>
        <aliases/>
      </Alias>
    </Firewall>
    <wireguard>
      <client version="1.0.0"><clients/></client>
      <general version="0.0.1"><enabled>0</enabled></general>
      <server version="1.0.1"><servers/></server>
    </wireguard>
  </OPNsense>
  <cert uuid="c-1">
    <crt>{fake_crt}</crt>
    <prv>{fake_prv}</prv>
  </cert>
  <vlans/>
</opnsense>
"""


class ConfigureOpnsenseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="opn-test-"))
        self.public_test_ip = ".".join(["198", "18", "0", "42"])
        self.config_path = self.tmp_dir / "config.xml"
        self.config_path.write_text(build_fixture_xml(self.public_test_ip), encoding="utf-8")
        self.client_dir = self.tmp_dir / "wg-clients"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_apply_creates_vlans_interfaces_dhcp_wireguard_aliases_and_rules(self) -> None:
        summary = cfg.apply_configuration(
            config_path=self.config_path,
            output_path=None,
            wan_endpoint="192.168.150.2",
            client_conf_dir=self.client_dir,
            dry_run=False,
            no_apply=True,
            use_test_keys=True,
            proto_style="upper",
        )
        self.assertEqual(summary["vlans"], 7)
        self.assertEqual(summary["dhcpRanges"], 4)
        self.assertEqual(summary["aliases"], 14)
        self.assertEqual(summary["firewallRules"], 54)
        self.assertEqual(summary["wireguardPeers"], 2)

        root = ET.parse(self.config_path).getroot()

        # Backup created beside config.xml
        backups = list(self.tmp_dir.glob("config.xml.bak.*"))
        self.assertEqual(len(backups), 1)

        # System metadata updated, user password hash preserved
        self.assertEqual(root.findtext("./system/hostname"), "CORP-FW-01")
        self.assertEqual(root.findtext("./system/domain"), "corp.internal")
        self.assertEqual(root.findtext("./system/timezone"), "Asia/Seoul")
        self.assertIn("1.1.1.1", [el.text for el in root.findall("./system/dnsserver")])

        # 7 VLANs with vlan0.<tag> naming
        vlans = root.findall("./vlans/vlan")
        self.assertEqual(len(vlans), 7)
        self.assertEqual([v.findtext("tag") for v in vlans], ["10", "20", "25", "30", "40", "50", "60"])
        self.assertTrue(all(v.findtext("if") == "hn1" for v in vlans))
        self.assertTrue(all(v.findtext("vlanif") == f"vlan0.{v.findtext('tag')}" for v in vlans))

        # opt1..opt8 assigned, lan/wan preserved, wan blockpriv removed
        ifaces = root.find("./interfaces")
        self.assertIsNotNone(ifaces.find("lan"))
        self.assertIsNotNone(ifaces.find("wan"))
        self.assertIsNone(ifaces.find("./wan/blockpriv"))
        self.assertEqual(ifaces.findtext("./opt4/ipaddr"), "10.10.30.1")
        self.assertEqual(ifaces.findtext("./opt8/if"), "wg0")
        self.assertIsNone(ifaces.find("./opt8/ipaddr"))

        # Dnsmasq interfaces, 4 new DHCP ranges + 1 preserved LAN range, and 4 Option 6 DNS entries
        dnsmasq = root.find("./dnsmasq")
        self.assertEqual(dnsmasq.findtext("interface"), "lan,opt4,opt5,opt6,opt7")
        ranges = dnsmasq.findall("dhcp_ranges")
        self.assertEqual(len(ranges), 5)
        opts = {o.findtext("interface"): o.findtext("value") for o in dnsmasq.findall("dhcp_options")}
        self.assertEqual(opts["opt4"], "10.10.20.10")
        self.assertEqual(opts["opt5"], "10.10.20.10")
        self.assertEqual(opts["opt6"], "10.10.20.10")
        self.assertEqual(opts["opt7"], "1.1.1.1")

        # WireGuard server & peers + generated .conf files
        wg_root = root.find("./OPNsense/wireguard")
        self.assertEqual(wg_root.findtext("./general/enabled"), "1")
        srv = wg_root.find("./server/servers/server")
        self.assertEqual(srv.findtext("tunneladdress"), "10.10.99.1/24")
        self.assertEqual(srv.findtext("port"), "51820")
        self.assertEqual(len(srv.findtext("peers").split(",")), 2)

        sales_conf = (self.client_dir / "sales_vpn.conf").read_text(encoding="utf-8")
        admin_conf = (self.client_dir / "admin_vpn.conf").read_text(encoding="utf-8")
        self.assertIn("AllowedIPs = 10.10.20.0/24", sales_conf)
        self.assertIn("Endpoint = 192.168.150.2:51820", sales_conf)
        self.assertIn("AllowedIPs = 10.10.10.0/24, 10.10.20.0/24, 10.10.25.0/24", admin_conf)

        # Firewall Aliases (14) and Filter Rules (54 managed + 1 preserved LAN rule)
        aliases = root.findall("./OPNsense/Firewall/Alias/aliases/alias")
        self.assertEqual(len(aliases), 14)

        self.assertEqual(root.find("./OPNsense/Firewall/Filter").get("version"), "1.0.5")
        rules = root.findall("./OPNsense/Firewall/Filter/rules/rule")
        self.assertEqual(len(rules), 55)
        self.assertEqual(sum(1 for r in rules if r.findtext("interface") == "lan"), 1)
        managed_rules = [r for r in rules if r.findtext("interface") != "lan"]
        self.assertEqual(len(managed_rules), 54)
        self.assertTrue(all(r.findtext("action") in ("pass", "block") for r in managed_rules))
        self.assertTrue(all(r.findtext("log") == "1" for r in managed_rules if r.findtext("action") == "block"))
        self.assertTrue(all(r.findtext("disablereplyto") == "1" for r in managed_rules if r.findtext("interface") == "wan"))
        self.assertTrue(all(r.findtext("disablereplyto") == "0" for r in managed_rules if r.findtext("interface") != "wan"))

    def test_idempotent_rerun_produces_no_duplicates(self) -> None:
        cfg.apply_configuration(
            config_path=self.config_path,
            output_path=None,
            wan_endpoint="192.168.150.2",
            client_conf_dir=self.client_dir,
            dry_run=False,
            no_apply=True,
            use_test_keys=True,
        )
        first_sales = (self.client_dir / "sales_vpn.conf").read_text(encoding="utf-8")
        cfg.apply_configuration(
            config_path=self.config_path,
            output_path=None,
            wan_endpoint="192.168.150.2",
            client_conf_dir=self.client_dir,
            dry_run=False,
            no_apply=True,
            use_test_keys=True,
        )

        second_sales = (self.client_dir / "sales_vpn.conf").read_text(encoding="utf-8")
        self.assertEqual(second_sales, first_sales)
        self.assertNotIn("<EXISTING_CLIENT_PRIVATE_KEY>", second_sales)

        root = ET.parse(self.config_path).getroot()
        self.assertEqual(len(root.findall("./vlans/vlan")), 7)
        self.assertEqual(len(root.findall("./dnsmasq/dhcp_ranges")), 5)
        self.assertEqual(len(root.findall("./dnsmasq/dhcp_options")), 4)
        self.assertEqual(len(root.findall("./OPNsense/wireguard/client/clients/client")), 2)
        self.assertEqual(len(root.findall("./OPNsense/wireguard/server/servers/server")), 1)
        self.assertEqual(len(root.findall("./OPNsense/Firewall/Alias/aliases/alias")), 14)
        self.assertEqual(len(root.findall("./OPNsense/Firewall/Filter/rules/rule")), 55)

    def test_export_masked_redacts_secrets_and_passes_mask_check(self) -> None:
        cfg.apply_configuration(
            config_path=self.config_path,
            output_path=None,
            wan_endpoint="192.168.150.2",
            client_conf_dir=self.client_dir,
            dry_run=False,
            no_apply=True,
            use_test_keys=True,
        )
        masked_path = self.tmp_dir / "config.masked.xml"
        cfg.export_masked_config(self.config_path, masked_path)

        masked_text = masked_path.read_text(encoding="utf-8")
        self.assertNotIn(self.public_test_ip, masked_text)
        self.assertIn("&lt;REDACTED_PUBLIC_IP&gt;", masked_text)
        self.assertIn("<prv>&lt;REDACTED&gt;</prv>", masked_text)
        self.assertIn("<bcrypt-hash>&lt;REDACTED&gt;</bcrypt-hash>", masked_text)
        self.assertIn("<privkey>&lt;REDACTED&gt;</privkey>", masked_text)
        self.assertIn("<psk>&lt;REDACTED&gt;</psk>", masked_text)

        pwsh = shutil.which("pwsh")
        if pwsh:
            mask_script = TOOLS_DIR / "mask_check.ps1"
            res = subprocess.run(
                [pwsh, "-NoProfile", "-File", str(mask_script), "-Path", str(masked_path)],
                text=True,
                capture_output=True,
            )
            self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)


if __name__ == "__main__":
    unittest.main()

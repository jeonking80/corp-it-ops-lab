"""Unit tests for CORP IT Ops Portal FastAPI backend (EvidenceReplayExecutor mode)."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

os.environ["CORP_OPS_MODE"] = "replay"

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402


CONFIRM_HEADERS = {"X-Confirm-Action": "YES"}


class OpsPortalApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client = TestClient(app)

    def _wait_job(self, job_id: str) -> dict:
        with self.client.stream("GET", f"/api/jobs/{job_id}/stream") as resp:
            self.assertEqual(resp.status_code, 200)
            body = b"".join(resp.iter_bytes()).decode("utf-8")
        self.assertIn("event: done", body)
        detail = self.client.get(f"/api/jobs/{job_id}")
        self.assertEqual(detail.status_code, 200)
        payload = detail.json()
        self.assertEqual(payload["status"], "succeeded")
        return payload

    def test_01_health_and_openapi_schema(self) -> None:
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["mode"], "replay")
        self.assertTrue(data["bridgeAvailable"])

        openapi = self.client.get("/openapi.json")
        self.assertEqual(openapi.status_code, 200)
        paths = openapi.json()["paths"]
        for required_path in (
            "/api/noc/overview",
            "/api/noc/firewall/matrix",
            "/api/ad/lifecycle/plan",
            "/api/ad/lifecycle/execute",
            "/api/helpdesk/remediate",
            "/api/backup/sql/run",
            "/api/dr/{scenario_id}/run",
        ):
            self.assertIn(required_path, paths)

    def test_02_noc_overview_topology_and_firewall_matrix(self) -> None:
        ov = self.client.get("/api/noc/overview").json()
        self.assertEqual(ov["mode"], "replay")
        self.assertEqual(len(ov["vms"]), 8)
        self.assertEqual(len(ov["kumaMonitors"]), 7)
        self.assertEqual(ov["summaryMetrics"]["firewallPass"], "67/67")

        topo = self.client.get("/api/noc/topology").json()
        self.assertEqual(len(topo["vlans"]), 8)
        self.assertEqual(len(topo["portfolios"]), 4)

        fw = self.client.get("/api/noc/firewall/matrix").json()
        self.assertEqual(fw["total"], 67)
        self.assertEqual(fw["passed"], 67)

    def test_03_live_blocks_wireguard_and_kuma_alerts(self) -> None:
        blocks = self.client.get("/api/noc/firewall/live-blocks").json()
        self.assertGreater(blocks["count"], 0)
        wg = self.client.get("/api/noc/wireguard").json()
        self.assertEqual(wg["listeningPort"], 51820)
        self.assertEqual(len(wg["peers"]), 2)
        alerts = self.client.get("/api/noc/kuma/alerts").json()
        self.assertEqual(alerts["count"], 2)

    def test_04_vm_power_allowlist_and_confirm_guard(self) -> None:
        no_hdr = self.client.post("/api/noc/vms/CORP-PC-001/power", json={"action": "start"})
        self.assertEqual(no_hdr.status_code, 400)

        bad_vm = self.client.post(
            "/api/noc/vms/CORP-UNKNOWN/power",
            json={"action": "start"},
            headers=CONFIRM_HEADERS,
        )
        self.assertEqual(bad_vm.status_code, 400)

        ok = self.client.post(
            "/api/noc/vms/CORP-PC-001/power",
            json={"action": "start"},
            headers=CONFIRM_HEADERS,
        )
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json()["vmName"], "CORP-PC-001")

    def test_05_ad_directory_and_lifecycle_plan_sod_blocking(self) -> None:
        ad = self.client.get("/api/ad/directory").json()
        self.assertEqual(ad["domainName"], "corp.internal")
        self.assertTrue(ad["sodItDailyNotDomainAdmin"])
        self.assertEqual(len(ad["groups"]), 6)

        # Privileged group flagged as non-compliant in /plan preview
        priv = self.client.post(
            "/api/ad/lifecycle/plan",
            json={
                "action": "Onboard",
                "samAccountName": "it_new01",
                "department": "IT",
                "additionalGroups": ["Domain Admins"],
            },
        )
        self.assertEqual(priv.status_code, 200)
        self.assertFalse(priv.json()["compliant"])
        self.assertTrue(any("Domain Admins" in v for v in priv.json()["violations"]))

        # G_IT + G_Admin mutual exclusion flagged as non-compliant in /plan
        sod = self.client.post(
            "/api/ad/lifecycle/plan",
            json={
                "action": "Onboard",
                "samAccountName": "it_new02",
                "department": "IT",
                "additionalGroups": ["G_Admin"],
            },
        )
        self.assertEqual(sod.status_code, 200)
        self.assertFalse(sod.json()["compliant"])

        # Protected account offboard flagged as non-compliant in /plan
        prot = self.client.post(
            "/api/ad/lifecycle/plan",
            json={"action": "Offboard", "samAccountName": "svc_backup"},
        )
        self.assertEqual(prot.status_code, 200)
        self.assertFalse(prot.json()["compliant"])

        # Invalid samAccountName rejected (422)
        bad_sam = self.client.post(
            "/api/ad/lifecycle/plan",
            json={"action": "Onboard", "samAccountName": "ab", "department": "Prod"},
        )
        self.assertEqual(bad_sam.status_code, 422)

        # Valid Transfer revokes old G_Prod and adds G_Design (200)
        transfer = self.client.post(
            "/api/ad/lifecycle/plan",
            json={
                "action": "Transfer",
                "samAccountName": "prod01",
                "department": "Design",
                "currentGroups": ["G_Prod", "Domain Users"],
            },
        )
        self.assertEqual(transfer.status_code, 200)
        tp = transfer.json()
        self.assertTrue(tp["compliant"])
        self.assertIn("G_Prod", tp["groupsToRemove"])
        self.assertIn("G_Design", tp["groupsToAdd"])

    def test_06_ad_lifecycle_execute_guard_and_job_stream(self) -> None:
        no_hdr = self.client.post(
            "/api/ad/lifecycle/execute",
            json={"action": "Onboard", "samAccountName": "prod02", "department": "Prod"},
        )
        self.assertEqual(no_hdr.status_code, 400)

        bad_sod = self.client.post(
            "/api/ad/lifecycle/execute",
            json={
                "action": "Onboard",
                "samAccountName": "it_bad",
                "department": "IT",
                "additionalGroups": ["Domain Admins"],
            },
            headers=CONFIRM_HEADERS,
        )
        self.assertEqual(bad_sod.status_code, 422)

        ok = self.client.post(
            "/api/ad/lifecycle/execute",
            json={"action": "Onboard", "samAccountName": "prod02", "department": "Prod"},
            headers=CONFIRM_HEADERS,
        )
        self.assertEqual(ok.status_code, 200)
        job = self._wait_job(ok.json()["jobId"])
        self.assertEqual(job["result"]["plan"]["departmentGroup"], "G_Prod")

    def test_07_fs_acl_check_and_hr_audit_events(self) -> None:
        acl = self.client.get("/api/fs/acl/check").json()
        self.assertEqual(acl["mismatchCount"], 0)
        self.assertEqual(len(acl["shares"]), 7)
        self.assertEqual(len(acl["pcRbacVerification"]["rbacTests"]), 5)

        hr = self.client.get("/api/fs/audit/hr-events").json()
        self.assertGreaterEqual(hr["count"], 3)
        event_ids = {e["eventId"] for e in hr["events"]}
        self.assertTrue(4663 in event_ids or 4670 in event_ids)

    def test_08_helpdesk_diagnose_fault_and_remediate(self) -> None:
        base = self.client.post("/api/helpdesk/diagnose", json={}).json()
        self.assertEqual(base["exitCode"], 0)

        no_hdr = self.client.post("/api/helpdesk/inject-fault", json={"cause": "CauseC_NtfsAcl"})
        self.assertEqual(no_hdr.status_code, 400)

        c = self.client.post(
            "/api/helpdesk/inject-fault",
            json={"cause": "CauseC_NtfsAcl"},
            headers=CONFIRM_HEADERS,
        ).json()
        self.assertEqual(c["exitCode"], 30)

        a = self.client.post(
            "/api/helpdesk/inject-fault",
            json={"cause": "CauseA_DNS"},
            headers=CONFIRM_HEADERS,
        ).json()
        self.assertEqual(a["exitCode"], 10)

        b = self.client.post(
            "/api/helpdesk/inject-fault",
            json={"cause": "CauseB_Firewall445"},
            headers=CONFIRM_HEADERS,
        ).json()
        self.assertEqual(b["exitCode"], 20)

        fix = self.client.post(
            "/api/helpdesk/remediate",
            json={"cause": "CauseC_NtfsAcl"},
            headers=CONFIRM_HEADERS,
        ).json()
        self.assertTrue(fix["doubleVerify"]["cadReleaseAllowed"])
        self.assertTrue(fix["doubleVerify"]["cadSourceBlocked"])
        self.assertEqual(fix["postDiagnose"]["exitCode"], 0)

    def test_09_backup_status_and_async_jobs(self) -> None:
        st = self.client.get("/api/backup/status").json()
        self.assertEqual(len(st["disks"]["results"]), 10)
        self.assertEqual(st["fileBackup"]["overallStatus"], "SUCCESS")
        self.assertEqual(st["sqlBackup"]["status"], "SUCCESS")
        self.assertEqual(len(st["scheduledTasks"]), 3)

        disk_job = self.client.post("/api/backup/disk-check/run").json()
        self._wait_job(disk_job["jobId"])

        file_no_hdr = self.client.post("/api/backup/files/run", json={"tier": "Daily"})
        self.assertEqual(file_no_hdr.status_code, 400)

        file_job = self.client.post("/api/backup/files/run", json={"tier": "Daily"}, headers=CONFIRM_HEADERS).json()
        self._wait_job(file_job["jobId"])

        sql_job = self.client.post("/api/backup/sql/run", json={"tier": "Daily"}, headers=CONFIRM_HEADERS).json()
        self._wait_job(sql_job["jobId"])

    def test_10_dr_scenarios_and_confirmed_runs(self) -> None:
        scenarios = self.client.get("/api/dr/scenarios").json()
        self.assertEqual([s["id"] for s in scenarios], ["DR-01", "DR-02", "DR-03"])

        no_hdr = self.client.post("/api/dr/DR-01/run", json={"dryRun": True})
        self.assertEqual(no_hdr.status_code, 400)

        for sid in ("DR-01", "DR-02", "DR-03"):
            run = self.client.post(f"/api/dr/{sid}/run", json={"dryRun": True}, headers=CONFIRM_HEADERS)
            self.assertEqual(run.status_code, 200)
            detail = self._wait_job(run.json()["jobId"])
            self.assertEqual(detail["result"]["scenarioId"], sid)

    def test_11_screenshots_catalog_and_file_serving(self) -> None:
        cat = self.client.get("/api/evidence/screenshots").json()
        self.assertEqual(len(cat), 7)
        first_url = cat[0]["url"]
        img = self.client.get(first_url)
        self.assertEqual(img.status_code, 200)
        self.assertTrue(img.content.startswith(b"\x89PNG"))

        bad = self.client.get("/api/evidence/screenshots/does_not_exist.png")
        self.assertEqual(bad.status_code, 404)

    def test_12_fractional_ram_and_wireguard_parser(self) -> None:
        from app.executors import _parse_wg_show
        from app.models import VmInfo

        vm = VmInfo(
            name="CORP-FS-01",
            state="Running",
            role="File Server",
            vlan="VLAN 20",
            ip="10.10.20.20",
            vcpu=2,
            ramGb=1.8,
            domainJoined="Joined",
            uptimeSec=120,
            checkpoint="CORP-FS-01_M4_ready",
        )
        self.assertAlmostEqual(vm.ramGb, 1.8)

        sample_wg = (
            "interface: wg0\n"
            "  listening port: 51820\n\n"
            "peer: <SAMPLE_PUBKEY_1>\n"
            "  endpoint: 192.168.150.10:35821\n"
            "  allowed ips: 10.10.99.10/32\n"
            "  latest handshake: 12 seconds ago\n\n"
            "peer: <SAMPLE_PUBKEY_2>\n"
            "  endpoint: 192.168.150.10:51297\n"
            "  allowed ips: 10.10.99.2/32\n"
            "  latest handshake: 4 seconds ago\n"
        )
        peers = _parse_wg_show(sample_wg)
        self.assertEqual(len(peers), 2)
        self.assertEqual(peers[0]["name"], "sales_vpn")
        self.assertEqual(peers[0]["allowedIps"], "10.10.99.10/32")
        self.assertEqual(peers[0]["endpoint"], "192.168.150.10:35821")
        self.assertEqual(peers[0]["latestHandshake"], "12 seconds ago")
        self.assertEqual(peers[1]["name"], "admin_vpn")
        self.assertEqual(peers[1]["allowedIps"], "10.10.99.2/32")


if __name__ == "__main__":
    unittest.main()

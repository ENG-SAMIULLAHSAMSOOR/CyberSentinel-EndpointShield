import json
import unittest
from unittest.mock import patch

import test_dashboard
from dashboard_server import collect_snapshot
from inventory import collect_inventory


class InventoryTests(unittest.TestCase):
    def test_local_inventory(self):
        r=collect_inventory(collect_snapshot())
        d=r["device"]
        self.assertEqual(r["mode"], "read_only")
        self.assertEqual(r["source"], "local_inventory_snapshot")
        self.assertEqual(d["id"], "LOCAL-ENDPOINT")
        self.assertTrue(d["hostname"])
        self.assertGreaterEqual(d["process_count"], 0)
        self.assertGreaterEqual(d["uptime_seconds"], 0)
        self.assertGreater(d["memory_total"], 0)
        self.assertNotIn("findings",d)
        self.assertNotIn("mac_address",d)

    def test_optional_unavailable(self):
        s=collect_snapshot()
        with patch("inventory.psutil.disk_usage",side_effect=PermissionError), patch("inventory.psutil.cpu_percent",side_effect=PermissionError):
            r=collect_inventory(s)["device"]
        self.assertIsNone(r["disk_total"])
        self.assertIsNone(r["disk_percent"])
        self.assertIsNone(r["cpu_percent"])

    def test_snapshot_coverage_preserved(self):
        s=collect_snapshot()
        s.update(connection_count=None,connection_status="unavailable",process_sample_truncated=True,processes_skipped=2)
        d=collect_inventory(s)["device"]
        self.assertIsNone(d["connection_count"])
        self.assertEqual(d["connection_status"],"unavailable")
        self.assertTrue(d["process_sample_truncated"])
        self.assertEqual(d["processes_skipped"],2)


class InventoryAPI(unittest.TestCase):
    setUpClass=classmethod(test_dashboard.Validation.setUpClass.__func__)
    tearDownClass=classmethod(test_dashboard.Validation.tearDownClass.__func__)
    request=test_dashboard.Validation.request

    def test_assets(self):
        for path in ("/inventory","/inventory.css","/inventory.js"):
            self.assertEqual(self.request(path)[0],200)

    def test_requires_token(self):
        self.assertEqual(self.request("/api/inventory")[0],401)
        self.assertEqual(self.request("/api/inventory",{"Authorization":"Bearer nope"})[0],401)

    def test_read_only(self):
        self.assertEqual(self.request("/api/inventory",method="POST")[0],405)
        self.assertEqual(self.request("/inventory.py")[0],404)

    def test_authenticated(self):
        code,body=self.request("/api/inventory",{"Authorization":"Bearer "+self.server.token})
        self.assertEqual(code,200)
        d=json.loads(body)
        self.assertEqual(d["mode"],"read_only")
        self.assertEqual(d["device"]["status"],"Reporting")

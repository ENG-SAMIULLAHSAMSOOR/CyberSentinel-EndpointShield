import json
import unittest
from unittest.mock import patch

import test_dashboard
from process_explorer import ProcessMonitor, MAX_PROCESSES

T1="2026-12-06T00:00:00.000000Z"
T2="2026-12-06T00:00:01.000000Z"


def row(pid,ppid,created=T1,cpu=1.0,clock=10):
    return {"pid":pid,"ppid":ppid,"name":"test.exe","created":created,"cpu_seconds":cpu,
            "sample_clock":clock,"rss":1024,"threads":2,"status":"running","exe":None}


class ProcessTests(unittest.TestCase):
    def test_cpu_baseline_and_delta(self):
        m=ProcessMonitor()
        self.assertIsNone(m.update([row(1,0)],10,4)[0]["cpu_percent"])
        r=m.update([row(1,0,cpu=3,clock=12)],12,4)[0]
        self.assertEqual(r["cpu_percent"],25.0)

    def test_cpu_identity_reuse(self):
        m=ProcessMonitor()
        m.update([row(1,0)],10,4)
        self.assertIsNone(m.update([row(1,0,T2,cpu=3,clock=12)],12,4)[0]["cpu_percent"])

    def test_missing_cpu_or_creation(self):
        m=ProcessMonitor()
        r=m.update([row(1,0,None),row(2,0,cpu=None)],10,4)
        self.assertTrue(all(x["cpu_percent"] is None for x in r))

    def test_parent_order_and_identity(self):
        r=ProcessMonitor().update([row(1,0,T2),row(2,1,T1),row(3,1,T2),row(4,99),row(5,5)],10,4)
        self.assertEqual([x["parent_state"] for x in r],
                         ["Not sampled","Identity mismatch","Sampled association","Not sampled","Unresolved"])

    def test_local_collection(self):
        r=ProcessMonitor().collect()
        self.assertEqual(r["mode"],"read_only")
        self.assertEqual(r["source"],"local_process_snapshot")
        self.assertLessEqual(len(r["processes"]),MAX_PROCESSES)
        self.assertGreaterEqual(r["listed_pids"],len(r["processes"]))
        self.assertTrue(all(x["cpu_percent"] is None for x in r["processes"]))
        self.assertTrue(all("cpu_seconds" not in x and "sample_clock" not in x and "cmdline" not in x for x in r["processes"]))

    def test_bounded_collection(self):
        with patch("process_explorer.psutil.pids",return_value=list(range(MAX_PROCESSES+3))), patch("process_explorer.psutil.Process",side_effect=PermissionError):
            r=ProcessMonitor().collect()
        self.assertTrue(r["truncated"])
        self.assertEqual(r["skipped"],MAX_PROCESSES)
        self.assertEqual(r["processes"],[])


class ProcessAPI(unittest.TestCase):
    setUpClass=classmethod(test_dashboard.Validation.setUpClass.__func__)
    tearDownClass=classmethod(test_dashboard.Validation.tearDownClass.__func__)
    request=test_dashboard.Validation.request

    def test_assets(self):
        for path in ("/processes","/processes.css","/processes.js"):
            self.assertEqual(self.request(path)[0],200)

    def test_token_and_read_only(self):
        self.assertEqual(self.request("/api/processes")[0],401)
        self.assertEqual(self.request("/api/processes",{"Authorization":"Bearer invalid"})[0],401)
        self.assertEqual(self.request("/api/processes",method="POST")[0],405)
        self.assertEqual(self.request("/process_explorer.py")[0],404)

    def test_authenticated(self):
        code,body=self.request("/api/processes",{"Authorization":"Bearer "+self.server.token})
        self.assertEqual(code,200)
        self.assertEqual(json.loads(body)["source"],"local_process_snapshot")

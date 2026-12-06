import json
import unittest
from unittest.mock import patch
import test_dashboard
from agent_status import AgentMonitor, MAX_HEARTBEATS
from test_activity import snap, p


class AgentTests(unittest.TestCase):
    def test_local_scope(self):
        r=AgentMonitor().update(snap([p(1)]))
        self.assertEqual(r["mode"],"read_only")
        self.assertFalse(r["agent"]["remote_enrolled"])
        self.assertEqual(r["agent"]["status"],"Reporting")
        self.assertEqual(r["total_successful_samples"],1)

    def test_partial_and_unavailable(self):
        d=AgentMonitor().update(snap([p(1)],sockets=None,truncated=True,skipped=1))["agent"]
        c={x["name"]:x["status"] for x in d["capabilities"]}
        self.assertEqual(c["Process snapshots"],"Partial")
        self.assertEqual(c["Socket counts"],"Unavailable")
        self.assertEqual(c["Kernel events"],"Not implemented")
        self.assertEqual(c["Remote response"],"Disabled")
        self.assertIsNone(d["connection_count"])

    def test_history(self):
        m=AgentMonitor()
        for _ in range(MAX_HEARTBEATS+3):
            r=m.update(snap([p(1)]))
        self.assertEqual(len(r["heartbeats"]), MAX_HEARTBEATS)
        self.assertEqual(r["total_successful_samples"], MAX_HEARTBEATS+3)
        self.assertEqual(r["heartbeats"][-1]["sequence"],MAX_HEARTBEATS+3)


class AgentAPI(unittest.TestCase):
    setUpClass=classmethod(test_dashboard.Validation.setUpClass.__func__)
    tearDownClass=classmethod(test_dashboard.Validation.tearDownClass.__func__)
    request=test_dashboard.Validation.request

    def test_assets(self):
        for path in ("/agents","/agents.css","/agents.js"):
            self.assertEqual(self.request(path)[0],200)

    def test_auth_and_read_only(self):
        self.assertEqual(self.request("/api/agents")[0],401)
        self.assertEqual(self.request("/api/agents",{"Authorization":"Bearer invalid"})[0],401)
        self.assertEqual(self.request("/api/agents",method="POST")[0],405)
        self.assertEqual(self.request("/agent_status.py")[0],404)

    def test_live_collection(self):
        code,body=self.request("/api/agents",{"Authorization":"Bearer "+self.server.token})
        self.assertEqual(code,200)
        d=json.loads(body)
        self.assertEqual(d["source"],"local_collector_health")
        self.assertEqual(d["agent"]["id"],"LOCAL-COLLECTOR")
        self.assertGreaterEqual(d["agent"]["collection_ms"],0)

    def test_failed_collection_not_recorded(self):
        self.server.agent_monitor=AgentMonitor()
        with patch("dashboard_server.collect_snapshot",side_effect=RuntimeError):
            code,_=self.request("/api/agents",{"Authorization":"Bearer "+self.server.token})
        self.assertEqual(code,503)
        self.assertEqual(self.server.agent_monitor.total,0)

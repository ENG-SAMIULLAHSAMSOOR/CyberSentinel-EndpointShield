import json
import unittest
from unittest.mock import patch
from activity import ActivityMonitor, MAX_EVENTS, MAX_SAMPLES
import test_dashboard


def p(pid, created="2026-12-06T00:00:00.000000Z", name="notepad.exe"):
    return {"pid": pid, "ppid": 1, "name": name, "created": created}


def snap(rows, sockets=10, truncated=False, skipped=0):
    return {"captured_at": "2026-12-06T01:00:00.000000Z", "hostname": "FIXTURE",
            "process_count": len(rows), "processes": rows,
            "process_sample_truncated": truncated, "processes_skipped": skipped,
            "connection_count": sockets, "connection_status": "available" if sockets is not None else "unavailable",
            "collection_ms": 1.0}


class ActivityTests(unittest.TestCase):
    def setUp(self):
        self.m = ActivityMonitor()

    def test_baseline_no_false_starts(self):
        result = self.m.update(snap([p(1), p(2)]))
        self.assertEqual([e["type"] for e in result["events"]], ["baseline"])
        self.assertIsNone(result["added"])

    def test_identical_snapshots(self):
        self.m.update(snap([p(1)]))
        result = self.m.update(snap([p(1)]))
        self.assertEqual((result["added"], result["removed"], result["new_event_count"]), (0, 0, 0))

    def test_new_and_missing_identity(self):
        self.m.update(snap([p(1),p(2)]))
        result = self.m.update(snap([p(1),p(3)]))
        self.assertEqual((result["added"],result["removed"]), (1,1))
        self.assertEqual({e["type"] for e in result["events"]}, {"baseline","newly_observed","no_longer_sampled"})

    def test_pid_reuse(self):
        self.m.update(snap([p(20)]))
        result = self.m.update(snap([p(20, "2026-12-06T00:00:00.000001Z")]))
        self.assertEqual((result["added"],result["removed"]), (1,1))

    def test_unknown_identity_not_misreported(self):
        self.m.update(snap([p(1, None),p(2)]))
        result = self.m.update(snap([p(1),p(2,None),p(3)]))
        self.assertFalse(result["complete"])
        self.assertEqual((result["added"],result["removed"]), (1,0))

    def test_truncated_suppresses_identity_delta(self):
        self.m.update(snap([p(1),p(2)]))
        result = self.m.update(snap([p(1)],truncated=True))
        self.assertIsNone(result["removed"])
        self.assertIsNone(self.m.update(snap([p(1),p(3)]))["added"])

    def test_socket_count_delta_and_unavailable(self):
        self.m.update(snap([], 10))
        r = self.m.update(snap([], 12))
        self.assertEqual(r["events"][0]["type"],"socket_count_change")
        self.assertEqual((r["events"][0]["previous"],r["events"][0]["current"]),(10,12))
        self.assertEqual(self.m.update(snap([],None))["new_event_count"],0)
        self.assertEqual(self.m.update(snap([],8))["new_event_count"],0)

    def test_bounded_retention(self):
        for i in range(MAX_EVENTS+2):
            r=self.m.update(snap([],i))
        self.assertEqual(len(r["events"]),MAX_EVENTS)
        self.assertEqual(len(r["samples"]),MAX_SAMPLES)


class ActivityAPI(unittest.TestCase):
    setUpClass = classmethod(test_dashboard.Validation.setUpClass.__func__)
    tearDownClass = classmethod(test_dashboard.Validation.tearDownClass.__func__)
    request = test_dashboard.Validation.request

    def test_activity_assets(self):
        for path in ("/activity","/activity.css","/activity.js"):
            self.assertEqual(self.request(path)[0],200)

    def test_activity_requires_token(self):
        self.assertEqual(self.request("/api/activity")[0],401)
        self.assertEqual(self.request("/api/activity",{"Authorization":"Bearer nope"})[0],401)
        self.assertEqual(self.request("/api/activity",method="POST")[0],405)

    def test_activity_authenticated(self):
        h={"Authorization":"Bearer "+self.server.token}
        with patch("dashboard_server.collect_snapshot",side_effect=[snap([p(1)]),snap([p(1),p(2)])]):
            self.server.activity=ActivityMonitor()
            a,b=self.request("/api/activity",h),self.request("/api/activity",h)
        self.assertEqual(a[0],200)
        self.assertEqual(b[0],200)
        data=json.loads(b[1])
        self.assertEqual(data["added"],1)
        self.assertEqual(data["events"][0]["type"],"newly_observed")
        self.assertEqual(data["mode"],"read_only")

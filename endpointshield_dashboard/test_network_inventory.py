import json
import socket
import unittest
from collections import namedtuple
from unittest.mock import patch

import psutil
import test_dashboard
from network_inventory import collect_network, classify, normalize, MAX_SOCKETS

C=namedtuple("C","family type laddr raddr status pid")


def conn(pid=1,remote=("203.0.113.45",443),proto=socket.SOCK_STREAM):
    return C(socket.AF_INET,proto,("127.0.0.1",55000),remote,"ESTABLISHED",pid)


class NetworkTests(unittest.TestCase):
    def test_scope(self):
        cases={"127.0.0.1":"Loopback","::1":"Loopback","0.0.0.0":"Unspecified",
               "fe80::1%3":"Link-local","192.0.2.1":"Documentation","2001:db8::1":"Documentation",
               "10.0.0.2":"Non-global","8.8.8.8":"Global","bad":"Unknown","":"Not reported"}
        for a,b in cases.items():
            self.assertEqual(classify(a),b)

    def test_udp_no_peer(self):
        r=normalize(conn(remote=(),proto=socket.SOCK_DGRAM))
        self.assertEqual(r["protocol"],"UDP")
        self.assertEqual(r["state"],"N/A")
        self.assertIsNone(r["remote"])

    def test_candidate_association(self):
        r=normalize(conn(),"fixture.exe")
        self.assertEqual(r["association"],"Candidate PID lookup")
        self.assertEqual(r["remote"]["scope"],"Documentation")

    def test_duplicate_rows_and_bounded(self):
        with patch("network_inventory.psutil.net_connections",return_value=[conn(None)]*(MAX_SOCKETS+2)):
            r=collect_network()
        self.assertTrue(r["truncated"])
        self.assertEqual(r["total"],MAX_SOCKETS+2)
        self.assertEqual(len(r["sockets"]),MAX_SOCKETS)

    def test_timeline_listener_priority_and_custom_limit(self):
        listener=conn(pid=4000,remote=())._replace(status="LISTEN")
        with patch("network_inventory.psutil.net_connections",return_value=[conn(1),listener]):
            r=collect_network(limit=1,prioritize_listeners=True)
        self.assertTrue(r["truncated"])
        self.assertEqual(r["sockets"][0]["state"],"LISTEN")
        self.assertEqual(r["total"],2)

    def test_access_denied_not_zero(self):
        with patch("network_inventory.psutil.net_connections",side_effect=psutil.AccessDenied):
            r=collect_network()
        self.assertFalse(r["available"])
        self.assertIsNone(r["total"])
        self.assertEqual(r["sockets"],[])

    def test_local_collection(self):
        r=collect_network()
        self.assertEqual(r["mode"],"read_only")
        self.assertEqual(r["source"],"local_inet_socket_snapshot")
        self.assertLessEqual(len(r["sockets"]),MAX_SOCKETS)
        if r["available"]:
            self.assertGreaterEqual(r["total"],len(r["sockets"]))


class NetworkAPI(unittest.TestCase):
    setUpClass=classmethod(test_dashboard.Validation.setUpClass.__func__)
    tearDownClass=classmethod(test_dashboard.Validation.tearDownClass.__func__)
    request=test_dashboard.Validation.request

    def test_assets(self):
        for path in ("/network","/network.css","/network.js"):
            self.assertEqual(self.request(path)[0],200)

    def test_auth_and_read_only(self):
        self.assertEqual(self.request("/api/network")[0],401)
        self.assertEqual(self.request("/api/network",{"Authorization":"Bearer invalid"})[0],401)
        self.assertEqual(self.request("/api/network",method="POST")[0],405)
        self.assertEqual(self.request("/network_inventory.py")[0],404)

    def test_authenticated(self):
        code,body=self.request("/api/network",{"Authorization":"Bearer "+self.server.token})
        self.assertEqual(code,200)
        self.assertEqual(json.loads(body)["source"],"local_inet_socket_snapshot")

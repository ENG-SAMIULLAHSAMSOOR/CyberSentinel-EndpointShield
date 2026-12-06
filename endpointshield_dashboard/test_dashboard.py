import json
import threading
import unittest
import urllib.error
import urllib.request

from dashboard_server import Server, collect_snapshot


class Validation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = Server(0)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def request(self, path, headers=None, method="GET"):
        req = urllib.request.Request(self.url + path, headers=headers or {}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=20) as res:
                return res.status, res.read()
        except urllib.error.HTTPError as err:
            return err.code, err.read()

    def test_loopback(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_assets(self):
        for path in ("/", "/dashboard.css", "/dashboard.js"):
            code, body = self.request(path)
            self.assertEqual(code, 200)
            self.assertGreater(len(body), 100)

    def test_bad_host(self):
        self.assertEqual(self.request("/", {"Host": "example.test"})[0], 400)

    def test_requires_token(self):
        self.assertEqual(self.request("/api/snapshot")[0], 401)
        self.assertEqual(self.request("/api/snapshot", {"Authorization": "Bearer invalid"})[0], 401)

    def test_no_write(self):
        self.assertEqual(self.request("/api/snapshot", method="POST")[0], 405)

    def test_no_file_disclosure(self):
        self.assertEqual(self.request("/dashboard_server.py")[0], 404)

    def test_authenticated_snapshot(self):
        code, body = self.request("/api/snapshot", {"Authorization": "Bearer "+self.server.token})
        self.assertEqual(code, 200)
        data = json.loads(body)
        self.assertEqual(data["mode"], "read_only")
        self.assertGreaterEqual(data["process_count"], len(data["processes"]))
        self.assertLessEqual(len(data["processes"]), 500)
        self.assertNotIn("findings", data)
        self.assertIn("connection_status", data)

    def test_snapshot_shape(self):
        result = collect_snapshot()
        self.assertEqual(result["source"], "local_psutil_snapshot")
        for row in result["processes"]:
            self.assertEqual(set(row), {"pid", "ppid", "name", "created"})


if __name__ == "__main__":
    unittest.main(verbosity=2)

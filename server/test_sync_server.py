#!/usr/bin/env python3
"""Unit tests for NetRouteGuard zero-dependency E2EE sync server."""

import json
import os
import tempfile
import threading
import unittest
from urllib import error, request

import sync_server


class SyncServerTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test.db")
        self.db = sync_server.SyncDB(self.db_path)
        self.limiter = sync_server.RateLimiter()
        handler = sync_server.make_handler(self.db, self.limiter, True)
        self.httpd = sync_server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.base = "http://127.0.0.1:{0}".format(self.port)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.db.conn.close()
        self.tmpdir.cleanup()

    def _call(self, method, path, body=None, token=None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def test_auth_sync_conflict_and_zero_plaintext(self):
        st, data = self._call("GET", "/api/health")
        self.assertEqual(st, 200)
        self.assertTrue(data["ok"])

        # Auth required for sync
        st, _ = self._call("GET", "/api/sync")
        self.assertEqual(st, 401)

        # Register
        st, reg = self._call("POST", "/api/auth/register", {
            "email": "test@loncoo.com",
            "password": "StrongPassword123!",
            "device": "TEST-PC",
        })
        self.assertEqual(st, 201)
        token = reg["token"]
        self.assertTrue(token.startswith("nrg_"))

        # Duplicate register rejected
        st, _ = self._call("POST", "/api/auth/register", {
            "email": "test@loncoo.com",
            "password": "StrongPassword123!",
        })
        self.assertEqual(st, 409)

        # Wrong password rejected
        st, _ = self._call("POST", "/api/auth/login", {
            "email": "test@loncoo.com",
            "password": "WrongPassword!",
        })
        self.assertEqual(st, 401)

        # Valid login works
        st, login = self._call("POST", "/api/auth/login", {
            "email": "test@loncoo.com",
            "password": "StrongPassword123!",
        })
        self.assertEqual(st, 200)
        tok2 = login["token"]

        # Reject non-aes-256-gcm plaintext envelopes
        st, _ = self._call("PUT", "/api/sync", {
            "base_version": 0,
            "envelope": {"kdf": "none", "cipher": "plain", "salt_b64": "a", "nonce_b64": "b", "ciphertext_b64": "c", "sha256": "d"},
        }, token=tok2)
        self.assertEqual(st, 400)

        # Valid E2EE push v0 -> v1
        env = {
            "version": 1,
            "kdf": "argon2id",
            "cipher": "aes-256-gcm",
            "salt_b64": "c2FsdA==",
            "nonce_b64": "bm9uY2UxMjM0NTY=",
            "ciphertext_b64": "ZW5jcnlwdGVkX2Jsb2I=",
            "sha256": "abc123",
            "updated_at": 1797870000,
            "device": "TEST-PC",
        }
        st, put = self._call("PUT", "/api/sync", {"base_version": 0, "envelope": env}, token=tok2)
        self.assertEqual(st, 200)
        self.assertEqual(put["version"], 1)

        # Stale base_version -> 409 Conflict
        st, _ = self._call("PUT", "/api/sync", {"base_version": 0, "envelope": env}, token=tok2)
        self.assertEqual(st, 409)

        # Pull returns v1
        st, got = self._call("GET", "/api/sync", token=token)
        self.assertEqual(st, 200)
        self.assertEqual(got["version"], 1)
        self.assertEqual(got["envelope"]["ciphertext_b64"], "ZW5jcnlwdGVkX2Jsb2I=")

        # Password and raw token must never appear in SQLite DB
        with open(self.db_path, "rb") as f:
            raw_db = f.read()
        self.assertNotIn(b"StrongPassword123!", raw_db)
        self.assertNotIn(tok2.encode("utf-8"), raw_db)

        # Logout invalidates only that token
        st, _ = self._call("POST", "/api/auth/logout", token=tok2)
        self.assertEqual(st, 200)
        st, _ = self._call("GET", "/api/sync", token=tok2)
        self.assertEqual(st, 401)
        st, _ = self._call("GET", "/api/sync", token=token)
        self.assertEqual(st, 200)


if __name__ == "__main__":
    unittest.main()

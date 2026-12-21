#!/usr/bin/env python3
"""Zero-dependency account & E2EE rule sync server for NetRouteGuard (Python 3.6+)."""

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import socketserver
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

MAX_BODY_BYTES = 4 * 1024 * 1024
TOKEN_TTL_SECS = 90 * 24 * 3600
MAX_TOKENS_PER_USER = 10
EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$|^[a-zA-Z0-9._-]{3,32}$")
PASSWORD_MIN_LEN = 8
PASSWORD_MAX_LEN = 128

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
DUMMY_SALT_HEX = "00" * 16

AUTH_RATE_WINDOW = 300
AUTH_RATE_MAX_PER_IP_USER = 10
AUTH_RATE_MAX_PER_IP = 30


def hash_password(password, salt_hex):
    salt = bytes.fromhex(salt_hex)
    maxmem = 128 * SCRYPT_N * SCRYPT_R * SCRYPT_P + 16 * 1024 * 1024
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
        maxmem=maxmem,
    )
    return "scrypt$n={0},r={1},p={2}${3}".format(SCRYPT_N, SCRYPT_R, SCRYPT_P, digest.hex())


def verify_password(password, salt_hex, stored_hash):
    try:
        m = re.match(r"^scrypt\$n=(\d+),r=(\d+),p=(\d+)\$([0-9a-fA-F]+)$", stored_hash or "")
        if not m:
            return False
        n, r, p, expected = int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4).lower()
        if n < 1024 or n > 262144 or (n & (n - 1)) != 0 or r < 1 or r > 32 or p < 1 or p > 16:
            return False
        salt = bytes.fromhex(salt_hex)
        maxmem = 128 * n * r * p + 16 * 1024 * 1024
        cand = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=SCRYPT_DKLEN,
            maxmem=maxmem,
        ).hex()
        return hmac.compare_digest(cand, expected)
    except Exception:
        return False


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class RateLimiter(object):
    def __init__(self):
        self._lock = threading.Lock()
        self._buckets = {}

    def _prune(self, now):
        if len(self._buckets) < 5000:
            return
        cutoff = now - AUTH_RATE_WINDOW
        stale = [k for k, vals in self._buckets.items() if not vals or vals[-1] < cutoff]
        for k in stale:
            self._buckets.pop(k, None)

    def check_blocked(self, ip, user):
        now = time.time()
        cutoff = now - AUTH_RATE_WINDOW
        with self._lock:
            self._prune(now)
            ip_list = [t for t in self._buckets.get(("ip", ip), []) if t >= cutoff]
            self._buckets[("ip", ip)] = ip_list
            if len(ip_list) >= AUTH_RATE_MAX_PER_IP:
                return True
            u_list = [t for t in self._buckets.get(("u", ip, user), []) if t >= cutoff]
            self._buckets[("u", ip, user)] = u_list
            return len(u_list) >= AUTH_RATE_MAX_PER_IP_USER

    def record_failure(self, ip, user):
        now = time.time()
        with self._lock:
            self._buckets.setdefault(("ip", ip), []).append(now)
            self._buckets.setdefault(("u", ip, user), []).append(now)

    def clear_user(self, ip, user):
        with self._lock:
            self._buckets.pop(("u", ip, user), None)


class SyncDB(object):
    def __init__(self, db_path):
        self.db_path = db_path
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, mode=0o700)
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()
        try:
            os.chmod(db_path, 0o600)
        except OSError:
            pass

    def _init_schema(self):
        with self._lock:
            cur = self.conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT UNIQUE NOT NULL,
                    password_salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    device TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS sync_blobs (
                    user_id INTEGER PRIMARY KEY,
                    version INTEGER NOT NULL,
                    envelope_json TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    device TEXT NOT NULL,
                    updated_at INTEGER NOT NULL,
                    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    event TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                """
            )
            self.conn.commit()

    def audit(self, user_id, event, ip, detail=""):
        with self._lock:
            self.conn.execute(
                "INSERT INTO audit_log(user_id, event, ip, detail, created_at) VALUES(?,?,?,?,?)",
                (user_id, event, ip, detail[:200], int(time.time())),
            )
            self.conn.commit()

    def create_user_and_session(self, email, password, device, ip):
        now = int(time.time())
        salt_hex = secrets.token_hex(16)
        pw_hash = hash_password(password, salt_hex)
        token = "nrg_" + secrets.token_urlsafe(32)
        tok_hash = sha256_hex(token)
        expires_at = now + TOKEN_TTL_SECS
        with self._lock:
            try:
                cur = self.conn.execute(
                    "INSERT INTO users(email, password_salt, password_hash, created_at, updated_at) VALUES(?,?,?,?,?)",
                    (email, salt_hex, pw_hash, now, now),
                )
                uid = cur.lastrowid
            except sqlite3.IntegrityError:
                return None
            self.conn.execute(
                "INSERT INTO sessions(token_hash, user_id, device, created_at, expires_at) VALUES(?,?,?,?,?)",
                (tok_hash, uid, device[:64], now, expires_at),
            )
            self.conn.execute(
                "INSERT INTO audit_log(user_id, event, ip, detail, created_at) VALUES(?,?,?,?,?)",
                (uid, "register", ip, device[:64], now),
            )
            self.conn.commit()
        return {"token": token, "email": email, "expires_at": expires_at}

    def authenticate_user(self, email, password, device, ip):
        now = int(time.time())
        with self._lock:
            row = self.conn.execute(
                "SELECT id, email, password_salt, password_hash FROM users WHERE email = ?",
                (email,),
            ).fetchone()
        if row is None:
            # Dummy scrypt run so timing does not leak account existence
            verify_password(password, DUMMY_SALT_HEX, hash_password("dummy-timing-pad", DUMMY_SALT_HEX))
            return None
        if not verify_password(password, row["password_salt"], row["password_hash"]):
            return None
        token = "nrg_" + secrets.token_urlsafe(32)
        tok_hash = sha256_hex(token)
        expires_at = now + TOKEN_TTL_SECS
        with self._lock:
            self.conn.execute(
                "INSERT INTO sessions(token_hash, user_id, device, created_at, expires_at) VALUES(?,?,?,?,?)",
                (tok_hash, row["id"], device[:64], now, expires_at),
            )
            # Prune expired and cap active tokens per user
            self.conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
            excess = self.conn.execute(
                "SELECT token_hash FROM sessions WHERE user_id = ? ORDER BY created_at DESC LIMIT -1 OFFSET ?",
                (row["id"], MAX_TOKENS_PER_USER),
            ).fetchall()
            for ex in excess:
                self.conn.execute("DELETE FROM sessions WHERE token_hash = ?", (ex["token_hash"],))
            self.conn.execute(
                "INSERT INTO audit_log(user_id, event, ip, detail, created_at) VALUES(?,?,?,?,?)",
                (row["id"], "login", ip, device[:64], now),
            )
            self.conn.commit()
        return {"token": token, "email": row["email"], "expires_at": expires_at}

    def resolve_token(self, token):
        if not token or not token.startswith("nrg_"):
            return None
        tok_hash = sha256_hex(token)
        now = int(time.time())
        with self._lock:
            row = self.conn.execute(
                """
                SELECT u.id AS user_id, u.email AS email, s.expires_at AS expires_at
                FROM sessions s JOIN users u ON s.user_id = u.id
                WHERE s.token_hash = ?
                """,
                (tok_hash,),
            ).fetchone()
        if row is None or row["expires_at"] < now:
            return None
        return {"user_id": row["user_id"], "email": row["email"], "expires_at": row["expires_at"]}

    def revoke_token(self, token, ip):
        if not token:
            return
        tok_hash = sha256_hex(token)
        with self._lock:
            row = self.conn.execute("SELECT user_id FROM sessions WHERE token_hash = ?", (tok_hash,)).fetchone()
            self.conn.execute("DELETE FROM sessions WHERE token_hash = ?", (tok_hash,))
            if row:
                self.conn.execute(
                    "INSERT INTO audit_log(user_id, event, ip, detail, created_at) VALUES(?,?,?,?,?)",
                    (row["user_id"], "logout", ip, "", int(time.time())),
                )
            self.conn.commit()

    def get_blob(self, user_id):
        with self._lock:
            row = self.conn.execute(
                "SELECT version, envelope_json, sha256, device, updated_at FROM sync_blobs WHERE user_id = ?",
                (user_id,),
            ).fetchone()
        if row is None:
            return {"version": 0, "envelope": None, "updated_at": 0, "device": ""}
        return {
            "version": row["version"],
            "envelope": json.loads(row["envelope_json"]),
            "sha256": row["sha256"],
            "updated_at": row["updated_at"],
            "device": row["device"],
        }

    def put_blob(self, user_id, base_version, envelope, ip):
        now = int(time.time())
        env_json = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))
        sha = str(envelope.get("sha256", ""))[:128]
        device = str(envelope.get("device", ""))[:64]
        with self._lock:
            row = self.conn.execute(
                "SELECT version FROM sync_blobs WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            current_ver = row["version"] if row else 0
            if base_version != current_ver:
                return (False, current_ver)
            new_ver = current_ver + 1
            envelope["version"] = new_ver
            env_json = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))
            if row:
                self.conn.execute(
                    "UPDATE sync_blobs SET version=?, envelope_json=?, sha256=?, device=?, updated_at=? WHERE user_id=?",
                    (new_ver, env_json, sha, device, now, user_id),
                )
            else:
                self.conn.execute(
                    "INSERT INTO sync_blobs(user_id, version, envelope_json, sha256, device, updated_at) VALUES(?,?,?,?,?,?)",
                    (user_id, new_ver, env_json, sha, device, now),
                )
            self.conn.execute(
                "INSERT INTO audit_log(user_id, event, ip, detail, created_at) VALUES(?,?,?,?,?)",
                (user_id, "sync_put", ip, "v{0} {1}B".format(new_ver, len(env_json)), now),
            )
            self.conn.commit()
            return (True, new_ver)


class ThreadingHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True


def validate_envelope(env):
    if not isinstance(env, dict):
        return "envelope 必须为 JSON 对象"
    required = ("kdf", "cipher", "salt_b64", "nonce_b64", "ciphertext_b64", "sha256")
    for k in required:
        if not isinstance(env.get(k), str) or not env.get(k):
            return "envelope 缺少有效字段: " + k
    if env.get("cipher") != "aes-256-gcm":
        return "仅接受 aes-256-gcm 端到端加密密文"
    return None


def make_handler(db, rate_limiter, allow_register):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            sys.stderr.write("[{0}] {1}\n".format(time.strftime("%Y-%m-%d %H:%M:%S"), fmt % args))

        def _client_ip(self):
            xff = self.headers.get("X-Real-IP") or self.headers.get("X-Forwarded-For") or ""
            if xff:
                return xff.split(",")[0].strip()
            return self.client_address[0] if self.client_address else "unknown"

        def _send_json(self, status, data):
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return (None, "Content-Length 无效")
            if length < 0 or length > MAX_BODY_BYTES:
                return (None, "请求体超出限制（最大 4MB）")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                return (json.loads(raw.decode("utf-8")), None)
            except Exception:
                return (None, "JSON 解析失败")

        def _bearer_token(self):
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                return auth[7:].strip()
            return ""

        def do_GET(self):
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path == "/api/health":
                return self._send_json(200, {"ok": True, "service": "netrouteguard-sync", "e2ee": "aes-256-gcm"})
            if path == "/api/auth/me":
                user = db.resolve_token(self._bearer_token())
                if not user:
                    return self._send_json(401, {"error": "未登录或 Token 已过期"})
                return self._send_json(200, {"email": user["email"], "expires_at": user["expires_at"]})
            if path == "/api/sync":
                user = db.resolve_token(self._bearer_token())
                if not user:
                    return self._send_json(401, {"error": "未登录或 Token 已过期"})
                return self._send_json(200, db.get_blob(user["user_id"]))
            return self._send_json(404, {"error": "接口不存在"})

        def do_POST(self):
            path = urlparse(self.path).path.rstrip("/") or "/"
            ip = self._client_ip()
            if path == "/api/auth/logout":
                db.revoke_token(self._bearer_token(), ip)
                return self._send_json(200, {"ok": True})

            body, err = self._read_json()
            if err:
                return self._send_json(400, {"error": err})
            email = str(body.get("email", "")).strip().lower()
            password = str(body.get("password", ""))
            device = str(body.get("device", "Windows")).strip() or "Windows"

            if path == "/api/auth/register":
                if not allow_register:
                    return self._send_json(403, {"error": "当前服务端已关闭公开注册"})
                if not EMAIL_RE.match(email):
                    return self._send_json(400, {"error": "请输入有效的邮箱或 3~32 位用户名"})
                if len(password) < PASSWORD_MIN_LEN or len(password) > PASSWORD_MAX_LEN:
                    return self._send_json(400, {"error": "密码长度需在 8~128 位之间"})
                if rate_limiter.check_blocked(ip, email):
                    return self._send_json(429, {"error": "操作过于频繁，请稍后再试"})
                res = db.create_user_and_session(email, password, device, ip)
                if res is None:
                    rate_limiter.record_failure(ip, email)
                    return self._send_json(409, {"error": "该账号已存在，请直接登录"})
                return self._send_json(201, res)

            if path == "/api/auth/login":
                if not email or not password:
                    return self._send_json(400, {"error": "请填写账号与密码"})
                if rate_limiter.check_blocked(ip, email):
                    return self._send_json(429, {"error": "失败次数过多，请 5 分钟后再试"})
                res = db.authenticate_user(email, password, device, ip)
                if res is None:
                    rate_limiter.record_failure(ip, email)
                    return self._send_json(401, {"error": "账号或密码错误"})
                rate_limiter.clear_user(ip, email)
                return self._send_json(200, res)

            return self._send_json(404, {"error": "接口不存在"})

        def do_PUT(self):
            path = urlparse(self.path).path.rstrip("/") or "/"
            ip = self._client_ip()
            if path != "/api/sync":
                return self._send_json(404, {"error": "接口不存在"})
            user = db.resolve_token(self._bearer_token())
            if not user:
                return self._send_json(401, {"error": "未登录或 Token 已过期"})
            body, err = self._read_json()
            if err:
                return self._send_json(400, {"error": err})
            base_version = body.get("base_version", 0)
            if not isinstance(base_version, int) or base_version < 0:
                return self._send_json(400, {"error": "base_version 必须为非负整数"})
            env = body.get("envelope")
            env_err = validate_envelope(env)
            if env_err:
                return self._send_json(400, {"error": env_err})
            ok, ver = db.put_blob(user["user_id"], base_version, env, ip)
            if not ok:
                return self._send_json(409, {"error": "云端存在更新版本，请先拉取对比", "current_version": ver})
            return self._send_json(200, {"ok": True, "version": ver})

    return Handler


def main():
    parser = argparse.ArgumentParser(description="NetRouteGuard E2EE Sync Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18766)
    parser.add_argument("--db", default="/var/lib/netrouteguard-sync/netrouteguard_sync.db")
    parser.add_argument("--disable-register", action="store_true")
    args = parser.parse_args()

    db = SyncDB(args.db)
    limiter = RateLimiter()
    handler = make_handler(db, limiter, not args.disable_register)
    server = ThreadingHTTPServer((args.host, args.port), handler)
    sys.stderr.write("NetRouteGuard sync server listening on {0}:{1} (db={2})\n".format(args.host, args.port, args.db))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

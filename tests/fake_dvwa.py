"""Minimal stand-in for DVWA's login + security pages, for offline tests.

Mimics the behaviour that matters:
- every form page carries a fresh user_token tied to the session
- POST /login.php -> 302 to index.php on success, 302 to login.php otherwise
- POST /security.php -> sets the `security` cookie
"""

from __future__ import annotations

import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import parse_qs

SESSIONS: dict[str, dict] = {}
VALID = ("admin", "password")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # keep test output clean
        pass

    def _session(self):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        sid = cookie["PHPSESSID"].value if "PHPSESSID" in cookie else None
        new = sid not in SESSIONS
        if new:
            sid = secrets.token_hex(8)
            SESSIONS[sid] = {"token": None, "logged_in": False}
        return sid, SESSIONS[sid], new

    def _form(self, title):
        sid, sess, new = self._session()
        sess["token"] = secrets.token_hex(16)
        body = (f"<html><title>{title}</title><form method='post'>"
                f"<input type='hidden' name='user_token' value='{sess['token']}' /></form></html>").encode()
        self.send_response(200)
        if new:
            self.send_header("Set-Cookie", f"PHPSESSID={sid}; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location, extra_cookie=None):
        self.send_response(302)
        self.send_header("Location", location)
        if extra_cookie:
            self.send_header("Set-Cookie", extra_cookie)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if self.path.startswith("/login.php"):
            return self._form("Login")
        if self.path.startswith("/security.php"):
            return self._form("Security")
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        sid, sess, _ = self._session()
        length = int(self.headers.get("Content-Length", 0))
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        token_ok = form.get("user_token") == sess["token"] and sess["token"] is not None
        sess["token"] = None  # one-time token
        if self.path.startswith("/login.php"):
            if token_ok and (form.get("username"), form.get("password")) == VALID:
                sess["logged_in"] = True
                return self._redirect("index.php")
            return self._redirect("login.php")
        if self.path.startswith("/security.php"):
            if token_ok and sess["logged_in"]:
                return self._redirect("security.php", f"security={form.get('security')}; path=/")
            return self._redirect("login.php")
        self.send_response(404)
        self.end_headers()


def start() -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"

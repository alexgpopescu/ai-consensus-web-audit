"""Obtain an authenticated DVWA session with the requested security level.

DVWA protects both the login form and the security-level form with a per-page
CSRF token (`user_token`), and stores the security level in a separate
`security` cookie. Scanners need BOTH cookies, otherwise requests silently hit
the 'impossible' level (see dvwa-lab-writeups #01).
"""

from __future__ import annotations

import re

import requests

TOKEN_RE = re.compile(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-fA-F]+)['\"]")


class DvwaAuthError(RuntimeError):
    pass


def _token(session: requests.Session, url: str) -> str:
    resp = session.get(url, timeout=10)
    resp.raise_for_status()
    m = TOKEN_RE.search(resp.text)
    if not m:
        raise DvwaAuthError(f"user_token not found at {url}")
    return m.group(1)


def login(base_url: str, username: str, password: str, security: str = "low") -> str:
    """Log in, set the security level and return a ready-to-use Cookie header value."""
    base_url = base_url.rstrip("/")
    s = requests.Session()

    token = _token(s, f"{base_url}/login.php")
    resp = s.post(
        f"{base_url}/login.php",
        data={"username": username, "password": password, "Login": "Login", "user_token": token},
        allow_redirects=False,
        timeout=10,
    )
    if "index.php" not in resp.headers.get("Location", ""):
        raise DvwaAuthError("login failed - check credentials / that the database was created")

    token = _token(s, f"{base_url}/security.php")
    s.post(
        f"{base_url}/security.php",
        data={"security": security, "seclev_submit": "Submit", "user_token": token},
        allow_redirects=False,
        timeout=10,
    )

    phpsessid = s.cookies.get("PHPSESSID")
    if not phpsessid:
        raise DvwaAuthError("no PHPSESSID cookie received")
    # Force the security cookie explicitly: it is the one that is easy to lose.
    return f"PHPSESSID={phpsessid}; security={security}"

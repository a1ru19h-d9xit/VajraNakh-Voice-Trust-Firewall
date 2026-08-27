#!/usr/bin/env python3
from __future__ import annotations

import http.client
import http.cookiejar
import json
import re
import time
import urllib.error
import urllib.request

APP = "http://127.0.0.1:8000"
MAIL_HOST = "127.0.0.1"
MAIL_PORT = 8025
EMAIL = "preview-smoke@vajranakh.local"

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def request(path: str, *, method: str = "GET", data: dict | None = None, csrf: bool = False):
    body = None
    headers = {}
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if csrf:
        token = next((c.value for c in jar if c.name == "vajranakh_csrf"), "")
        if not token:
            raise RuntimeError("CSRF cookie missing")
        headers["X-CSRF-Token"] = token
    req = urllib.request.Request(APP + path, data=body, headers=headers, method=method)
    with opener.open(req, timeout=10) as response:
        payload = response.read()
        return response.status, json.loads(payload) if payload and response.headers.get_content_type() == "application/json" else payload.decode("utf-8", "replace")


def wait_for_health() -> None:
    last = None
    for _ in range(60):
        try:
            status, payload = request("/api/health")
            if status == 200 and payload.get("status") == "ok":
                return
        except Exception as exc:
            last = exc
        time.sleep(1)
    raise RuntimeError(f"VAJRANAKH health check did not become ready: {last}")


def latest_otp() -> str:
    last = ""
    for _ in range(30):
        conn = http.client.HTTPConnection(MAIL_HOST, MAIL_PORT, timeout=5)
        try:
            conn.request("GET", "/view/latest.txt")
            response = conn.getresponse()
            status = response.status
            text = response.read().decode("utf-8", "replace")
        finally:
            conn.close()
        if status == 200:
            last = text
            match = re.search(r"\b(\d{6})\b", text)
            if match:
                return match.group(1)
        elif status != 404:
            raise RuntimeError(f"Mailpit returned HTTP {status}")
        time.sleep(1)
    raise RuntimeError(f"OTP email not found in Mailpit. Latest body: {last[:200]!r}")


def main() -> int:
    wait_for_health()

    status, landing = request("/")
    assert status == 200 and "VAJRANAKH" in landing
    status, login = request("/login")
    login_copy = login.lower()
    assert status == 200 and "sign in" in login_copy and "account" in login_copy and "verification" in login_copy

    status, requested = request("/api/auth/request-otp", method="POST", data={"email": EMAIL})
    assert status == 200 and requested["ok"] is True
    otp = latest_otp()

    status, verified = request("/api/auth/verify-otp", method="POST", data={"email": EMAIL, "code": otp})
    assert status == 200 and verified["ok"] is True

    status, me = request("/api/auth/me")
    assert status == 200 and me["user"]["email"] == EMAIL

    status, profiles = request("/api/profiles")
    assert status == 200 and profiles["items"] == []

    status, created = request("/api/profiles", method="POST", data={"name": "Smoke test profile"}, csrf=True)
    assert status == 200 and created["profile"]["enrolled"] is False

    status, profiles = request("/api/profiles")
    assert status == 200 and len(profiles["items"]) == 1

    status, policy = request("/api/policy")
    assert status == 200 and policy["policy"]["require_independent_verification"] is True

    status, logout = request("/api/auth/logout", method="POST", data={}, csrf=True)
    assert status == 200 and logout["ok"] is True

    try:
        request("/api/auth/me")
    except urllib.error.HTTPError as exc:
        assert exc.code == 401
    else:
        raise AssertionError("Logged-out session still had access")

    print("VAJRANAKH preview smoke test passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

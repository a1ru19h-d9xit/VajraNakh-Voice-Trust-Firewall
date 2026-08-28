#!/usr/bin/env python3
from __future__ import annotations

import json
import re
import time
import urllib.request

from playwright.sync_api import sync_playwright

BASE = "http://localhost:8000"
MAIL = "http://127.0.0.1:8025/view/latest.txt"
EMAIL = "browser-e2e@vajranakh.local"


def wait_for_app() -> None:
    last_error: Exception | None = None
    for _ in range(60):
        try:
            with urllib.request.urlopen(BASE + "/api/health", timeout=2) as response:  # nosec B310 - fixed local CI endpoint
                payload = json.loads(response.read().decode("utf-8"))
            if response.status == 200 and payload.get("status") == "ok":
                return
        except Exception as exc:
            last_error = exc
        time.sleep(1)
    raise AssertionError(f"VAJRANAKH preview did not become ready: {last_error}")


def latest_otp() -> str:
    last = ""
    for _ in range(40):
        try:
            with urllib.request.urlopen(MAIL, timeout=3) as response:  # nosec B310 - fixed local CI endpoint
                last = response.read().decode("utf-8", "replace")
            match = re.search(r"\b(\d{6})\b", last)
            if match:
                return match.group(1)
        except Exception:
            pass
        time.sleep(0.5)
    raise AssertionError(f"OTP email did not arrive: {last[:160]!r}")


def assert_no_horizontal_overflow(page) -> None:
    overflow = page.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
    assert overflow <= 2, f"page has horizontal overflow: {overflow}px"


def main() -> int:
    wait_for_app()
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1440, "height": 1000})
        page = context.new_page()
        page_errors: list[str] = []
        page.on("pageerror", lambda error: page_errors.append(str(error)))

        page.goto(BASE + "/", wait_until="networkidle")
        assert "VAJRANAKH" in page.title()
        hero = page.locator("h1").first
        hero.wait_for()
        assert "Trust the identity" in hero.inner_text()
        assert "Defeat the imitation" in hero.inner_text()
        page.get_by_role("link", name=re.compile("Create|Get started", re.I)).first.wait_for()
        assert_no_horizontal_overflow(page)

        page.set_viewport_size({"width": 375, "height": 812})
        page.reload(wait_until="networkidle")
        assert_no_horizontal_overflow(page)

        page.goto(BASE + "/login", wait_until="networkidle")
        page.get_by_label("Email address").fill(EMAIL)
        page.get_by_role("button", name=re.compile("Send verification code", re.I)).click()
        otp = latest_otp()
        page.get_by_label(re.compile("verification code", re.I)).fill(otp)
        page.get_by_role("button", name=re.compile("Verify and continue", re.I)).click()
        page.wait_for_url(re.compile(r"/app$"), timeout=10000)

        page.set_viewport_size({"width": 1280, "height": 900})
        page.get_by_role("heading", name="Trust Console", exact=True).wait_for()
        page.get_by_role("heading", name="Security Center", exact=True).wait_for()
        page.get_by_role("heading", name="Integrations", exact=True).wait_for()
        page.get_by_role("button", name="Start live analysis", exact=True).wait_for()
        assert_no_horizontal_overflow(page)

        page.get_by_label("Profile name").fill("Browser CI profile")
        page.get_by_role("button", name="Create profile", exact=True).click()
        page.get_by_text("Browser CI profile", exact=True).wait_for(timeout=5000)

        page.get_by_role("link", name="Security Center", exact=True).click()
        page.get_by_role("button", name="Save policy", exact=True).wait_for()
        page.get_by_role("button", name="Export my data", exact=True).wait_for()

        assert not page_errors, f"browser page errors: {page_errors}"
        context.close()
        browser.close()
    print("VAJRANAKH browser E2E passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Playwright driver, invoked inside the sandbox by the browser_action tool.

Usage (the tool builds this for you):
    python3 /opt/browser_driver.py '<json-action>'

Action JSON:
    {"action": "goto",   "url": "..."}
    {"action": "content","url": "..."}                     # rendered text + links
    {"action": "click",  "url": "...", "selector": "..."}
    {"action": "fill",   "url": "...", "selector": "...", "value": "..."}
    {"action": "eval",   "url": "...", "script": "...JS..."}
    {"action": "screenshot", "url": "...", "path": "/work/shot.png"}
    {"action": "login",  "url": "<login page>", "username": "...", "password": "...",
                         "user_selector": "...", "pass_selector": "...",
                         "submit_selector": "..."}   # selectors optional (auto-detected)

Returns JSON on stdout: {status, url, title, text?, links?, result?, error?}

Session handling: a successful `login` saves the browser's storage_state (cookies
+ localStorage) to STATE_PATH. Every later action auto-loads that state if the
file is present, so the whole run is authenticated. One action per invocation.
"""
import json
import os
import sys

from playwright.sync_api import sync_playwright

STATE_PATH = "/work/auth_state.json"

# Candidate selectors for auto-detecting login fields when none are given.
_USER_CANDIDATES = [
    "input[type=email]",
    "input[name*=email i]",
    "input[id*=email i]",
    "input[name*=user i]",
    "input[id*=user i]",
    "input[name*=login i]",
    "input[type=text]",
]
_PASS_CANDIDATES = ["input[type=password]", "input[name*=pass i]", "input[id*=pass i]"]
_SUBMIT_CANDIDATES = [
    "button[type=submit]", "input[type=submit]",
    "button:has-text('Log in')", "button:has-text('Sign in')",
    "button:has-text('Login')", "button:has-text('Submit')",
]


def _first_present(page, candidates):
    for sel in candidates:
        try:
            if page.locator(sel).first.is_visible(timeout=1500):
                return sel
        except Exception:  # noqa: BLE001
            continue
    return None


def _do_login(page, context, a) -> dict:
    page.goto(a["url"], wait_until="domcontentloaded", timeout=30000)
    user_sel = a.get("user_selector") or _first_present(page, _USER_CANDIDATES)
    pass_sel = a.get("pass_selector") or _first_present(page, _PASS_CANDIDATES)
    if not user_sel or not pass_sel:
        return {"status": "error",
                "error": f"login fields not found (user={user_sel}, pass={pass_sel}); "
                         "pass user_selector/pass_selector explicitly"}
    page.fill(user_sel, a.get("username", ""), timeout=10000)
    page.fill(pass_sel, a.get("password", ""), timeout=10000)
    submit_sel = a.get("submit_selector") or _first_present(page, _SUBMIT_CANDIDATES)
    if submit_sel:
        page.click(submit_sel, timeout=10000)
    else:
        page.press(pass_sel, "Enter")
    try:
        page.wait_for_load_state("networkidle", timeout=15000)
    except Exception:  # noqa: BLE001
        pass
    state_file = a.get("state", STATE_PATH)
    context.storage_state(path=state_file)
    # heuristic: still a password field visible => probably failed
    still_login = False
    try:
        still_login = page.locator("input[type=password]").first.is_visible(timeout=1000)
    except Exception:  # noqa: BLE001
        pass
    return {
        "status": "ok",
        "url": page.url,
        "title": page.title(),
        "result": f"session saved to {state_file}",
        "warning": "password field still visible — login may have failed"
                   if still_login else "",
    }


def run(a: dict) -> dict:
    out: dict = {"action": a.get("action")}
    act = a["action"]
    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--no-sandbox"])
        ctx_kwargs = {"ignore_https_errors": True}
        # reuse an existing authenticated session for every non-login action
        state_file = a.get("state", STATE_PATH)
        if act != "login" and os.path.exists(state_file):
            ctx_kwargs["storage_state"] = state_file
            out["authenticated"] = True
        context = browser.new_context(**ctx_kwargs)
        page = context.new_page()
        try:
            if act == "login":
                out.update(_do_login(page, context, a))
                return out

            if a.get("url"):
                resp = page.goto(a["url"], wait_until="domcontentloaded", timeout=30000)
                if resp is not None:
                    out["http_status"] = resp.status
                    out["server"] = resp.headers.get("server", "")
            if act == "click":
                page.click(a["selector"], timeout=10000)
                page.wait_for_load_state("domcontentloaded")
            elif act == "fill":
                page.fill(a["selector"], a.get("value", ""), timeout=10000)
            elif act == "eval":
                out["result"] = page.evaluate(a["script"])
            elif act == "screenshot":
                page.screenshot(path=a.get("path", "/work/shot.png"), full_page=True)
                out["result"] = f"saved {a.get('path', '/work/shot.png')}"

            out["url"] = page.url
            out["title"] = page.title()
            if act in ("goto", "content", "click", "fill"):
                body = page.inner_text("body")[:6000]
                links = page.eval_on_selector_all(
                    "a[href]", "els => els.map(e => e.href)"
                )
                out["text"] = body
                out["links"] = sorted(set(links))[:100]
            out["status"] = "ok"
        except Exception as e:  # noqa: BLE001
            out["status"] = "error"
            out["error"] = str(e)
        finally:
            browser.close()
    return out


if __name__ == "__main__":
    action = json.loads(sys.argv[1]) if len(sys.argv) > 1 else {}
    print(json.dumps(run(action)))

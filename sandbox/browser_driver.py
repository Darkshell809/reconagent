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

Returns JSON on stdout: {status, url, title, text?, links?, result?, error?}
Runs headless Chromium. Keep it stateless — one action per invocation — so the
agent's reasoning stays in the model, not in hidden browser state.
"""
import json
import sys

from playwright.sync_api import sync_playwright


def run(a: dict) -> dict:
    out: dict = {"action": a.get("action")}
    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--no-sandbox"])
        page = browser.new_page(ignore_https_errors=True)
        try:
            if a.get("url"):
                resp = page.goto(a["url"], wait_until="domcontentloaded", timeout=30000)
                if resp is not None:
                    out["http_status"] = resp.status
                    out["server"] = resp.headers.get("server", "")
            act = a["action"]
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

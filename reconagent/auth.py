"""Authenticated-session support.

Flow:
  1. Coordinator runs `login` once in a sandbox (perform_login). The browser
     driver logs in with the supplied credentials and writes the Playwright
     storage_state (cookies + localStorage) to /work/auth_state.json.
  2. That file is copied out to the run dir and then copied into every agent's
     sandbox, so all browser actions run authenticated.
  3. cookie_header_from_state() turns the saved cookies into a `Cookie:` header
     so http_request / curl calls are authenticated too.

Credentials come from the CLI or env (RECON_USERNAME / RECON_PASSWORD /
RECON_LOGIN_URL); they are never written into the report or events log.
"""
from __future__ import annotations

import json
from pathlib import Path

SANDBOX_STATE = "/work/auth_state.json"


def login_command(auth: dict) -> str:
    """Build the shell command that performs the login inside the sandbox."""
    payload = {
        "action": "login",
        "url": auth["login_url"],
        "username": auth.get("username", ""),
        "password": auth.get("password", ""),
        "state": SANDBOX_STATE,
    }
    for k in ("user_selector", "pass_selector", "submit_selector"):
        if auth.get(k):
            payload[k] = auth[k]
    return f"python3 /opt/browser_driver.py {json.dumps(json.dumps(payload))}"


def perform_login(sandbox, auth: dict, scope, host_state_path: Path):
    """Run login in `sandbox`; copy the saved session out to host_state_path.

    Returns (ok: bool, message: str). Scope-checks the login URL first.
    """
    ok, reason = scope.check_url(auth["login_url"])
    if not ok:
        return False, f"login URL refused: {reason}"
    raw = sandbox.exec(login_command(auth), timeout=90)
    try:
        data = json.loads(raw.strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError):
        return False, f"login failed to parse: {raw[:200]}"
    if data.get("status") != "ok":
        return False, f"login failed: {data.get('error', 'unknown')}"
    if not sandbox.copy_out(SANDBOX_STATE, str(host_state_path)):
        return False, "login succeeded but session file could not be copied out"
    msg = "authenticated"
    if data.get("warning"):
        msg += f" (warning: {data['warning']})"
    return True, msg


def cookie_header_from_state(host_state_path: str) -> str:
    """Return a 'name=value; name2=value2' Cookie header from a saved session."""
    try:
        data = json.loads(Path(host_state_path).read_text())
    except (OSError, json.JSONDecodeError):
        return ""
    cookies = data.get("cookies", [])
    pairs = [f"{c['name']}={c['value']}" for c in cookies
             if c.get("name") and "value" in c]
    return "; ".join(pairs)

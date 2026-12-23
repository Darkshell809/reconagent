"""Tool definitions exposed to the model, plus their implementations.

Each tool is scope-checked before execution. Commands run in the sandbox.
Add new tools by appending a schema to TOOL_SCHEMAS and a handler to the
Toolbox.dispatch map.
"""
from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from ..sandbox import Sandbox
from ..scope import Scope

# --- JSON schemas advertised to the LLM (OpenAI/LiteLLM tool-calling format) ---
TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "run_shell",
            "description": (
                "Run a shell command inside the sandboxed testing container. "
                "Use for nmap, curl, dig, nuclei, ffuf, etc. Commands touching "
                "an out-of-scope host are refused."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "cmd": {"type": "string", "description": "The command to run."},
                    "timeout": {
                        "type": "integer",
                        "description": "Seconds before the command is killed (default 120).",
                    },
                },
                "required": ["cmd"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "http_request",
            "description": (
                "Make a single HTTP request against an in-scope URL and return "
                "status, headers and body. Prefer this over curl for clean output. "
                "When the run is authenticated, the session cookie is added "
                "automatically for in-scope target hosts."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "method": {"type": "string", "default": "GET"},
                    "url": {"type": "string"},
                    "headers": {"type": "object"},
                    "body": {"type": "string"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "browser_action",
            "description": (
                "Drive a headless Chromium browser against an in-scope URL for "
                "dynamic web testing (rendered DOM, JS execution, forms, SPAs). "
                "One action per call; returns rendered text, links and results."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["goto", "content", "click", "fill", "eval", "screenshot"],
                    },
                    "url": {"type": "string", "description": "In-scope URL to load."},
                    "selector": {"type": "string", "description": "CSS selector for click/fill."},
                    "value": {"type": "string", "description": "Text for fill."},
                    "script": {"type": "string", "description": "JS to evaluate for eval."},
                },
                "required": ["action", "url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "visual_recon",
            "description": (
                "Aquatone-style visual recon over many in-scope hosts at once: "
                "loads each URL in headless Chromium, captures a screenshot plus "
                "title/HTTP-status/server, and saves a gallery to the run dir. "
                "Use this after subdomain/host enumeration to triage the attack "
                "surface visually. Pass full URLs; bare hosts default to https."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "urls": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "URLs or hosts to screenshot (in scope).",
                    }
                },
                "required": ["urls"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "record_finding",
            "description": (
                "Record a validated vulnerability. Call this only once you have a "
                "working proof-of-concept. It is appended to the run report."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "severity": {
                        "type": "string",
                        "enum": ["info", "low", "medium", "high", "critical"],
                    },
                    "target": {"type": "string"},
                    "description": {"type": "string"},
                    "reproduction": {
                        "type": "string",
                        "description": "Exact steps / request used to prove the finding.",
                    },
                    "remediation": {"type": "string"},
                },
                "required": ["title", "severity", "target", "description", "reproduction"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "finish",
            "description": "Call when the objective is complete. Provide a short summary.",
            "parameters": {
                "type": "object",
                "properties": {"summary": {"type": "string"}},
                "required": ["summary"],
            },
        },
    },
]


class Toolbox:
    def __init__(self, sandbox: Sandbox, scope: Scope, state,
                 limit: int = 8000, screenshot_workers: int = 5,
                 auth_cookie: str = ""):
        self.sandbox = sandbox
        self.scope = scope
        self.state = state      # RunState, for findings
        self.limit = limit
        self.screenshot_workers = max(1, screenshot_workers)
        self.auth_cookie = auth_cookie   # sent to in-scope target hosts only
        self.done = False
        self.final_summary = ""

    def _is_target_host(self, host: str) -> bool:
        """True for an in-scope target host, but NOT a third-party recon service
        (so the session cookie never leaks to crt.sh, archives, DoH, etc.)."""
        if any(self.scope._match(host, p) for p in self.scope.recon):
            return False
        return any(self.scope._match(host, p) for p in self.scope.allow)

    def _auth_for(self, url: str) -> str:
        """Session Cookie header for an in-scope target URL, else empty."""
        if not self.auth_cookie:
            return ""
        from urllib.parse import urlparse
        host = urlparse(url if "//" in url else "//" + url).hostname or ""
        return self.auth_cookie if self._is_target_host(host) else ""

    def _clip(self, s: str) -> str:
        return s if len(s) <= self.limit else s[: self.limit] + "\n...[truncated]"

    # --- handlers ---
    def run_shell(self, cmd: str, timeout: int = 120) -> str:
        ok, reason = self.scope.check_command(cmd)
        if not ok:
            return f"REFUSED: {reason}"
        cmd = self._maybe_auth_curl(cmd)
        return self._clip(self.sandbox.exec(cmd, timeout=timeout))

    def _maybe_auth_curl(self, cmd: str) -> str:
        """Add the session cookie to a curl command only when every host it
        references is an in-scope target (never a recon service)."""
        if not self.auth_cookie or "curl" not in cmd or "cookie" in cmd.lower():
            return cmd
        hosts = self.scope.hosts_in(cmd)
        if hosts and all(self._is_target_host(h) for h in hosts):
            return cmd + f" -H 'Cookie: {self.auth_cookie}'"
        return cmd

    def http_request(self, url: str, method: str = "GET",
                     headers: dict | None = None, body: str | None = None) -> str:
        ok, reason = self.scope.check_url(url)
        if not ok:
            return f"REFUSED: {reason}"
        headers = dict(headers or {})
        cookie = self._auth_for(url)
        if cookie and not any(k.lower() == "cookie" for k in headers):
            headers["Cookie"] = cookie
        # executed via curl in-sandbox so it shares the target network/isolation
        hdrs = " ".join(f"-H {json.dumps(f'{k}: {v}')}" for k, v in headers.items())
        data = f"--data {json.dumps(body)}" if body else ""
        cmd = f"curl -sS -i -X {method} {hdrs} {data} {json.dumps(url)}"
        return self._clip(self.sandbox.exec(cmd))

    def browser_action(self, action: str, url: str, selector: str | None = None,
                       value: str | None = None, script: str | None = None) -> str:
        ok, reason = self.scope.check_url(url)
        if not ok:
            return f"REFUSED: {reason}"
        payload = {"action": action, "url": url}
        if selector is not None:
            payload["selector"] = selector
        if value is not None:
            payload["value"] = value
        if script is not None:
            payload["script"] = script
        cmd = f"python3 /opt/browser_driver.py {json.dumps(json.dumps(payload))}"
        return self._clip(self.sandbox.exec(cmd, timeout=90))

    def _shoot_one(self, i: int, raw: str, in_sandbox_dir: str) -> dict:
        url = raw if "//" in raw else "https://" + raw
        ok, reason = self.scope.check_url(url)
        if not ok:
            return {"url": url, "status": "refused", "note": reason}
        safe = re.sub(r"[^a-zA-Z0-9.-]", "_", url.split("//", 1)[-1])[:60]
        fname = f"{i:03d}-{safe}.png"
        payload = {"action": "screenshot", "url": url,
                   "path": f"{in_sandbox_dir}/{fname}"}
        raw_out = self.sandbox.exec(
            f"python3 /opt/browser_driver.py {json.dumps(json.dumps(payload))}",
            timeout=90,
        )
        try:
            data = json.loads(raw_out.strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            data = {"status": "error", "error": raw_out[:200]}
        return {
            "url": url,
            "file": f"screenshots/{fname}",
            "title": data.get("title", ""),
            "http_status": data.get("http_status"),
            "server": data.get("server", ""),
            "status": data.get("status", "error"),
            "error": data.get("error", ""),
        }

    def visual_recon(self, urls: list[str]) -> str:
        screens_host = self.state.dir / "screenshots"
        screens_host.mkdir(exist_ok=True)
        in_sandbox_dir = "/work/screens"
        self.sandbox.exec(f"mkdir -p {in_sandbox_dir}")

        # Screenshot hosts concurrently (each writes a distinct file; concurrent
        # docker exec is safe). Results reassembled in input order.
        results: dict[int, dict] = {}
        workers = min(self.screenshot_workers, len(urls)) or 1
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(self._shoot_one, i, raw, in_sandbox_dir): i
                    for i, raw in enumerate(urls)}
            for fut in as_completed(futs):
                results[futs[fut]] = fut.result()
        manifest = [results[i] for i in range(len(urls))]

        # pull the whole screens dir out of the sandbox in one shot
        self.sandbox.copy_out(f"{in_sandbox_dir}/.", str(screens_host))
        (self.state.dir / "screenshots.json").write_text(
            json.dumps(manifest, indent=2)
        )
        self.state.log("visual_recon", {"count": len(manifest)})

        ok_n = sum(1 for m in manifest if m.get("status") == "ok")
        lines = [f"Visual recon: {ok_n}/{len(manifest)} captured -> screenshots/"]
        for m in manifest:
            lines.append(
                f"  [{m.get('http_status') or m['status']}] {m['url']} "
                f"— {m.get('title', '')[:60]}"
            )
        return self._clip("\n".join(lines))

    def record_finding(self, **kw) -> str:
        self.state.add_finding(kw)
        return f"Finding recorded: {kw.get('title')} [{kw.get('severity')}]"

    def finish(self, summary: str) -> str:
        self.done = True
        self.final_summary = summary
        return "ok"

    def dispatch(self, name: str, args: dict) -> str:
        handler = {
            "run_shell": self.run_shell,
            "http_request": self.http_request,
            "browser_action": self.browser_action,
            "visual_recon": self.visual_recon,
            "record_finding": self.record_finding,
            "finish": self.finish,
        }.get(name)
        if handler is None:
            return f"ERROR: unknown tool '{name}'"
        try:
            return handler(**args)
        except Exception as e:  # noqa: BLE001 - surface errors back to the model
            return f"ERROR executing {name}: {e}"

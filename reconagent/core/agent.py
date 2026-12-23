"""The agent loop: model -> tool call -> sandbox -> result -> repeat.

A single Agent runs one scoped objective. The coordinator (coordinator.py)
can run several of these for recon / exploitation / etc.
"""
from __future__ import annotations

import json

import litellm
from rich.console import Console

from .state import RunState
from ..tools import TOOL_SCHEMAS, Toolbox

console = Console()

# Drop params a given model doesn't support (e.g. some models only allow
# temperature=1) instead of erroring, so reconagent stays model-agnostic.
litellm.drop_params = True

SYSTEM_PROMPT = """You are an autonomous security testing agent operating under \
explicit written authorization. You are testing ONLY the targets in scope; the \
tool layer will refuse anything out of scope, so do not waste steps on it.

Method:
1. Recon the target before touching it (resolve, enumerate, fingerprint).
2. Form hypotheses about weaknesses and test them methodically.
3. Do NOT record a finding until you have REPRODUCED it with a concrete PoC.
4. For every finding, capture exact reproduction steps and a remediation.
5. Be efficient with steps. When the objective is met, call finish().

You have a sandboxed shell and an HTTP tool. Prefer standard tooling \
(nmap, httpx, nuclei, ffuf, curl) available in the sandbox."""


class Agent:
    def __init__(self, cfg: dict, sandbox, scope, state: RunState,
                 label: str = "agent"):
        self.cfg = cfg
        self.llm = cfg["llm"]
        self.max_steps = cfg["agent"]["max_steps"]
        self.state = state
        self.label = label
        self.tools = Toolbox(
            sandbox, scope, state,
            limit=cfg["agent"]["tool_output_limit"],
            screenshot_workers=cfg["agent"].get("screenshot_workers", 5),
            auth_cookie=cfg["agent"].get("_auth_cookie", ""),
        )

    def run(self, objective: str) -> str:
        system = SYSTEM_PROMPT
        if self.tools.auth_cookie:
            system += (
                "\n\nYou are AUTHENTICATED as a logged-in user: browser actions "
                "carry the session and http_request/curl to in-scope hosts are "
                "sent with the session cookie automatically. Exercise post-login "
                "surface — IDOR, horizontal/vertical privilege escalation, access "
                "control on authenticated endpoints, and session/JWT handling."
            )
        msgs = [
            {"role": "system", "content": system},
            {"role": "user", "content": objective},
        ]
        self.state.log("objective", {"agent": self.label, "text": objective})

        for step in range(self.max_steps):
            resp = litellm.completion(
                model=self.llm["model"],
                messages=msgs,
                tools=TOOL_SCHEMAS,
                temperature=self.llm.get("temperature", 0.2),
                max_tokens=self.llm.get("max_tokens", 4096),
            )
            msg = resp.choices[0].message
            msgs.append(msg.model_dump())

            if not msg.tool_calls:
                # model responded with prose and no tool call -> nudge or stop
                if msg.content:
                    console.print(f"[dim]{self.label}:[/dim] {msg.content}")
                return msg.content or ""

            for tc in msg.tool_calls:
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                console.print(
                    f"[cyan]{self.label}[/cyan] step {step+1}: "
                    f"[bold]{tc.function.name}[/bold] {args}"
                )
                result = self.tools.dispatch(tc.function.name, args)
                self.state.log("tool_call", {
                    "agent": self.label, "tool": tc.function.name,
                    "args": args, "result_preview": result[:500],
                })
                msgs.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": result,
                })

            if self.tools.done:
                return self.tools.final_summary

        return "(reached step budget without calling finish)"

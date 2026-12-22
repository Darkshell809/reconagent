"""Coordinator: a small multi-agent graph.

  recon (1 agent)  ──>  shared recon notes
                         │
        ┌────────────────┼────────────────┐
     injection      access-control      misconfig        (parallel, threaded)
        │                │                │
        └────────────────┴────────────────┘
                         │
                    report.md

Phase 1 runs a single recon agent to map the attack surface. Phase 2 fans out
specialized assessment agents that run concurrently, each with its own
disposable sandbox (so their shells/browsers/working files don't collide) and
its own scope-checked toolbox. All share one thread-safe RunState.

Set agent.parallel: false in config to run phase 2 sequentially in one sandbox.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed

from rich.console import Console

from .agent import Agent
from .state import RunState
from ..sandbox import Sandbox

console = Console()

RECON_OBJECTIVE = (
    "Enumerate and fingerprint the target: {target}. Resolve it, find open "
    "services/ports, web technologies, virtual hosts, and crawl for endpoints, "
    "parameters and forms. Use subfinder/httpx/nmap and the browser as useful. "
    "When you enumerate multiple hosts/subdomains, call visual_recon with the "
    "live ones to screenshot and triage them visually. "
    "Do NOT exploit. Produce a concise map of the attack surface, then finish() "
    "with that map as your summary — it will be handed to the assessment team."
)

# Specialized assessment roles fanned out in parallel.
ASSESS_ROLES = {
    "injection": (
        "Test {target} for injection and input-handling flaws: SQLi (try sqlmap "
        "on promising params), command injection, SSTI, XSS (use the browser to "
        "confirm reflected/stored execution), XXE, and deserialization. "
        "Reproduce with a PoC before recording."
    ),
    "access-control": (
        "Test {target} for authentication and authorization flaws: broken access "
        "control, IDOR, privilege escalation, auth bypass, weak session/JWT "
        "handling, and forced browsing to restricted endpoints. Reproduce before "
        "recording."
    ),
    "misconfig": (
        "Test {target} for misconfigurations and exposure: run nuclei, check "
        "security headers/TLS, look for exposed .git/.env/backups, directory "
        "listing, verbose errors, default creds and dangerous CORS. Reproduce "
        "before recording."
    ),
}


class Coordinator:
    def __init__(self, cfg: dict, scope, state: RunState,
                 recon_sandbox: Sandbox | None = None):
        self.cfg = cfg
        self.scope = scope
        self.state = state
        self.parallel = cfg.get("agent", {}).get("parallel", True)
        self.max_workers = cfg.get("agent", {}).get("max_parallel", 3)
        self._recon_sandbox = recon_sandbox  # reused for sequential mode

    def _new_sandbox(self) -> Sandbox:
        return Sandbox(self.cfg)

    def run(self, target: str, instruction: str | None = None) -> None:
        # ---- Phase 1: recon (single agent) ----
        console.rule("[bold green]Phase 1: recon")
        recon_sb = self._recon_sandbox or self._new_sandbox()
        owns_recon = self._recon_sandbox is None
        if owns_recon:
            recon_sb.start()
        try:
            recon_agent = Agent(self.cfg, recon_sb, self.scope,
                                self.state, label="recon")
            recon_notes = recon_agent.run(RECON_OBJECTIVE.format(target=target))
        finally:
            if owns_recon:
                recon_sb.stop()

        self.state.log("phase_done", {"phase": "recon", "summary": recon_notes})

        # ---- Phase 2: assessment fan-out ----
        roles = dict(ASSESS_ROLES)
        if instruction:
            roles["custom"] = (
                "For target {target}, follow this instruction specifically: "
                + instruction
            )

        jobs = []
        for label, template in roles.items():
            objective = template.format(target=target)
            objective += f"\n\nAttack surface map from recon:\n{recon_notes}"
            jobs.append((label, objective))

        if self.parallel:
            console.rule(f"[bold green]Phase 2: assessment ({len(jobs)} agents, parallel)")
            self._run_parallel(jobs)
        else:
            console.rule("[bold green]Phase 2: assessment (sequential)")
            self._run_sequential(jobs)

    def _run_one(self, label: str, objective: str) -> str:
        sb = self._new_sandbox()
        try:
            with sb:
                agent = Agent(self.cfg, sb, self.scope, self.state, label=label)
                summary = agent.run(objective)
        except Exception as e:  # noqa: BLE001 - isolate one agent's failure
            summary = f"agent '{label}' errored: {e}"
            console.print(f"[red]{summary}[/red]")
        self.state.log("phase_done", {"phase": label, "summary": summary})
        return summary

    def _run_parallel(self, jobs) -> None:
        with ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            futs = {ex.submit(self._run_one, lbl, obj): lbl for lbl, obj in jobs}
            for fut in as_completed(futs):
                lbl = futs[fut]
                console.print(f"[green]done:[/green] {lbl}")

    def _run_sequential(self, jobs) -> None:
        for lbl, obj in jobs:
            self._run_one(lbl, obj)

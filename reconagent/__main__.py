"""reconagent CLI.

No config file required — just point it at a target:
  python -m reconagent -t https://app.example.com
  python -m reconagent -t 10.0.0.5 -i "focus on auth bypass"
  python -m reconagent -t app.example.com -m openai/gpt-5

Scope is auto-derived from the target (its host + subdomains). Widen it with
--scope, or override everything with a config file via --config.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import yaml
from rich.console import Console

from .core.coordinator import Coordinator
from .core.state import RunState
from .dashboard import serve as serve_dashboard, write_dashboard
from .defaults import build_config
from .report import write_all
from .scope import Scope

console = Console()


def load_config(path: str | None) -> dict:
    """Return merged config. A file is optional; if none, baked-in defaults."""
    file_cfg = None
    # explicit --config must exist; otherwise use config.yaml if it happens to
    # be there, but never fall back to the example (which carries demo scope).
    p = Path(path) if path else Path("config.yaml")
    if path and not p.exists():
        console.print(f"[red]Config not found:[/red] {p}")
        sys.exit(2)
    if p.exists():
        file_cfg = yaml.safe_load(p.read_text())
    return build_config(file_cfg)


def main(argv: list[str] | None = None) -> int:
    # `reconagent view [run-name]` -> just open the dashboard for a run.
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "view":
        vp = argparse.ArgumentParser(prog="reconagent view")
        vp.add_argument("run", nargs="?", help="Run name (default: latest).")
        vp.add_argument("--runs-dir", default="runs")
        vp.add_argument("--port", type=int, default=8787)
        va = vp.parse_args(argv[1:])
        serve_dashboard(va.runs_dir, va.run, port=va.port, background=False)
        return 0

    ap = argparse.ArgumentParser(prog="reconagent")
    ap.add_argument("--target", "-t", required=True, help="Host or URL to test.")
    ap.add_argument("--instruction", "-i", help="Extra focus for the engagement.")
    ap.add_argument("--config", "-c", help="Optional path to a config.yaml.")
    ap.add_argument("--model", "-m", help="Override LLM model string.")
    ap.add_argument("--scope", action="append", default=[],
                    help="Extra in-scope host/glob/CIDR (repeatable). Added to "
                         "the auto-derived target scope.")
    ap.add_argument("--dashboard", action="store_true",
                    help="Serve the live dashboard while the scan runs.")
    ap.add_argument("--port", type=int, default=8787, help="Dashboard port.")
    # --- authenticated testing (form login) ---
    ap.add_argument("--login-url", help="Login page URL (enables authenticated testing).")
    ap.add_argument("--username", "--email", dest="username",
                    help="Username or email (or set RECON_USERNAME).")
    ap.add_argument("--password", help="Password (prefer RECON_PASSWORD to keep it "
                                       "out of shell history).")
    ap.add_argument("--user-field", help="CSS selector for the username/email input "
                                         "(auto-detected if omitted).")
    ap.add_argument("--pass-field", help="CSS selector for the password input.")
    ap.add_argument("--submit", help="CSS selector for the submit button.")
    ap.add_argument("--name", help="Run name (default: timestamp).")
    ap.add_argument("--runs-dir", default="runs")
    args = ap.parse_args(argv)

    cfg = load_config(args.config)
    if args.model:
        cfg["llm"]["model"] = args.model

    if not os.getenv("LLM_API_KEY") and not any(
        os.getenv(k) for k in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY")
    ):
        console.print("[yellow]Warning:[/yellow] no API key env var set. "
                      "LiteLLM expects e.g. ANTHROPIC_API_KEY or OPENAI_API_KEY.")

    # Authenticated testing: build auth config from flags/env.
    login_url = args.login_url or os.getenv("RECON_LOGIN_URL")
    if login_url:
        cfg["auth"] = {
            "login_url": login_url,
            "username": args.username or os.getenv("RECON_USERNAME", ""),
            "password": args.password or os.getenv("RECON_PASSWORD", ""),
            "user_selector": args.user_field,
            "pass_selector": args.pass_field,
            "submit_selector": args.submit,
        }
        if not cfg["auth"]["username"] or not cfg["auth"]["password"]:
            console.print("[yellow]Warning:[/yellow] --login-url set but username/"
                          "password missing (use --username/--password or "
                          "RECON_USERNAME/RECON_PASSWORD).")

    # Auto-scope: if the config didn't set an allowlist, derive it from the
    # target so no file editing is needed per engagement.
    if not cfg["scope"].get("allow"):
        cfg["scope"]["allow"] = Scope.allow_for_target(args.target)
    cfg["scope"]["allow"] = sorted(set(cfg["scope"]["allow"]) | set(args.scope))
    # Ensure the login URL's host is in scope so the login step isn't refused.
    if login_url:
        cfg["scope"]["allow"] = sorted(
            set(cfg["scope"]["allow"]) | set(Scope.allow_for_target(login_url))
        )

    scope = Scope.from_config(cfg)
    console.print(f"[dim]Scope:[/dim] allow={scope.allow} deny={scope.deny}")

    # Sanity: the target must survive its own scope (e.g. not caught by deny).
    ok, reason = scope.check_url(args.target)
    if not ok:
        console.print(f"[red]Refusing to start:[/red] {reason}")
        console.print("The target is blocked by a deny rule; adjust scope.deny.")
        return 2

    state = RunState(args.runs_dir, args.name)
    console.print(f"[bold]Run:[/bold] {state.name}  ->  {state.dir}")

    if args.dashboard:
        write_dashboard(state.dir)
        try:
            _, url = serve_dashboard(args.runs_dir, state.name,
                                     port=args.port, background=True)
            console.print(f"[green]Live dashboard:[/green] {url}")
        except OSError as e:
            console.print(f"[yellow]Dashboard not started:[/yellow] {e}")

    try:
        # Coordinator manages sandboxes itself (one per parallel agent).
        coord = Coordinator(cfg, scope, state)
        coord.run(args.target, args.instruction)
    except KeyboardInterrupt:
        console.print("[yellow]Interrupted.[/yellow]")
    finally:
        reports = write_all(state)
        state.close()
        for kind, path in reports.items():
            console.print(f"[green]{kind.upper()}:[/green] {path}")
        console.print(f"[green]Findings:[/green] {len(state.findings)}")
        console.print(f"[dim]Review later:[/dim] python -m reconagent view {state.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

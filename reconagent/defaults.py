"""Built-in defaults so reconagent runs with zero config files.

Resolution order (later wins):
    DEFAULT_CONFIG  ->  config file (if present/given)  ->  env vars  ->  CLI flags

Scope is special: if no explicit allowlist is configured, it is derived from
the --target at runtime (see __main__.auto_scope), so you can point the tool at
any site without editing a file.
"""
from __future__ import annotations

import copy
import os

DEFAULT_CONFIG: dict = {
    "llm": {
        "model": "anthropic/claude-sonnet-5-6",
        "temperature": 0.2,
        "max_tokens": 4096,
    },
    "agent": {
        "max_steps": 40,
        "tool_output_limit": 8000,
        "parallel": True,
        "max_parallel": 3,
        "screenshot_workers": 5,   # concurrent screenshots in visual_recon
    },
    "sandbox": {
        "image": "reconagent-sandbox:latest",
        "network": "bridge",
        "cpus": "2",
        "memory": "2g",
        "workdir": "/work",
    },
    # Empty allow -> auto-derived from the target. Deny always applies.
    "scope": {
        "allow": [],
        "deny": ["*.gov", "*.mil"],
        # Read-only passive-recon / OSINT services the agent may QUERY even
        # though they aren't the target (cert transparency, archives, DoH).
        # Set to [] to forbid third-party lookups (tighter OPSEC: the target
        # is never revealed to an outside service).
        "recon_services": [
            "crt.sh",
            "*.crt.sh",
            "web.archive.org",
            "archive.org",
            "otx.alienvault.com",
            "api.certspotter.com",
            "rapiddns.io",
            "*.rapiddns.io",
            "dns.google",
            "cloudflare-dns.com",
            "hackertarget.com",
            "api.hackertarget.com",
            "urlscan.io",
            "*.urlscan.io",
        ],
    },
}


def _deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def build_config(file_cfg: dict | None = None) -> dict:
    """Merge defaults <- file <- env."""
    cfg = _deep_merge(DEFAULT_CONFIG, file_cfg or {})
    if os.getenv("RECON_MODEL"):
        cfg["llm"]["model"] = os.environ["RECON_MODEL"]
    return cfg

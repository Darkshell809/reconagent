"""Scope enforcement: the tool layer refuses any target not in the allowlist.

This is independent of the LLM. Even if the model is convinced to attack
out-of-scope hosts, extraction of the host from each command is checked here
before anything executes. It is a guardrail, not a perfect parser: keep the
sandbox network locked down too.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

# Full URLs (parsed with urlparse so path/query never leak into host matching)
_URL_RE = re.compile(r"""https?://[^\s'"<>|)\\]+""")
# Bare host/ip fallback for non-URL args (e.g. `nmap app.example.com`)
_HOST_RE = re.compile(
    r"\b(?:https?://)?((?:[a-zA-Z0-9_-]+\.)+[a-zA-Z]{2,}|\d{1,3}(?:\.\d{1,3}){3})\b"
)

# Final labels that mean "this is a filename/path", not a hostname. Without this
# the extractor flags robots.txt, index.php, sitemap.xml, etc. as out-of-scope
# hosts and refuses legitimate in-scope requests.
_FILE_EXTS = frozenset("""
txt xml json html htm php asp aspx jsp js mjs ts css map md markdown yml yaml
png jpg jpeg gif svg ico webp bmp pdf doc docx xls xlsx csv tsv
zip gz tgz tar bz2 xz 7z rar bak old orig swp log conf cfg ini env
py rb pl sh cgi do action jar war class go rs c cpp h sql db sqlite
woff woff2 ttf eot mp4 webm mp3 wav
""".split())


@dataclass
class Scope:
    allow: list[str]
    deny: list[str]
    recon: list[str] = field(default_factory=list)

    @classmethod
    def from_config(cls, cfg: dict) -> "Scope":
        s = cfg.get("scope", {})
        return cls(allow=s.get("allow", []), deny=s.get("deny", []),
                   recon=s.get("recon_services", []))

    # Small subset of the Public Suffix List: multi-label suffixes where the
    # registrable domain is the last THREE labels, not two. Extend as needed.
    # Guards against auto-scoping widening to e.g. "*.co.uk".
    _MULTI_SUFFIXES = {
        "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk", "plc.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "co.za", "co.jp", "or.jp", "ne.jp", "ac.jp",
        "com.br", "com.mx", "com.ar", "com.cn", "com.sg", "com.hk",
        "com.tr", "co.in", "co.kr", "co.il", "co.id",
    }

    @classmethod
    def _registrable(cls, host: str) -> str | None:
        """Best-effort registrable domain without a PSL dependency."""
        parts = host.split(".")
        if len(parts) < 2:
            return None
        last2 = ".".join(parts[-2:])
        if last2 in cls._MULTI_SUFFIXES:
            # need one more label; if there isn't one, host IS a bare suffix
            return ".".join(parts[-3:]) if len(parts) >= 3 else None
        return last2

    @classmethod
    def allow_for_target(cls, target: str) -> list[str]:
        """Derive allow patterns from a target host/URL so no config is needed.

        A hostname yields itself plus its subdomains, and (when it resolves to a
        real registrable domain, not a public suffix) that domain and its
        subdomains too — so subdomain enumeration during recon stays in scope.
        An IP yields just that IP. Third-party hosts the agent discovers are
        still refused.
        """
        host = urlparse(target if "//" in target else "//" + target).hostname or target
        host = host.strip().lower().rstrip(".")
        try:
            ipaddress.ip_address(host)
            return [host]
        except ValueError:
            pass
        patterns = {host, f"*.{host}"}
        reg = cls._registrable(host)
        if reg and reg != host:
            patterns.add(reg)
            patterns.add(f"*.{reg}")
        return sorted(patterns)

    def _match(self, host: str, pattern: str) -> bool:
        # CIDR match
        if "/" in pattern:
            try:
                net = ipaddress.ip_network(pattern, strict=False)
                return ipaddress.ip_address(host) in net
            except ValueError:
                return False
        # glob/exact hostname match (case-insensitive)
        return fnmatch.fnmatch(host.lower(), pattern.lower())

    def host_allowed(self, host: str) -> bool:
        if any(self._match(host, p) for p in self.deny):
            return False
        # target scope, or a permitted read-only recon/OSINT service
        return (any(self._match(host, p) for p in self.allow)
                or any(self._match(host, p) for p in self.recon))

    def hosts_in(self, text: str) -> list[str]:
        out: list[str] = []
        spans: list[tuple[int, int]] = []
        # 1) Full URLs -> hostname via urlparse (path/query can't leak in).
        for m in _URL_RE.finditer(text):
            spans.append((m.start(), m.end()))
            h = urlparse(m.group(0)).hostname
            if h:
                out.append(h)
        # 2) Bare host-like tokens OUTSIDE any URL (e.g. `nmap app.example.com`),
        #    skipping filenames mistaken for hosts (robots.txt, index.php, ...).
        for m in _HOST_RE.finditer(text):
            if any(s <= m.start() < e for s, e in spans):
                continue
            host = m.group(1)
            if host.rsplit(".", 1)[-1].lower() in _FILE_EXTS:
                continue
            out.append(host)
        return out

    def check_command(self, cmd: str) -> tuple[bool, str]:
        """Return (ok, reason). Rejects if any extracted host is out of scope."""
        hosts = self.hosts_in(cmd)
        # No host mentioned -> local-only command (grep, cat, etc.), allow.
        if not hosts:
            return True, ""
        for h in hosts:
            if not self.host_allowed(h):
                return False, f"host '{h}' is out of scope (blocked by scope guard)"
        return True, ""

    def check_url(self, url: str) -> tuple[bool, str]:
        host = urlparse(url if "//" in url else "//" + url).hostname or ""
        if host and not self.host_allowed(host):
            return False, f"host '{host}' is out of scope (blocked by scope guard)"
        return True, ""

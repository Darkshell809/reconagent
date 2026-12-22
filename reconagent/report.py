"""Render a run to Markdown, JSON and a self-contained HTML report.

The HTML report includes a findings table (by severity) and an aquatone-style
screenshot gallery built from screenshots.json. It lives in the run dir next to
the screenshots/ folder, so it opens correctly over file:// or via the
dashboard server.
"""
from __future__ import annotations

import html
import json
import time
from pathlib import Path

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_COLOR = {
    "critical": "#7f1d1d", "high": "#b91c1c", "medium": "#c2410c",
    "low": "#a16207", "info": "#334155",
}


def _sorted_findings(state) -> list[dict]:
    return sorted(
        state.findings, key=lambda f: SEV_ORDER.get(f.get("severity", "info"), 5)
    )


def _load_screens(state) -> list[dict]:
    p = state.dir / "screenshots.json"
    if p.exists():
        try:
            return json.loads(p.read_text())
        except json.JSONDecodeError:
            return []
    return []


# ---------------------------------------------------------------- markdown ----
def write_report(state) -> Path:
    findings = _sorted_findings(state)
    lines = [
        f"# Security Assessment Report — {state.name}",
        "",
        f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "## Summary",
        "",
        f"Total findings: **{len(findings)}**",
        "",
    ]
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    for sev in ["critical", "high", "medium", "low", "info"]:
        if counts.get(sev):
            lines.append(f"- {sev.capitalize()}: {counts[sev]}")

    screens = _load_screens(state)
    if screens:
        lines += ["", f"Hosts captured in visual recon: **{len(screens)}**"]

    lines += ["", "## Findings", ""]
    if not findings:
        lines.append("_No findings recorded._")
    for i, f in enumerate(findings, 1):
        lines += [
            f"### {i}. {f['title']}  `[{f['severity'].upper()}]`",
            "",
            f"**Target:** {f['target']}",
            "",
            f["description"],
            "",
            "**Reproduction**",
            "",
            "```",
            f.get("reproduction", "").strip(),
            "```",
            "",
            "**Remediation**",
            "",
            f.get("remediation", "_Not provided._"),
            "",
            "---",
            "",
        ]
    out = state.dir / "report.md"
    out.write_text("\n".join(lines))
    return out


# -------------------------------------------------------------------- json ----
def write_json(state) -> Path:
    data = {
        "run": state.name,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "findings": _sorted_findings(state),
        "visual_recon": _load_screens(state),
    }
    out = state.dir / "report.json"
    out.write_text(json.dumps(data, indent=2))
    return out


# -------------------------------------------------------------------- html ----
def _finding_card(i: int, f: dict) -> str:
    sev = f.get("severity", "info")
    color = SEV_COLOR.get(sev, "#334155")
    return f"""
    <div class="card">
      <div class="card-head">
        <span class="sev" style="background:{color}">{html.escape(sev.upper())}</span>
        <h3>{i}. {html.escape(f.get('title',''))}</h3>
      </div>
      <div class="target">{html.escape(f.get('target',''))}</div>
      <p>{html.escape(f.get('description',''))}</p>
      <h4>Reproduction</h4>
      <pre>{html.escape((f.get('reproduction') or '').strip())}</pre>
      <h4>Remediation</h4>
      <p>{html.escape(f.get('remediation') or 'Not provided.')}</p>
    </div>"""


def _gallery(screens: list[dict]) -> str:
    if not screens:
        return ""
    tiles = []
    for s in screens:
        st = s.get("http_status") or s.get("status", "")
        f = s.get("file")
        img = (f'<img loading="lazy" src="{html.escape(f)}" alt="screenshot">'
               if f and s.get("status") == "ok"
               else '<div class="noimg">no capture</div>')
        tiles.append(f"""
        <div class="tile">
          <a href="{html.escape(f or '#')}" target="_blank">{img}</a>
          <div class="meta">
            <span class="code">{html.escape(str(st))}</span>
            <a href="{html.escape(s.get('url',''))}" target="_blank">{html.escape(s.get('url',''))}</a>
            <div class="title">{html.escape((s.get('title') or '')[:80])}</div>
          </div>
        </div>""")
    return (
        '<h2>Visual Recon</h2><div class="gallery">' + "".join(tiles) + "</div>"
    )


def write_html(state) -> Path:
    findings = _sorted_findings(state)
    screens = _load_screens(state)
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    chips = "".join(
        f'<span class="chip" style="background:{SEV_COLOR[s]}">{s}: {counts[s]}</span>'
        for s in ["critical", "high", "medium", "low", "info"] if counts.get(s)
    ) or '<span class="chip" style="background:#334155">no findings</span>'

    cards = "".join(_finding_card(i, f) for i, f in enumerate(findings, 1)) \
        or "<p><em>No findings recorded.</em></p>"

    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>reconagent — {html.escape(state.name)}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font: 15px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
         margin:0; background:#0b0f17; color:#e5e7eb; }}
  header {{ padding:28px 32px; border-bottom:1px solid #1f2937; background:#0d1220; }}
  header h1 {{ margin:0 0 6px; font-size:20px; }}
  header .sub {{ color:#9ca3af; font-size:13px; }}
  .chips {{ margin-top:14px; display:flex; gap:8px; flex-wrap:wrap; }}
  .chip {{ padding:3px 10px; border-radius:999px; font-size:12px; color:#fff; text-transform:uppercase; letter-spacing:.03em; }}
  main {{ max-width:1100px; margin:0 auto; padding:28px 32px; }}
  h2 {{ font-size:16px; margin:28px 0 12px; color:#f3f4f6; }}
  .card {{ background:#111827; border:1px solid #1f2937; border-radius:12px; padding:18px 20px; margin:14px 0; }}
  .card-head {{ display:flex; align-items:center; gap:10px; }}
  .card-head h3 {{ margin:0; font-size:15px; }}
  .sev {{ font-size:11px; color:#fff; padding:2px 8px; border-radius:6px; letter-spacing:.04em; }}
  .target {{ color:#93c5fd; font-size:13px; margin:6px 0 10px; font-family:ui-monospace,monospace; }}
  h4 {{ font-size:12px; text-transform:uppercase; letter-spacing:.05em; color:#9ca3af; margin:14px 0 6px; }}
  pre {{ background:#0b0f17; border:1px solid #1f2937; border-radius:8px; padding:12px; overflow:auto; font:12px/1.5 ui-monospace,monospace; }}
  .gallery {{ display:grid; grid-template-columns:repeat(auto-fill,minmax(240px,1fr)); gap:14px; }}
  .tile {{ background:#111827; border:1px solid #1f2937; border-radius:10px; overflow:hidden; }}
  .tile img {{ width:100%; height:150px; object-fit:cover; object-position:top; display:block; background:#000; }}
  .tile .noimg {{ height:150px; display:grid; place-items:center; color:#6b7280; font-size:12px; }}
  .tile .meta {{ padding:8px 10px; font-size:12px; }}
  .tile .meta a {{ color:#93c5fd; text-decoration:none; word-break:break-all; }}
  .tile .title {{ color:#9ca3af; margin-top:4px; }}
  .code {{ display:inline-block; background:#1f2937; border-radius:5px; padding:1px 6px; margin-right:6px; font-family:ui-monospace,monospace; }}
  footer {{ color:#6b7280; font-size:12px; padding:20px 32px; border-top:1px solid #1f2937; }}
</style></head>
<body>
<header>
  <h1>Security Assessment — {html.escape(state.name)}</h1>
  <div class="sub">Generated {time.strftime('%Y-%m-%d %H:%M:%S')} · {len(findings)} findings · {len(screens)} hosts captured</div>
  <div class="chips">{chips}</div>
</header>
<main>
  <h2>Findings</h2>
  {cards}
  {_gallery(screens)}
</main>
<footer>Generated by reconagent. Authorized testing only.</footer>
</body></html>"""
    out = state.dir / "report.html"
    out.write_text(doc)
    return out


def write_all(state) -> dict[str, Path]:
    return {
        "md": write_report(state),
        "json": write_json(state),
        "html": write_html(state),
    }

"""Live dashboard, `strix view`-style, with zero extra dependencies.

A stdlib HTTP server roots at the runs directory and serves a self-refreshing
dashboard.html that polls the run's live files:
    events.jsonl      — every agent tool call (the activity feed)
    findings.json     — confirmed findings
    screenshots.json  — visual-recon gallery

Usage:
    reconagent view [run-name]          # open the latest (or named) run
    reconagent ... --dashboard          # auto-serve while a scan runs

Because it only reads files the run writes as it goes, it works live during a
scan and afterwards for review.
"""
from __future__ import annotations

import http.server
import socketserver
import threading
from functools import partial
from pathlib import Path

DASHBOARD_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>reconagent · live</title>
<style>
  :root{color-scheme:dark}
  body{font:14px/1.5 ui-sans-serif,system-ui,Segoe UI,Roboto,sans-serif;margin:0;background:#0b0f17;color:#e5e7eb}
  header{padding:16px 24px;border-bottom:1px solid #1f2937;background:#0d1220;display:flex;align-items:center;gap:14px;position:sticky;top:0}
  header h1{font-size:16px;margin:0}
  .dot{width:9px;height:9px;border-radius:50%;background:#22c55e;box-shadow:0 0 0 0 #22c55e;animation:p 1.6s infinite}
  @keyframes p{0%{box-shadow:0 0 0 0 rgba(34,197,94,.5)}70%{box-shadow:0 0 0 8px rgba(34,197,94,0)}100%{box-shadow:0 0 0 0 rgba(34,197,94,0)}}
  .meta{color:#9ca3af;font-size:12px;margin-left:auto}
  main{display:grid;grid-template-columns:1fr 1fr;gap:16px;padding:16px 24px;max-width:1400px;margin:0 auto}
  .panel{background:#111827;border:1px solid #1f2937;border-radius:12px;overflow:hidden}
  .panel h2{font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:#9ca3af;margin:0;padding:12px 16px;border-bottom:1px solid #1f2937}
  .feed{max-height:460px;overflow:auto;font:12px/1.5 ui-monospace,monospace}
  .row{padding:7px 16px;border-bottom:1px solid #161e2e;display:flex;gap:8px}
  .row:hover{background:#0d1626}
  .agent{color:#93c5fd;flex:0 0 108px}
  .tool{color:#fbbf24;flex:0 0 96px}
  .res{color:#9ca3af;flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .refused{color:#f87171}
  .finding{padding:10px 16px;border-bottom:1px solid #161e2e}
  .finding .t{font-weight:600}
  .sev{font-size:10px;color:#fff;padding:1px 7px;border-radius:5px;margin-right:8px;text-transform:uppercase}
  .full{grid-column:1/3}
  .gallery{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:12px;padding:16px}
  .tile{background:#0d1626;border:1px solid #1f2937;border-radius:8px;overflow:hidden}
  .tile img{width:100%;height:130px;object-fit:cover;object-position:top;display:block;background:#000}
  .tile .m{padding:6px 8px;font-size:11px}
  .tile .m a{color:#93c5fd;text-decoration:none;word-break:break-all}
  .code{background:#1f2937;border-radius:4px;padding:0 5px;margin-right:5px;font-family:ui-monospace,monospace}
  .empty{color:#6b7280;padding:16px;font-size:12px}
</style></head>
<body>
<header>
  <span class="dot" id="dot"></span>
  <h1>reconagent · <span id="run"></span></h1>
  <span class="meta" id="counts"></span>
</header>
<main>
  <div class="panel"><h2>Activity</h2><div class="feed" id="feed"><div class="empty">waiting…</div></div></div>
  <div class="panel"><h2>Findings</h2><div class="feed" id="findings"><div class="empty">none yet</div></div></div>
  <div class="panel full"><h2>Visual recon</h2><div class="gallery" id="gallery"><div class="empty">none yet</div></div></div>
</main>
<script>
const SEV={critical:'#7f1d1d',high:'#b91c1c',medium:'#c2410c',low:'#a16207',info:'#334155'};
const esc=s=>(s||'').replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
document.getElementById('run').textContent=location.pathname.split('/').filter(Boolean).pop()||'run';

async function txt(f){try{const r=await fetch(f+'?t='+Date.now());if(!r.ok)return null;return await r.text()}catch(e){return null}}
async function jsn(f){const t=await txt(f);if(!t)return null;try{return JSON.parse(t)}catch(e){return null}}

async function tick(){
  // activity feed
  const ev=await txt('events.jsonl');
  if(ev){
    const rows=ev.trim().split('\n').map(l=>{try{return JSON.parse(l)}catch(e){return null}}).filter(Boolean)
      .filter(r=>r.kind==='tool_call');
    const feed=document.getElementById('feed');
    feed.innerHTML=rows.slice(-200).reverse().map(r=>{
      const refused=(r.result_preview||'').startsWith('REFUSED');
      return `<div class="row"><span class="agent">${esc(r.agent)}</span>`+
        `<span class="tool">${esc(r.tool)}</span>`+
        `<span class="res ${refused?'refused':''}">${esc((r.result_preview||'').slice(0,160))}</span></div>`;
    }).join('')||'<div class="empty">waiting…</div>';
    document.getElementById('counts').textContent=rows.length+' actions';
  }
  // findings
  const fs=await jsn('findings.json');
  const fd=document.getElementById('findings');
  if(fs&&fs.length){
    fd.innerHTML=fs.map(f=>`<div class="finding"><span class="sev" style="background:${SEV[f.severity]||'#334155'}">${esc(f.severity)}</span>`+
      `<span class="t">${esc(f.title)}</span><div style="color:#93c5fd;font-family:ui-monospace,monospace;font-size:11px">${esc(f.target)}</div></div>`).join('');
  }
  // gallery
  const sc=await jsn('screenshots.json');
  const g=document.getElementById('gallery');
  if(sc&&sc.length){
    g.innerHTML=sc.map(s=>{
      const img=s.status==='ok'&&s.file?`<img loading="lazy" src="${esc(s.file)}">`:`<div style="height:130px;display:grid;place-items:center;color:#6b7280;font-size:11px">no capture</div>`;
      return `<div class="tile">${img}<div class="m"><span class="code">${esc(String(s.http_status||s.status||''))}</span>`+
        `<a href="${esc(s.url)}" target="_blank">${esc(s.url)}</a></div></div>`;
    }).join('');
  }
}
tick();setInterval(tick,2000);
</script>
</body></html>"""


def write_dashboard(run_dir: Path) -> Path:
    out = run_dir / "dashboard.html"
    out.write_text(DASHBOARD_HTML)
    return out


def latest_run(runs_dir: Path) -> Path | None:
    runs = [p for p in runs_dir.iterdir() if p.is_dir()] if runs_dir.exists() else []
    return max(runs, key=lambda p: p.stat().st_mtime) if runs else None


def serve(runs_dir: str, run_name: str | None = None,
          port: int = 8787, background: bool = False):
    """Serve the dashboard. Returns the server if background=True."""
    root = Path(runs_dir).resolve()
    run = (root / run_name) if run_name else latest_run(root)
    if run is None:
        raise SystemExit(f"No runs found under {root}")
    write_dashboard(run)
    url = f"http://127.0.0.1:{port}/{run.name}/dashboard.html"

    handler = partial(http.server.SimpleHTTPRequestHandler, directory=str(root))

    class Quiet(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    httpd = Quiet(("127.0.0.1", port), handler)
    if background:
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        return httpd, url
    print(f"Dashboard: {url}  (Ctrl-C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        httpd.shutdown()
    return httpd, url

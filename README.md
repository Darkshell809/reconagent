# reconagent

![tests](https://github.com/Darkshell809/reconagent/actions/workflows/tests.yml/badge.svg)
![license](https://img.shields.io/badge/license-MIT-blue)
![python](https://img.shields.io/badge/python-3.10%2B-blue)

A minimal, hackable autonomous pentesting agent in the spirit of Strix/Artex:
an LLM tool-calling loop driving a security toolbelt inside a disposable
Docker sandbox, with a multi-phase coordinator, run persistence, and
Markdown reporting.

It is deliberately small (~700 lines) so you can read all of it and bend it
to your workflow, rather than a framework you have to fight.

## How it works

```
                 ┌─ recon agent (maps attack surface)
CLI ─> Coordinator┤                     │ notes handed forward
                 └─ assessment fan-out (parallel, threaded):
                        injection · access-control · misconfig · [custom]

each Agent ──> Toolbox ──> Sandbox (Docker, one per parallel agent)
                  │           ├─ shell: nmap httpx nuclei subfinder ffuf sqlmap curl
                  │           ├─ browser: headless Chromium (Playwright)
                  │           └─ visual_recon: screenshot many hosts (aquatone-style)
                  └─ scope guard (allow/deny, enforced in tool layer)

all agents ──> RunState (thread-safe) ──> events.jsonl · findings.json · screenshots/
                                          report.{md,json,html} · live dashboard
```

1. **Agent loop** — the model gets the objective + tool schemas, emits a tool
   call, the toolbox executes it in the sandbox, the result is fed back. Repeat
   until the model calls `finish()` or the step budget runs out.
2. **Tools** — `run_shell` (full toolbelt below), `http_request`,
   `browser_action` (headless Chromium for JS-heavy apps, forms, SPAs),
   `record_finding`, `finish`. All target-touching tools are scope-checked.
3. **Sandbox** — every shell command and browser action runs via `docker exec`
   in a throwaway container (`--cap-drop=ALL`, `no-new-privileges`). Nothing
   touches your host. The image ships nmap, httpx, nuclei, subfinder, ffuf,
   sqlmap, curl/dig, and Playwright+Chromium.
4. **Scope guard** — `reconagent/scope.py` extracts hosts/IPs from each command
   and URL and refuses anything not in `scope.allow` (and anything in
   `scope.deny`). Enforced in the tool layer, independent of the model.
5. **Coordinator** — phase 1 runs one recon agent; phase 2 fans out specialized
   assessment agents (injection / access-control / misconfig / optional custom)
   that run **concurrently**, each in its own sandbox, all sharing one
   thread-safe run. Set `agent.parallel: false` to run them sequentially.
6. **Reporting** — validated findings (recorded only with a PoC) render to
   `runs/<name>/report.md`.

## Setup

```bash
pip install -r requirements.txt

# Build the sandbox image (add your own tools in sandbox/Dockerfile)
docker build -t reconagent-sandbox:latest sandbox/

# Model credentials (LiteLLM reads provider env vars)
export ANTHROPIC_API_KEY=...      # or OPENAI_API_KEY, etc.
```

No config file is required. Defaults are baked in (`reconagent/defaults.py`),
and **scope is auto-derived from the target**, so you just point it at a site.

## Usage

```bash
# Web app assessment — scope auto-set to app.example.com + its subdomains
python -m reconagent -t https://app.example.com

# Network host, focused
python -m reconagent -t 10.0.0.5 -i "focus on authentication and access control"

# Swap models without touching anything
python -m reconagent -t app.example.com -m openai/gpt-5

# Widen scope to extra hosts/CIDRs for one run (repeatable)
python -m reconagent -t app.example.com --scope api.partner.com --scope 10.0.0.0/24

# Pin everything via a file when you want to (overrides defaults + auto-scope)
python -m reconagent -t app.example.com -c config.yaml
```

### Scope, without a config file

Given `-t https://app.example.com`, the scope guard allows `app.example.com`,
`*.app.example.com`, the registrable `example.com` and `*.example.com` (so
subdomain enumeration stays in scope), and **refuses every other host** the
agent discovers. Multi-part TLDs like `shop.acme.co.uk` resolve correctly to
`acme.co.uk` (not `*.co.uk`). A bare IP scopes to just that IP. `*.gov`/`*.mil`
are denied by default. Each run prints its effective scope before starting.

Reach for `config.yaml` (copy `config.example.yaml`) only when you want a fixed
allowlist across runs, non-default sandbox limits, or committed settings.

Output lands in `runs/<run-name>/`:
- `events.jsonl` — every tool call and result (replayable timeline)
- `findings.json` — structured findings
- `screenshots/` + `screenshots.json` — visual-recon gallery
- `report.md` / `report.json` / `report.html` — reports in three formats
- `dashboard.html` — the live view

## Visual recon (aquatone-style)

For multi-host work (after subdomain/host enumeration), the recon agent calls
the `visual_recon` tool with the live hosts: it loads each in headless Chromium,
captures a screenshot plus title / HTTP status / server header, and writes them
to `screenshots/` with a `screenshots.json` manifest. Every URL is scope-checked
first. The gallery shows up in both the HTML report and the live dashboard, so
you can eyeball a large attack surface fast (login panels, default pages, error
screens, admin UIs). You can also prompt it directly:

```bash
python -m reconagent -t example.com -i "enumerate subdomains, then visual_recon all live hosts"
```

## Live dashboard

`strix view`-style, zero extra dependencies (stdlib HTTP server):

```bash
# Serve the live dashboard while a scan runs
python -m reconagent -t https://app.example.com --dashboard
#   -> Live dashboard: http://127.0.0.1:8787/<run>/dashboard.html

# Open a past run's dashboard any time
python -m reconagent view                 # latest run
python -m reconagent view run-20261222-...  --port 9000
```

It auto-refreshes every 2s and shows the agent activity feed (scope-refused
calls in red), confirmed findings by severity, and the screenshot gallery.

## Authenticated testing

Log in once and run the whole engagement as a logged-in user — the real value
for finding authenticated IDOR, privilege escalation, and post-login attack
surface. Point it at the login page and give credentials:

```bash
reconagent -t https://app.example.com \
  --login-url https://app.example.com/login \
  --username you@example.com --password 'secret'
```

Keep the password out of shell history with env vars instead:

```bash
export RECON_USERNAME=you@example.com
export RECON_PASSWORD='secret'
reconagent -t https://app.example.com --login-url https://app.example.com/login
```

How it works: a headless-Chromium `login` runs first, auto-detecting the
username/password fields (override with `--user-field` / `--pass-field` /
`--submit` CSS selectors if needed). The resulting session (cookies +
localStorage) is saved and shared into every agent's sandbox, so all browser
actions are authenticated and `http_request` / `curl` to **in-scope target
hosts** are sent with the session cookie automatically. The cookie is never
sent to third-party recon services (crt.sh, archives, DoH). Credentials and the
session are kept out of the report and events log.

## Reports

Every run writes three formats to the run dir:
- `report.md` — quick read / paste into notes
- `report.json` — machine-readable (feed into your own pipeline)
- `report.html` — self-contained, client-ready: findings by severity + gallery

## Extending it

- **Add a tool**: append a schema to `TOOL_SCHEMAS` and a handler to
  `Toolbox.dispatch` in `reconagent/tools/__init__.py`. Keep the scope check.
- **Add tooling to the sandbox**: edit `sandbox/Dockerfile` (nuclei, ffuf,
  sqlmap, a browser via Playwright, etc.) and rebuild.
- **Add/adjust assessment roles**: edit `ASSESS_ROLES` in
  `reconagent/core/coordinator.py` — each key becomes a parallel agent.
- **Tune parallelism**: `agent.parallel` and `agent.max_parallel` (assessment
  agents), and `agent.screenshot_workers` (concurrent screenshots in
  `visual_recon`). Each parallel agent gets its own sandbox, so mind your API
  rate limits and the target's load.
- **Pin tool versions**: the sandbox tools are pinned via build args in
  `sandbox/Dockerfile` (`HTTPX_VERSION`, `NUCLEI_VERSION`, …). Override at build
  time, e.g. `docker build --build-arg NUCLEI_VERSION=v3.11.0 -t reconagent-sandbox:latest sandbox/`.
- **Resume/replay**: read `events.jsonl` back to reconstruct a run.

## Tests

```bash
python -m unittest discover -s tests -v
```

The suite stubs Docker and the LLM, so it runs anywhere (only `pyyaml` needed)
and covers scope enforcement, auto-scoping, config merge, the agent loop, the
parallel coordinator, visual recon, and report/dashboard generation. CI runs it
on every push.

## Install

```bash
pip install -e .        # gives you a `reconagent` command (editable: git pull picks up changes)
# then: reconagent -t https://app.example.com --dashboard
```

## Troubleshooting

Common first-run snags (mostly environment, not the tool):

- **`Cannot connect to the Docker daemon`** — Docker isn't running. Start Docker
  Desktop (`open -a Docker` on macOS) or `colima start`, confirm with
  `docker info`, then rebuild/run.
- **`externally-managed-environment` on `pip install`** — install into a venv:
  `python3 -m venv .venv && source .venv/bin/activate && pip install -e .`
- **`Missing Anthropic API Key` / `no API key env var set`** — export the key in
  the *same* terminal tab you run from (exports don't cross tabs):
  `export ANTHROPIC_API_KEY=sk-ant-...`. Verify with `echo ${#ANTHROPIC_API_KEY}`
  (should be ~100+, not 0). For OpenAI use `OPENAI_API_KEY` and `-m openai/gpt-5`.
- **`credit balance is too low` / billing error** — API credits are separate
  from a Claude.ai subscription. Add a few dollars at
  console.anthropic.com → Billing.
- **`model: ... was not found` / `was retired`** — models get deprecated. Pass a
  current one with `-m anthropic/claude-sonnet-5-6` (or edit `llm.model`).
- **`does not support temperature=...`** — handled: `litellm.drop_params` drops
  params a model rejects. If you see it on an old checkout, `git pull`.
- **No API billing?** Run a local model free via Ollama:
  `ollama pull llama3.1` then `reconagent -t ... -m ollama/llama3.1`.

## Safety / authorization

This tool acts against live targets. Only run it against systems you are
explicitly authorized to test. The scope guard and sandbox isolation are
defense-in-depth, not a substitute for a signed scope. Lock the sandbox
network down (`network: none` or an egress allowlist) for anything sensitive.

## Why not just fork Strix?

If you want the capability now, forking Strix (Apache 2.0) and adding your own
skills is less work. This exists when you want to own and understand the agent
logic end to end, or need behavior Strix doesn't give you.

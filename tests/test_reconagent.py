"""reconagent test suite — runnable without Docker or an API key.

External pieces (litellm, rich, the Docker sandbox) are stubbed, so these tests
exercise the real logic: scope enforcement, auto-scoping, config merge, the
agent tool-calling loop, the parallel coordinator, visual-recon manifesting,
and report/dashboard generation.

    python -m unittest discover -s tests -v
"""
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


# --- stub heavy/optional deps before importing the package ------------------
def _stub_rich():
    rich = types.ModuleType("rich")
    rc = types.ModuleType("rich.console")

    class Console:
        def print(self, *a, **k): pass
        def rule(self, *a, **k): pass

    rc.Console = Console
    sys.modules.setdefault("rich", rich)
    sys.modules.setdefault("rich.console", rc)


def _stub_litellm(script):
    """script: list of (tool_name, args_dict) the fake model emits, cycling.

    Reuses the SAME litellm module object across calls and just swaps the
    completion function + resets the counter, so a reference already bound by
    agent.py (import litellm) picks up the new script.
    """
    litellm = sys.modules.get("litellm") or types.ModuleType("litellm")
    state = {"calls": 0}

    class _TC:
        def __init__(self, name, args, cid):
            self.id = cid
            self.function = types.SimpleNamespace(name=name, arguments=json.dumps(args))

    class _Msg:
        def __init__(self, tool_calls=None, content=None):
            self.tool_calls = tool_calls
            self.content = content
        def model_dump(self):
            return {"role": "assistant", "content": self.content or ""}

    def completion(**kw):
        i = state["calls"]
        state["calls"] += 1
        name, args = script[i % len(script)]
        tc = [_TC(name, args, f"c{i}")]
        return types.SimpleNamespace(
            choices=[types.SimpleNamespace(message=_Msg(tool_calls=tc))]
        )

    litellm.completion = completion
    sys.modules["litellm"] = litellm
    return state


_stub_rich()


class TestScope(unittest.TestCase):
    def setUp(self):
        from reconagent.scope import Scope
        from reconagent.defaults import build_config
        cfg = build_config(None)
        cfg["scope"]["allow"] = Scope.allow_for_target("https://app.example.com")
        self.s = Scope.from_config(cfg)

    def test_in_scope_host(self):
        self.assertTrue(self.s.check_command("nmap app.example.com")[0])

    def test_sibling_subdomain_allowed(self):
        self.assertTrue(self.s.check_command("curl https://api.example.com")[0])

    def test_third_party_refused(self):
        ok, reason = self.s.check_command("curl https://evil-tracker.com/x")
        self.assertFalse(ok)
        self.assertIn("out of scope", reason)

    def test_local_command_allowed(self):
        self.assertTrue(self.s.check_command("cat /etc/hosts")[0])

    def test_filename_not_treated_as_host(self):
        # a URL path with a filename must not be flagged as an out-of-scope host
        from reconagent.scope import Scope
        s = Scope(allow=["testphp.vulnweb.com"], deny=[])
        for cmd in [
            "curl -s http://testphp.vulnweb.com/robots.txt",
            "curl http://testphp.vulnweb.com/index.php?id=1",
            "ffuf -u http://testphp.vulnweb.com/sitemap.xml",
        ]:
            ok, reason = s.check_command(cmd)
            self.assertTrue(ok, f"wrongly refused: {cmd} ({reason})")

    def test_out_of_scope_host_still_refused_with_path(self):
        from reconagent.scope import Scope
        s = Scope(allow=["testphp.vulnweb.com"], deny=[])
        ok, _ = s.check_command("curl http://evil.com/robots.txt")
        self.assertFalse(ok)  # evil.com still caught; only robots.txt is ignored

    def test_recon_service_allowed(self):
        # passive-recon services (crt.sh etc.) may be queried though not target
        from reconagent.scope import Scope
        from reconagent.defaults import build_config
        cfg = build_config(None)
        cfg["scope"]["allow"] = ["testphp.vulnweb.com"]
        s = Scope.from_config(cfg)
        self.assertTrue(s.check_command(
            "curl 'https://crt.sh/?q=%25.vulnweb.com'")[0])
        self.assertTrue(s.check_url("https://web.archive.org/x")[0])
        # a random third-party host is still refused
        self.assertFalse(s.check_command("curl https://evil-c2.com/x")[0])

    def test_recon_disabled_when_empty(self):
        from reconagent.scope import Scope
        s = Scope(allow=["testphp.vulnweb.com"], deny=[], recon=[])
        self.assertFalse(s.check_url("https://crt.sh/?q=x")[0])

    def test_deny_wins(self):
        from reconagent.scope import Scope
        from reconagent.defaults import build_config
        cfg = build_config(None)
        cfg["scope"]["allow"] = Scope.allow_for_target("secret.army.mil")
        s = Scope.from_config(cfg)
        self.assertFalse(s.check_url("https://secret.army.mil")[0])


class TestAutoScope(unittest.TestCase):
    def test_simple(self):
        from reconagent.scope import Scope
        self.assertEqual(
            Scope.allow_for_target("https://app.example.com"),
            ["*.app.example.com", "*.example.com", "app.example.com", "example.com"],
        )

    def test_ip(self):
        from reconagent.scope import Scope
        self.assertEqual(Scope.allow_for_target("10.0.0.5"), ["10.0.0.5"])

    def test_multipart_tld_no_leak(self):
        from reconagent.scope import Scope
        pats = Scope.allow_for_target("shop.acme.co.uk")
        self.assertNotIn("*.co.uk", pats)
        self.assertIn("acme.co.uk", pats)


class TestConfig(unittest.TestCase):
    def test_defaults_no_file(self):
        from reconagent.defaults import build_config
        cfg = build_config(None)
        self.assertIn("anthropic", cfg["llm"]["model"])
        self.assertTrue(cfg["agent"]["parallel"])
        self.assertEqual(cfg["scope"]["deny"], ["*.gov", "*.mil"])

    def test_file_overrides_defaults(self):
        from reconagent.defaults import build_config
        cfg = build_config({"llm": {"model": "openai/gpt-5"}})
        self.assertEqual(cfg["llm"]["model"], "openai/gpt-5")
        # untouched defaults survive the deep-merge
        self.assertEqual(cfg["agent"]["max_steps"], 40)


class FakeSandbox:
    """Stand-in for the Docker sandbox."""
    def __init__(self, cfg=None): self.calls = []
    def start(self): pass
    def stop(self): pass
    def exec(self, cmd, timeout=120):
        self.calls.append(cmd)
        if "browser_driver" in cmd:
            return json.dumps({"status": "ok", "title": "Home", "http_status": 200,
                               "server": "nginx"})
        return "OUT: " + cmd
    def copy_out(self, src, dest): return True
    def __enter__(self): return self
    def __exit__(self, *a): pass


class TestAgentLoop(unittest.TestCase):
    def test_runs_tool_then_finishes(self):
        _stub_litellm([
            ("run_shell", {"cmd": "echo scanning app.example.com"}),
            ("finish", {"summary": "done"}),
        ])
        from reconagent.defaults import build_config
        from reconagent.scope import Scope
        from reconagent.core.state import RunState
        from reconagent.core.agent import Agent
        cfg = build_config(None)
        cfg["scope"]["allow"] = ["*.example.com", "example.com"]
        with tempfile.TemporaryDirectory() as d:
            st = RunState(d)
            a = Agent(cfg, FakeSandbox(cfg), Scope.from_config(cfg), st, label="t")
            summary = a.run("test app.example.com")
            st.close()
            self.assertEqual(summary, "done")

    def test_scope_refusal_in_loop(self):
        _stub_litellm([
            ("run_shell", {"cmd": "curl https://evil.com"}),
            ("finish", {"summary": "done"}),
        ])
        from reconagent.defaults import build_config
        from reconagent.scope import Scope
        from reconagent.core.state import RunState
        from reconagent.core.agent import Agent
        cfg = build_config(None)
        cfg["scope"]["allow"] = ["*.example.com", "example.com"]
        with tempfile.TemporaryDirectory() as d:
            st = RunState(d)
            a = Agent(cfg, FakeSandbox(cfg), Scope.from_config(cfg), st, label="t")
            a.run("test")
            events = (Path(st.dir) / "events.jsonl").read_text()
            st.close()
            self.assertIn("REFUSED", events)


class TestVisualRecon(unittest.TestCase):
    def test_manifest_and_scope(self):
        from reconagent.defaults import build_config
        from reconagent.scope import Scope
        from reconagent.core.state import RunState
        from reconagent.tools import Toolbox
        cfg = build_config(None)
        cfg["scope"]["allow"] = ["*.example.com", "example.com"]
        with tempfile.TemporaryDirectory() as d:
            st = RunState(d)
            tb = Toolbox(FakeSandbox(cfg), Scope.from_config(cfg), st)
            out = tb.visual_recon(["https://app.example.com", "https://evil.com"])
            manifest = json.loads((Path(st.dir) / "screenshots.json").read_text())
            st.close()
            self.assertEqual(len(manifest), 2)
            self.assertEqual(manifest[0]["http_status"], 200)
            self.assertEqual(manifest[1]["status"], "refused")  # out of scope
            self.assertIn("captured", out)

    def test_parallel_preserves_order(self):
        from reconagent.defaults import build_config
        from reconagent.scope import Scope
        from reconagent.core.state import RunState
        from reconagent.tools import Toolbox
        cfg = build_config(None)
        cfg["scope"]["allow"] = ["*.example.com", "example.com"]
        hosts = [f"https://h{n}.example.com" for n in range(12)]
        with tempfile.TemporaryDirectory() as d:
            st = RunState(d)
            tb = Toolbox(FakeSandbox(cfg), Scope.from_config(cfg), st,
                         screenshot_workers=6)
            tb.visual_recon(hosts)
            manifest = json.loads((Path(st.dir) / "screenshots.json").read_text())
            st.close()
            # order preserved despite concurrency
            self.assertEqual([m["url"] for m in manifest], hosts)
            self.assertTrue(all(m["file"] == f"screenshots/{i:03d}-h{i}.example.com.png"
                                for i, m in enumerate(manifest)))


class TestCoordinator(unittest.TestCase):
    def test_parallel_runs_all_phases(self):
        # every agent: one shell call then finish
        _stub_litellm([
            ("run_shell", {"cmd": "echo app.example.com"}),
            ("finish", {"summary": "phase done"}),
        ])
        from reconagent.defaults import build_config
        from reconagent.scope import Scope
        from reconagent.core.state import RunState
        import reconagent.core.coordinator as coord
        coord.Sandbox = FakeSandbox  # no Docker
        cfg = build_config(None)
        cfg["scope"]["allow"] = ["*.example.com", "example.com"]
        with tempfile.TemporaryDirectory() as d:
            st = RunState(d)
            c = coord.Coordinator(cfg, Scope.from_config(cfg), st,
                                  recon_sandbox=FakeSandbox(cfg))
            c.run("app.example.com")
            phases = sorted(
                json.loads(l)["phase"]
                for l in (Path(st.dir) / "events.jsonl").read_text().splitlines()
                if json.loads(l).get("kind") == "phase_done"
            )
            st.close()
            self.assertEqual(phases,
                             ["access-control", "injection", "misconfig", "recon"])


class TestReports(unittest.TestCase):
    def _state_with_data(self, d):
        from reconagent.core.state import RunState
        st = RunState(d)
        st.add_finding({"title": "SQLi", "severity": "critical",
                        "target": "api.example.com", "description": "x",
                        "reproduction": "y", "remediation": "z"})
        (Path(st.dir) / "screenshots.json").write_text(json.dumps(
            [{"url": "https://a.example.com", "file": "screenshots/0.png",
              "title": "A", "http_status": 200, "status": "ok"}]))
        return st

    def test_all_formats(self):
        from reconagent import report
        with tempfile.TemporaryDirectory() as d:
            st = self._state_with_data(d)
            paths = report.write_all(st)
            st.close()
            self.assertEqual(set(paths), {"md", "json", "html"})
            html = paths["html"].read_text()
            self.assertIn("SQLi", html)
            self.assertIn("Visual Recon", html)
            data = json.loads(paths["json"].read_text())
            self.assertEqual(len(data["findings"]), 1)
            self.assertEqual(len(data["visual_recon"]), 1)


class TestAuth(unittest.TestCase):
    def test_cookie_header_from_state(self):
        from reconagent import auth
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "auth_state.json"
            p.write_text(json.dumps({"cookies": [
                {"name": "session", "value": "abc"},
                {"name": "csrf", "value": "xyz"},
            ]}))
            self.assertEqual(auth.cookie_header_from_state(str(p)),
                             "session=abc; csrf=xyz")

    def test_login_command_shape(self):
        from reconagent import auth
        cmd = auth.login_command({"login_url": "https://app.example.com/login",
                                  "username": "u", "password": "p"})
        self.assertIn("browser_driver.py", cmd)
        self.assertIn("login", cmd)

    def test_login_url_scope_checked(self):
        from reconagent import auth
        from reconagent.scope import Scope
        ok, msg = auth.perform_login(
            FakeSandbox(), {"login_url": "https://evil.com/login",
                            "username": "u", "password": "p"},
            Scope(allow=["app.example.com"], deny=[]), Path("/tmp/x.json"))
        self.assertFalse(ok)
        self.assertIn("refused", msg)

    def test_cookie_injected_for_target_not_recon(self):
        from reconagent.scope import Scope
        from reconagent.core.state import RunState
        from reconagent.tools import Toolbox
        s = Scope(allow=["app.example.com"], deny=[], recon=["crt.sh"])
        with tempfile.TemporaryDirectory() as d:
            st = RunState(d)
            tb = Toolbox(FakeSandbox(), s, st, auth_cookie="session=abc")
            self.assertEqual(tb._auth_for("https://app.example.com/x"), "session=abc")
            self.assertEqual(tb._auth_for("https://crt.sh/?q=x"), "")  # not to recon
            # run_shell curl: cookie added for target, withheld from recon host
            self.assertIn("Cookie: session=abc",
                          tb._maybe_auth_curl("curl https://app.example.com/a"))
            self.assertNotIn("Cookie",
                             tb._maybe_auth_curl("curl https://crt.sh/?q=x"))
            st.close()


class TestDashboard(unittest.TestCase):
    def test_writes_html(self):
        from reconagent import dashboard
        from reconagent.core.state import RunState
        with tempfile.TemporaryDirectory() as d:
            st = RunState(d)
            p = dashboard.write_dashboard(Path(st.dir))
            st.close()
            self.assertTrue(p.exists())
            self.assertIn("reconagent", p.read_text())


if __name__ == "__main__":
    unittest.main(verbosity=2)

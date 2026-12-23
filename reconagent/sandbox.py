"""Disposable Docker sandbox. The agent's shell commands run here, never on
the host. One container per run; torn down at the end.
"""
from __future__ import annotations

import subprocess
import uuid


class Sandbox:
    def __init__(self, cfg: dict):
        s = cfg.get("sandbox", {})
        self.image = s.get("image", "reconagent-sandbox:latest")
        self.network = s.get("network", "bridge")
        self.cpus = str(s.get("cpus", "2"))
        self.memory = s.get("memory", "2g")
        self.workdir = s.get("workdir", "/work")
        self.name = f"reconagent-{uuid.uuid4().hex[:8]}"
        self._started = False

    def start(self) -> None:
        subprocess.run(
            [
                "docker", "run", "-d", "--rm",
                "--name", self.name,
                "--network", self.network,
                f"--cpus={self.cpus}",
                f"--memory={self.memory}",
                # drop dangerous caps; add back only what you need
                "--cap-drop=ALL",
                "--security-opt", "no-new-privileges",
                "-w", self.workdir,
                self.image,
            ],
            check=True,
            capture_output=True,
        )
        self._started = True

    def exec(self, cmd: str, timeout: int = 120) -> str:
        if not self._started:
            self.start()
        try:
            r = subprocess.run(
                ["docker", "exec", self.name, "sh", "-lc", cmd],
                capture_output=True, text=True, timeout=timeout,
            )
            out = (r.stdout or "") + (r.stderr or "")
            return out if out.strip() else "(no output)"
        except subprocess.TimeoutExpired:
            return f"(command timed out after {timeout}s)"

    def copy_out(self, src: str, dest: str) -> bool:
        """docker cp a path from the sandbox to the host run dir."""
        if not self._started:
            return False
        r = subprocess.run(
            ["docker", "cp", f"{self.name}:{src}", dest],
            capture_output=True, text=True,
        )
        return r.returncode == 0

    def copy_in(self, src: str, dest: str) -> bool:
        """docker cp a host file into the sandbox (e.g. a saved auth session)."""
        if not self._started:
            self.start()
        r = subprocess.run(
            ["docker", "cp", src, f"{self.name}:{dest}"],
            capture_output=True, text=True,
        )
        return r.returncode == 0

    def stop(self) -> None:
        if self._started:
            subprocess.run(["docker", "kill", self.name],
                           capture_output=True)
            self._started = False

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()

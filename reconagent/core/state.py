"""Run state: everything written to disk as the run proceeds, so you can
replay, resume and report. One directory per run under runs/<name>/.
"""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path


class RunState:
    """Thread-safe: multiple agents may write concurrently."""

    def __init__(self, base: str, name: str | None = None):
        self.name = name or time.strftime("run-%Y%m%d-%H%M%S")
        self.dir = Path(base) / self.name
        self.dir.mkdir(parents=True, exist_ok=True)
        self.findings: list[dict] = []
        self._events = (self.dir / "events.jsonl").open("a")
        self._lock = threading.Lock()

    def log(self, kind: str, data: dict) -> None:
        rec = {"ts": time.time(), "kind": kind, **data}
        with self._lock:
            self._events.write(json.dumps(rec, default=str) + "\n")
            self._events.flush()

    def add_finding(self, finding: dict) -> None:
        with self._lock:
            self.findings.append(finding)
            (self.dir / "findings.json").write_text(
                json.dumps(self.findings, indent=2)
            )
        self.log("finding", finding)

    def close(self) -> None:
        self._events.close()

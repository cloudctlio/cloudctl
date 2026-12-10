"""Where the engine's facts come from.

A TraceSource answers a handful of read-only questions. Every answer may come
back partial: a source fills what it could read and lists what it couldn't in
``Observation.missing`` (or returns an empty list), and the engine carries on
with less and says so. Nothing here needs a feature turned on in the account.

RecordedSource replays saved answers (tests, replays of past runs).
Recorder wraps any live source and saves every answer, so a live
investigation can be re-scored offline later with exactly what it saw."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Callable, Protocol

from cloudctl.debug.trace.model import ChangeRecord, Observation


class TraceSource(Protocol):
    def observe(self, node: str) -> Observation: ...
    def changes(self, start: str | None, end: str | None) -> list[ChangeRecord]: ...
    def policies(self, node: str) -> list: ...            # the hop's principal's policy documents
    def config(self, node: str) -> dict: ...              # live settings (egress rules, limits, ...)
    def names(self) -> dict[str, str]: ...                # live name / id / arn -> IaC address
    def window(self) -> dict: ...                         # {"start", "end", "last_healthy"} as known


class RecordedSource:
    """Serves saved answers. Unknown questions get empty answers that say
    nothing was recorded, never invented data."""

    def __init__(self, data: dict):
        self.data = data or {}
        self.cloud_check: Callable | None = None

    @classmethod
    def load(cls, path: str | Path) -> "RecordedSource":
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def observe(self, node: str) -> Observation:
        o = (self.data.get("observations") or {}).get(node)
        if o is None:
            return Observation(node=node, missing=["nothing was recorded for this hop"])
        return Observation(node=node, lines=list(o.get("lines") or []), metrics=dict(o.get("metrics") or {}),
                           config=dict(o.get("config") or {}), missing=list(o.get("missing") or []),
                           read=list(o.get("read") or []))

    def changes(self, start=None, end=None) -> list[ChangeRecord]:
        out = []
        for c in self.data.get("changes") or []:
            out.append(ChangeRecord(**{k: c.get(k) for k in ChangeRecord.__dataclass_fields__ if k in c}))
        return out

    def policies(self, node: str) -> list:
        return list((self.data.get("policies") or {}).get(node) or [])

    def config(self, node: str) -> dict:
        return dict((self.data.get("config") or {}).get(node) or {})

    def names(self) -> dict[str, str]:
        return dict(self.data.get("names") or {})

    def window(self) -> dict:
        return dict(self.data.get("window") or {})


class Recorder:
    """Wraps a live source and keeps a copy of every answer."""

    def __init__(self, inner: TraceSource):
        self.inner = inner
        self.saved: dict = {"observations": {}, "changes": [], "policies": {}, "config": {}, "names": {}, "window": {}}
        self.cloud_check = getattr(inner, "cloud_check", None)

    def observe(self, node):
        o = self.inner.observe(node)
        self.saved["observations"][node] = asdict(o)
        return o

    def changes(self, start=None, end=None):
        cs = self.inner.changes(start, end)
        self.saved["changes"] = [asdict(c) for c in cs]
        return cs

    def policies(self, node):
        p = self.inner.policies(node)
        self.saved["policies"][node] = p
        return p

    def config(self, node):
        c = self.inner.config(node)
        self.saved["config"][node] = c
        return c

    def names(self):
        n = self.inner.names()
        self.saved["names"] = n
        return n

    def window(self):
        w = self.inner.window()
        self.saved["window"] = w
        return w

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.saved, indent=1, default=str), encoding="utf-8")

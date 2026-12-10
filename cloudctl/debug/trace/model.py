"""Data types for the trace engine. Plain dataclasses, JSON-friendly."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

# Hop states
OK, FAILING, STALLED, QUIET, UNKNOWN = "ok", "failing", "stalled", "quiet", "unknown"
BAD = (FAILING, STALLED, QUIET)

# Signal classes: what a hop shows, in words that mean the same on every cloud.
ACCESS_DENIED = "access_denied"
LIMIT_TIMEOUT = "limit_timeout"     # killed at its own configured time limit
NETWORK = "network"                 # can't reach something (connect timeout, unreachable, image pull)
THROTTLED = "throttled"
NOT_FOUND = "not_found"
OUT_OF_MEMORY = "out_of_memory"
INVALID_CONFIG = "invalid_config"
CRASH = "crash"                     # an error with no more specific class
BACKLOG = "backlog"                 # work piling up in front of it
DEAD_LETTERS = "dead_letters"       # work it gave up on
NOT_RUNNING = "not_running"         # fewer copies running than asked for
NO_INPUT = "no_input"               # nothing arriving while what feeds it still works

SPECIFIC = {ACCESS_DENIED, LIMIT_TIMEOUT, NETWORK, THROTTLED, NOT_FOUND, OUT_OF_MEMORY, INVALID_CONFIG}


@dataclass
class Signal:
    kind: str
    detail: str
    count: int = 1
    first_seen: str | None = None
    source: str = ""                 # logs | metrics | state | config | executions
    action: str = ""                 # for access_denied: the API action refused
    target: str = ""                 # for access_denied: the resource refused

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Observation:
    """What a probe read about one hop. Every field is optional: a probe fills
    what the cloud gave it, and says what it could not read in ``missing``."""
    node: str
    lines: list[dict] = field(default_factory=list)      # [{"time":..., "text":...}] recent log/error lines
    metrics: dict = field(default_factory=dict)          # in_now, in_before, errors_now, errors_before,
                                                         # throttles_now, backlog_now, backlog_before,
                                                         # dlq_now, dlq_before, running, desired, out_now, out_before,
                                                         # durations_ms (list), timeout_s
    config: dict = field(default_factory=dict)           # live settings that matter for proof
    missing: list[str] = field(default_factory=list)     # what the probe could not read
    read: list[str] = field(default_factory=list)        # what it did read

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class HopState:
    node: str
    status: str = UNKNOWN
    signals: list[Signal] = field(default_factory=list)
    first_bad: str | None = None
    last_ok: str | None = None       # latest time the hop was seen doing its work
    why: str = ""
    missing: list[str] = field(default_factory=list)
    caused_by_upstream: str = ""     # set when an upstream hop is broken and explains this one
    durations_ms: list = field(default_factory=list)   # run times seen, for a timeout estimate

    @property
    def classes(self) -> set[str]:
        return {s.kind for s in self.signals}

    def to_dict(self) -> dict:
        d = asdict(self)
        d["signals"] = [s.to_dict() for s in self.signals]
        return d


@dataclass
class ChangeRecord:
    """One setting that changed: from the audit log, the IaC history or drift."""
    resource: str                    # IaC address, logical id or live name
    setting: str                     # attribute path (timeout, policy.Statement[2].Resource, ...)
    before: Any = None               # None = unknown
    after: Any = None
    time: str | None = None
    actor: str = ""
    route: str = ""                  # iac | manual | automation | unknown
    source: str = ""                 # audit_log | iac_history | drift
    event: str = ""                  # the API call, when it came from an audit log

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Candidate:
    id: str
    node: str                        # flow-map node the change is on
    changes: list[ChangeRecord]
    kind: str                        # setting kind (permission, network, timeout, ...)
    direction: str                   # lowered | raised | turned_off | turned_on | narrowed | widened | repointed | changed | created
    hops: list[str] = field(default_factory=list)       # hops it can affect
    status: str = "open"             # survives | eliminated | unchecked
    score: int = 0
    explains: list[str] = field(default_factory=list)
    reason: str = ""
    proof: dict = field(default_factory=dict)

    @property
    def change(self) -> ChangeRecord:
        return self.changes[-1]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["changes"] = [c.to_dict() for c in self.changes]
        return d


@dataclass
class Verdict:
    status: str                      # found | no_fault | broken_unexplained | no_data
    confidence: str                  # HIGH | MEDIUM | LOW | NONE
    broken_hops: list[str] = field(default_factory=list)
    causes: list[Candidate] = field(default_factory=list)
    eliminated: list[Candidate] = field(default_factory=list)
    unchecked: list[Candidate] = field(default_factory=list)
    hops: dict[str, HopState] = field(default_factory=dict)
    flow_edges: list[list[str]] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    steps: list[dict] = field(default_factory=list)      # what each step used and lacked
    elapsed_s: float = 0.0

    def to_dict(self) -> dict:
        return {
            "status": self.status, "confidence": self.confidence, "broken_hops": self.broken_hops,
            "causes": [c.to_dict() for c in self.causes],
            "eliminated": [c.to_dict() for c in self.eliminated],
            "unchecked": [c.to_dict() for c in self.unchecked],
            "hops": {k: v.to_dict() for k, v in self.hops.items()},
            "flow_edges": self.flow_edges, "missing": self.missing, "notes": self.notes,
            "steps": self.steps, "elapsed_s": self.elapsed_s,
        }

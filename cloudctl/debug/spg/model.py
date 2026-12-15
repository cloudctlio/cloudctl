"""Data model for the Setting Provenance Graph."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any

# How a setting's current value got there.
IAC_CHANGE = "iac_change"        # changed in IaC source since the last healthy state
OUT_OF_BAND = "out_of_band"      # live differs from what the IaC declares
UNKNOWN = "unknown"

# Addresses that are inputs, not resources: their change acts through the
# resources that read them (Delta.affects).
PARAM_PREFIXES = ("var.", "local.", "param.", "context.", "config.", "globals.")

VERIFIED, REFUTED, UNVERIFIED = "verified", "refuted", "unverified"
PROVEN = VERIFIED  # older name


@dataclass
class Owner:
    """Where a setting is declared."""
    tool: str                    # terraform | opentofu | cdk | cloudformation | pulumi | unknown
    address: str                 # aws_lambda_function.worker | Stack/Orders/Resource | urn:pulumi:...
    file: str | None = None      # relative to the IaC root
    line: int | None = None      # 1-based
    end_line: int | None = None
    how: str = ""                # why this owner was chosen

    def where(self) -> str:
        if not self.file:
            return self.address
        return f"{self.file}:{self.line}" if self.line else self.file


@dataclass
class Delta:
    """One setting whose value differs from the last healthy or declared state."""
    address: str                 # the IaC block that holds the change (may be var.X / local.X)
    setting: str                 # attribute path inside it, e.g. environment.variables.QUEUE_URL
    before: Any
    after: Any
    introduced_by: str           # IAC_CHANGE | OUT_OF_BAND | UNKNOWN
    tool: str = "unknown"
    file: str | None = None
    line: int | None = None
    end_line: int | None = None
    affects: list[str] = field(default_factory=list)   # resources that read it (for var./local.)
    when: str | None = None      # ISO time the change landed, when known
    actor: str = ""              # who/what made it (from change events)
    source: str = ""             # what found it: source diff | live drift | ...
    id: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            h = hashlib.sha1(f"{self.address}|{self.setting}|{self.before}|{self.after}|{self.file}|{self.line}"
                             .encode("utf-8", "replace")).hexdigest()
            self.id = "d" + h[:8]

    @property
    def resources(self) -> list[str]:
        """The real resources this change acts on."""
        if self.address.startswith(PARAM_PREFIXES):
            return list(self.affects)
        return [self.address]

    def short(self) -> str:
        b, a = _clip(self.before), _clip(self.after)
        return f"{self.address} {self.setting}: {b} -> {a} ({self.introduced_by})"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Claim:
    """A proposed cause: it points at changes in the graph, never at prose."""
    statement: str
    delta_ids: list[str]
    symptoms: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    proposer: str = "model"      # model | linker
    support: float = 0.0         # linker score, for ordering only
    id: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            self.id = "c" + hashlib.sha1("|".join(sorted(self.delta_ids)).encode()).hexdigest()[:8]


@dataclass
class Verdict:
    claim_id: str
    status: str                  # VERIFIED | REFUTED | UNVERIFIED
    checks: list[dict] = field(default_factory=list)   # [{"check": ..., "ok": bool|None, "why": ...}]

    def why(self) -> str:
        bad = [c["why"] for c in self.checks if c.get("ok") is False]
        return "; ".join(bad) if bad else "; ".join(c["why"] for c in self.checks if c.get("ok"))


@dataclass
class FixPlan:
    claim_id: str
    direction: str               # revert_change | reapply_iac | none
    resource: str                # IaC address of the resource fixed
    owner: Owner | None
    summary: str
    patch: str = ""              # unified diff for a source edit, relative paths
    commands: list[str] = field(default_factory=list)
    alternative: str = ""
    # (file, text before, text after) of a source fix; the engine chains
    # fixes in one file, so "before" is the text after earlier fixes
    edit: tuple | None = None
    # for drift: does the IaC set the drifted setting? False means a re-apply
    # may leave the live value as it is (CloudFormation only sends what changed
    # in the template); None means the declaration wasn't checked
    declared: bool | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("edit", None)
        return d


@dataclass
class SPGResult:
    deltas: list[Delta] = field(default_factory=list)
    claims: list[Claim] = field(default_factory=list)
    verdicts: list[Verdict] = field(default_factory=list)
    fixes: list[FixPlan] = field(default_factory=list)
    unexplained: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def proven(self) -> list[Claim]:
        ok = {v.claim_id for v in self.verdicts if v.status == VERIFIED}
        return [c for c in self.claims if c.id in ok]

    def to_dict(self) -> dict:
        return {
            "deltas": [d.to_dict() for d in self.deltas],
            "claims": [asdict(c) for c in self.claims],
            "verdicts": [asdict(v) for v in self.verdicts],
            "fixes": [f.to_dict() for f in self.fixes],
            "unexplained": list(self.unexplained),
            "notes": list(self.notes),
        }


def _clip(v: Any, n: int = 60) -> str:
    s = "∅" if v is None else str(v).strip().replace("\n", " ")
    return s if len(s) <= n else s[: n - 1] + "…"

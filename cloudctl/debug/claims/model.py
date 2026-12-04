from __future__ import annotations

from dataclasses import asdict, dataclass, field

FACT, WORKLOAD, ABSENCE, CHANGE, INFERENCE = "fact", "workload", "absence", "change", "inference"
SUPPORTED, REFUTED, UNBACKED, NOT_CHECKABLE = "supported", "refuted", "unbacked", "not_checkable"


@dataclass
class Claim:
    text: str                    # the clause as written
    kind: str                    # fact | workload | absence | change | inference
    where: str                   # root_cause | evidence
    index: int                   # sentence index (root cause) or evidence index
    sentence: str = ""           # the whole sentence it came from
    subject: str = ""            # what it is about: "worker", "processed job"
    params: dict = field(default_factory=dict)


@dataclass
class Check:
    claim: Claim
    status: str                  # supported | refuted | unbacked | not_checkable
    why: str = ""
    sources: list[str] = field(default_factory=list)   # fetched-data keys
    fetched: list[str] = field(default_factory=list)   # reads this check made

    def to_dict(self) -> dict:
        d = asdict(self)
        d["claim"] = {k: v for k, v in d["claim"].items() if v not in ("", {}, None)}
        return {k: v for k, v in d.items() if v not in ("", [], None)}

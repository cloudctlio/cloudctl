"""Settings whose live value differs from what the IaC declares (drift),
whatever cloud or tool: from diff_first's drift items, or from any pair of
declared and live config dicts."""

from __future__ import annotations

from typing import Any

from cloudctl.debug.spg.model import IAC_CHANGE, OUT_OF_BAND, Delta

MISSING = "(resource)"


def flatten(d: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(d, dict):
        for k, v in d.items():
            out.update(flatten(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(d, list) and d and all(isinstance(x, dict) for x in d):
        for i, v in enumerate(d):
            label = v.get("name") or v.get("Name") or v.get("id") or i
            out.update(flatten(v, f"{prefix}[{label}]"))
    else:
        out[prefix] = d
    return out


def drift_deltas(declared: dict[str, dict], live: dict[str, dict | None], tool: str = "unknown") -> list[Delta]:
    """One Delta per leaf setting that differs. A resource missing live is one
    Delta on '(resource)'. Keys present live but not declared are ignored:
    clouds add defaults the IaC never mentions."""
    out = []
    for addr, want in declared.items():
        if addr not in live:
            continue
        got = live[addr]
        if got is None:
            out.append(Delta(addr, MISSING, "exists", None, OUT_OF_BAND, tool=tool, source="live drift"))
            continue
        fw, fg = flatten(want), flatten(got)
        for k, v in fw.items():
            if k in fg and _norm(fg[k]) != _norm(v):
                out.append(Delta(addr, k, v, fg[k], OUT_OF_BAND, tool=tool, source="live drift"))
    return out


def from_diff_first(items: list[dict], key_to_address=None) -> list[Delta]:
    """diff_first DriftItem dicts -> Deltas. Monitors (observer drift) are kept
    out: they never cause an outage."""
    out = []
    for it in items or []:
        if it.get("observer"):
            continue
        key = it.get("resource_key", "")
        addr = key_to_address(key) if key_to_address else key
        when, who = it.get("changed_at"), it.get("changed_by") or ""
        via = OUT_OF_BAND if (it.get("route") or "") != "iac" else IAC_CHANGE
        if it.get("kind") == "deleted":
            out.append(Delta(addr, MISSING, "exists", None, via, when=when, actor=who,
                             source=it.get("source") or "live drift"))
            continue
        for f in it.get("fields") or []:
            out.append(Delta(addr, str(f.get("field", "")), f.get("expected"), f.get("live"), via,
                             when=when, actor=who, source=it.get("source") or "live drift"))
    return out


def _norm(v: Any) -> Any:
    if isinstance(v, str):
        s = v.strip()
        if s.lower() in ("true", "false"):
            return s.lower() == "true"
        try:
            return float(s)
        except ValueError:
            return s
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v)
    return v

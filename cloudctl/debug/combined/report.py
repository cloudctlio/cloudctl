"""The combined investigation's result, in the same shape as cctl's other
engines (root_cause, confidence, iac_fix, remediation_steps, evidence,
missing_data), built from facts only."""

from __future__ import annotations

from cloudctl.debug.combined import needs as nd
from cloudctl.debug.combined.engine import Cause, Verdict
from cloudctl.debug.spg.model import IAC_CHANGE, OUT_OF_BAND

_HOW = {IAC_CHANGE: "changed in the IaC (a deploy)", OUT_OF_BAND: "changed by hand, outside the IaC (drift)"}


def _kind(rtypes: dict, a: str) -> str:
    t = rtypes.get(a, "")
    return f" ({nd.human(t)})" if t else ""


def describe(c: Cause, rtypes: dict | None = None) -> str:
    d = c.deltas[0]
    how = _HOW.get(d.introduced_by, "changed")
    who = f" by {d.actor}" if d.actor else ""
    when = f" at {d.when}" if d.when else ""
    via = ""
    if d.address != c.resource:
        via = f" (read by {', '.join(d.resources[:3])})"
    s = f"{d.address}{_kind(rtypes or {}, d.address)}{via}: {d.setting} {how}{who}{when}, " \
        f"{nd._v(d.before)} -> {nd._v(d.after)}. {c.need.why}."
    others = [x for x in c.deltas[1:]]
    if others:
        s += " Changed with it: " + "; ".join(f"{x.setting} {nd._v(x.before, 30)} -> {nd._v(x.after, 30)}"
                                               for x in others[:3]) + "."
    if c.confirmed:
        s += f" Telemetry shows it: {c.confirmed[0]}."
    return s


def _steps(c: Cause) -> list[str]:
    f = c.fix
    d = c.deltas[0]
    if f is None:
        return []
    if f.direction == "revert_change":
        where = f.owner.where() if f.owner else d.file or d.address
        out = [f"Apply the IaC fix at {where}: {f.summary}"]
        out += [f"Then re-apply with the IaC tool: {x}" for x in f.commands[:2]]
        return out
    if f.direction == "reapply_iac" and f.declared is False:
        to = c.need.needed if c.need.needed is not None else d.before
        out = [f"{c.resource} was changed outside the IaC (drift), and the IaC doesn't set {d.setting}, so a re-apply "
               f"may leave it as it is. Put {d.setting} back" + (f" to {nd._v(to)}" if to is not None else "") +
               " on the resource itself, then declare it in the IaC so it can't drift again."]
        out += [f"Then check with the IaC tool that nothing else drifted: {x}" for x in f.commands[:1]]
        return out
    if f.direction == "reapply_iac":
        out = [f"{c.resource} was changed outside the IaC (drift); the IaC is already right, so make no IaC edit. "
               f"Re-apply the IaC to put {d.setting} back" + (f" to {nd._v(c.need.needed or d.before)}" if (c.need.needed or d.before) is not None else "") + "."]
        out += [f"IaC re-apply: {x}" for x in f.commands[:2]]
        if f.alternative:
            out.append(f.alternative + " Record the reset in the IaC so it can't drift again.")
        return out
    return [f"Look at {c.resource}: {c.need.why}."]


def to_result(v: Verdict, rtypes: dict | None = None) -> dict:
    res: dict = {"engine": "combined", "symptom": v.symptom.text if v.symptom else "", "confidence": v.confidence,
                 "status": v.status, "_usage": {"model_calls": 0, "est_cost_usd": 0.0},
                 "_timing": {"elapsed_s": v.elapsed_s}, "iac_tools": v.tools}
    if v.causes:
        lead = "The cause" if v.status == "found" else "The most likely cause"
        parts = [f"{lead}: {describe(v.causes[0], rtypes)}"]
        for c in v.causes[1:]:
            parts.append(f"Also: {describe(c, rtypes)}")
        for m in v.monitors:
            parts.append(f"Separately, a monitor is broken: {describe(m, rtypes)}")
        res["root_cause"] = " ".join(parts)
        res["remediation_steps"] = [s for c in v.causes + v.monitors for s in _steps(c)]
        top = v.causes[0]
        fixes = [c.fix for c in v.causes + v.monitors if c.fix]
        src = [f for f in fixes if f.direction == "revert_change" and f.patch]
        res["iac_fix"] = {
            "status": "proposed" if v.patch else ("reapply" if any(f.direction == "reapply_iac" for f in fixes) else "none"),
            "resource": (src[0].resource if src else top.resource),
            "summary": " ".join(f.summary for f in fixes),
            "diff": v.patch,
            "file": (src[0].owner.file if src and src[0].owner else None),
            "lines": (src[0].owner.line if src and src[0].owner else None),
            "direction": [f.direction for f in fixes],
            "source": "combined",
        }
        res["root_cause_evidence"] = [c.need.why for c in v.causes] + [x for c in v.causes for x in c.confirmed]
    elif v.status == "no_changes":
        if v.unread:
            res["root_cause"] = ("No change found in what could be read: the IaC matches its previous version and the "
                                 "live config that was read matches the IaC, but the live config of "
                                 f"{', '.join(v.unread[:5])} couldn't be read, so a hand change there isn't ruled "
                                 "out." + _missing_tail(v))
        else:
            res["root_cause"] = ("No change found: the IaC matches its previous version and the live config matches "
                                 "the IaC, so this isn't a configuration change." + _missing_tail(v))
        res["remediation_steps"] = []
        res["iac_fix"] = {"status": "none", "diff": "", "source": "combined"}
    else:
        res["root_cause"] = ("No changed value takes away anything the request path needs, so the changes found "
                             "don't explain it." + _missing_tail(v))
        res["remediation_steps"] = []
        res["iac_fix"] = {"status": "none", "diff": "", "source": "combined"}
    res["evidence"] = [f"{c.address} {c.deltas[0].setting}: {nd.LEVEL_NAME[c.need.level]}, "
                       f"{'on' if c.on_path else 'off'} the request path ({c.need.kind})" for c in v.considered][:15]
    res["alternatives_considered"] = [f"{c.address} {c.deltas[0].setting}: set aside, {c.need.why}"
                                      for c in v.ruled_out][:12]
    res["missing_data"] = list(v.missing)
    res["notes"] = list(v.notes)
    res["resources_investigated"] = sorted({c.address for c in v.considered})
    return res


def _missing_tail(v: Verdict) -> str:
    return f" Not in view: {'; '.join(v.missing[:2])}." if v.missing else ""

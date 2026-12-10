"""Trace, rule out, prove: the whole investigation, with no model calls.

  1. map       the request path, from the IaC (any tool) or the live resources
  2. trace     each hop's state from what it shows by default; the first broken hop(s)
  3. rule out  every change since the app was healthy, by footprint
  4. prove     what's left, with cctl's own policy / network / limit checks
  5. verdict   cause(s), confidence, what was missing, and the IaC fix

Each step records what it used and what it lacked. Thin data lowers the
confidence and is named in the result; it never turns into a guess."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from cloudctl.debug.trace import flowmap as fmod
from cloudctl.debug.trace.model import OK, UNKNOWN, Candidate, Verdict
from cloudctl.debug.trace.path import trace
from cloudctl.debug.trace.prove import DEPENDS, DISPROVED, NOT_CHECKED, PROVED, prove
from cloudctl.debug.trace.ruleout import EXPECT, rule_out, suspects
from cloudctl.debug.trace.standing import declared_inputs, standing_suspects


def run_trace(source, iac_root: str | None = None, flow_map: fmod.FlowMap | None = None,
              cloud_check: Callable | None = None, progress: Callable[[str], None] | None = None,
              workers: int = 8) -> Verdict:
    t0 = time.monotonic()
    say = progress or (lambda _m: None)
    steps: list[dict] = []
    missing: list[str] = []

    # 1. map --------------------------------------------------------------------
    say("Mapping the request path")
    fm = flow_map or (fmod.from_source(iac_root) if iac_root else fmod.FlowMap())
    names = _call(source.names, {}) or {}
    if not fm.hops():
        recorded = list((getattr(source, "data", {}) or {}).get("observations", {}).keys())
        for n in recorded:
            fm.nodes.setdefault(n, fmod.role_of("", n))
        if not fm.nodes:
            missing.append("no IaC and no live resources to map the request path from")
    steps.append({"step": "map", "used": fm.notes or [f"{len(fm.nodes)} resources"],
                  "lacked": [] if fm.hops() else ["a request path (no flow between resources could be worked out)"]})

    # 2. trace ------------------------------------------------------------------
    hops = fm.hops() or list(fm.nodes)
    say(f"Reading the state of {len(hops)} hops")
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        obs = dict(zip(hops, ex.map(lambda n: _call(lambda: source.observe(n), None), hops)))
    obs = {k: v for k, v in obs.items() if v is not None}
    states, broken = trace(fm, obs)
    unread = [n for n, s in states.items() if s.status == UNKNOWN]
    for n in unread:
        missing.append(f"{n}: " + "; ".join(states[n].missing or ["couldn't be read"]))
    steps.append({"step": "trace", "used": sorted({r for o in obs.values() for r in o.read}),
                  "lacked": sorted({m for o in obs.values() for m in o.missing}),
                  "broken": broken})
    say("First broken hop: " + (", ".join(_short(b) for b in broken) if broken else "none found"))

    # 3. rule out ---------------------------------------------------------------
    win = _call(source.window, {}) or {}
    changes = _call(lambda: source.changes(win.get("start"), win.get("end")), []) or []
    cands, dropped = suspects(changes, fm, names)
    rule_out(cands, fm, states, broken, win.get("last_healthy"))
    alive = [c for c in cands if c.status == "survives"]
    steps.append({"step": "rule_out", "used": [f"{len(changes)} recorded changes"],
                  "lacked": [] if changes else ["no change history (audit log) could be read"],
                  "suspects": len(cands), "survived": len(alive)})
    if not changes:
        missing.append("change history: no audit-log records could be read, so no change can be named")
    say(f"{len(alive)} of {len(cands)} changes fit what the broken hops show")

    # 4. prove ------------------------------------------------------------------
    for c in alive:
        hop = c.explains[0]
        cfg = {**_call(lambda n=c.node: source.config(n), {}), **_call(lambda h=hop: source.config(h), {})}
        pols = _call(lambda h=hop: source.policies(h), []) if c.kind == "permission" else []
        c.proof = prove(c, states[hop], cfg, pols, cloud_check or getattr(source, "cloud_check", None))
        if c.proof.get("result") == NOT_CHECKED:
            # live settings couldn't be read: check what the IaC declares instead
            dcfg, dpols = declared_inputs(fm, c, hop, states[hop])
            if dcfg or dpols:
                p2 = prove(c, states[hop], {**cfg, **dcfg}, dpols, None)
                if p2.get("result") in (PROVED, DISPROVED):
                    p2["basis"] = "the IaC declaration (live settings couldn't be read)"
                    p2["declared_policies"] = dpols
                    p2["declared_config"] = dcfg
                    c.proof = p2
        if c.proof.get("result") == DISPROVED:
            c.status, c.reason = "eliminated", "check failed: " + c.proof.get("why", "")
        elif c.proof.get("result") == NOT_CHECKED:
            missing.append(f"proof for {c.node}: {c.proof.get('why')}")
    steps.append({"step": "prove", "used": sorted({c.proof.get("check", "") for c in alive if c.proof.get("check")}),
                  "lacked": sorted({c.proof.get("why", "") for c in alive if c.proof.get("result") == NOT_CHECKED})})

    # 4b. no change explains a broken hop: check its standing configuration --------
    covered = {h for c in cands if c.status == "survives" for h in c.explains}
    bare = [b for b in broken if b not in covered]
    standing: list[Candidate] = []
    if bare:
        say("No recorded change explains " + ", ".join(_short(b) for b in bare) + "; checking its configuration as it stands")
        for c in standing_suspects(fm, states, bare, source):
            hop = c.explains[0]
            extra = c.proof
            cfg = {"egress": extra["egress"]} if "egress" in extra else {}
            if c.kind == "timeout":
                cfg = {"timeout": c.change.after}
            c.proof = prove(c, states[hop], cfg, extra.get("policies") or [], None)
            c.proof["basis"] = "live configuration" if c.change.source == "config" else "the IaC declaration"
            if c.proof.get("result") == PROVED:
                standing.append(c)
        cands += standing
        steps.append({"step": "standing_config", "used": sorted({c.proof["basis"] for c in standing}),
                      "lacked": [] if standing else ["no setting of the broken hop failed a check"],
                      "found": len(standing)})

    # 5. verdict ----------------------------------------------------------------
    v = _verdict(cands, dropped, states, broken, fm)
    v.missing = list(dict.fromkeys(missing))
    v.steps = steps
    v.flow_edges = fm.to_edges()
    v.notes = list(fm.notes) + v.notes
    v.elapsed_s = round(time.monotonic() - t0, 2)
    return v


_PROOF_RANK = {PROVED: 3, DEPENDS: 1, NOT_CHECKED: 0}


def _rank(c: Candidate) -> tuple:
    return (c.score, _PROOF_RANK.get(c.proof.get("result"), 0), c.change.time or "")


def _strong(c: Candidate, states) -> bool:
    strong = EXPECT.get(c.kind, EXPECT["other"])[0]
    return any(states[h].classes & strong for h in c.explains)


def _verdict(cands, dropped, states, broken, fm) -> Verdict:
    alive = sorted([c for c in cands if c.status == "survives"], key=_rank, reverse=True)
    elim = [c for c in cands if c.status == "eliminated"] + dropped
    unchecked = [c for c in cands if c.status == "unchecked"]
    v = Verdict(status="", confidence="NONE", broken_hops=broken, hops=states, eliminated=elim, unchecked=unchecked)
    if not broken:
        known = [s for s in states.values() if s.status != UNKNOWN]
        if known and all(s.status == OK for s in known):
            v.status, v.confidence = "no_fault", ("HIGH" if len(known) == len(states) else "MEDIUM")
        else:
            v.status, v.confidence = "no_data", "NONE"
        v.unchecked += alive
        return v
    if not alive:
        v.status, v.confidence = "broken_unexplained", "LOW"
        v.unchecked += []
        return v
    # greedy cover: the best suspect, then any other that explains a broken hop the first doesn't
    causes, covered = [], set()
    for c in alive:
        new = set(c.explains) - covered
        if not causes or (new and (_strong(c, states) or c.proof.get("result") == PROVED)):
            causes.append(c)
            covered |= set(c.explains)
    rest = [c for c in alive if c not in causes]
    v.causes = causes
    v.unchecked += rest
    top = causes[0]
    proved = top.proof.get("result") == PROVED
    strong = _strong(top, states)
    rivals = [c for c in rest if set(c.explains) & set(top.explains) and c.score >= top.score]
    open_on_hop = [c for c in unchecked if set(c.hops) & set(top.explains)]
    sole = not rivals and not open_on_hop
    if proved and (strong or sole) and not rivals:
        conf = "HIGH"
    elif proved or (strong and sole):
        conf = "MEDIUM"
    else:
        conf = "LOW"
    if proved and ("declared_policies" in top.proof or "declared_config" in top.proof):
        # checked against the IaC, not the live setting: that holds only while the two match
        v.notes.append("the setting was checked against the IaC because the live value couldn't be read")
        if conf == "HIGH" and not any(ch.route == "iac" for ch in top.changes):
            conf = "MEDIUM"
    uncovered = [b for b in broken if b not in covered]
    if uncovered and conf == "HIGH":
        conf = "MEDIUM"
    if top.direction == "standing":
        # no change record ties it to a time; live config beats a declaration
        conf = "MEDIUM" if proved and top.change.source == "config" or (proved and strong) else "LOW"
        v.notes.append("no recorded change explains it: the cause is the configuration as it stands, "
                       f"checked against {top.proof.get('basis', 'the configuration')}")
    v.status, v.confidence = "found", conf
    if uncovered:
        v.notes.append("not explained by any change: " + ", ".join(_short(b) for b in uncovered))
    return v


def _call(fn, default):
    try:
        return fn()
    except Exception:  # noqa: BLE001  (a probe that fails is a gap, not a crash)
        return default


def _short(a: str) -> str:
    import re  # noqa: PLC0415
    return re.split(r"[./:]", a)[-1]

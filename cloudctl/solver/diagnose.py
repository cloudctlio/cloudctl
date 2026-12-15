"""Ask the solver whether every request path of the app can succeed, and if not, why.

Outputs (Reiter-style diagnosis):
  cause  - a minimal set of named facts that together block a path (minimal unsat subset)
  fix    - a minimal set of settings that, changed, let every path pass (minimal correction set)

With a change history (a baseline snapshot standing in for the recorder), fixes built
from changed settings rank first, and the top fix is re-checked by reverting those
settings to their old values and solving again.
"""
from __future__ import annotations

import copy
import time
from dataclasses import dataclass, field

import z3

from .aws_types import AwsModel
from .hcl_snapshot import Snapshot

MAX_FIXES = 6


@dataclass
class Report:
    healthy: bool
    failing: list[str] = field(default_factory=list)
    causes: dict[str, list[str]] = field(default_factory=dict)       # goal -> MUS (described)
    fixes: list[list[str]] = field(default_factory=list)             # MCSes (fact names), best first
    fix_detail: list[list[str]] = field(default_factory=list)
    answer: list[str] | None = None                                  # the single reported fix, if decided
    ambiguous: bool = False
    revert_check: str | None = None
    changed: list[str] = field(default_factory=list)
    unmodeled: list[str] = field(default_factory=list)
    n_facts: int = 0
    n_settings: int = 0
    seconds: dict = field(default_factory=dict)

    def to_json(self) -> dict:
        return self.__dict__


def _changed(cur: AwsModel, base: AwsModel | None) -> set[str]:
    if base is None:
        return set()
    out = set()
    for name, f in cur.F.by_name.items():
        if not f.relaxable:
            continue
        b = base.F.by_name.get(name)
        if b is None or b.value != f.value:
            out.add(name)
    return out


def _solver(m: AwsModel):
    s = z3.Solver()
    s.add(m.F.hard)
    s.add(m.F.pins)
    return s


def _minimize(s, lits, goal_lit):
    """Deletion-based shrink of an unsat core to a minimal unsat subset."""
    core = list(lits)
    i = 0
    while i < len(core):
        trial = core[:i] + core[i + 1:]
        if s.check(trial + [goal_lit]) == z3.unsat:
            core = trial
        else:
            i += 1
    return core


def _minimize_all(s, lits, goal_lits):
    core = list(lits)
    i = 0
    while i < len(core):
        trial = core[:i] + core[i + 1:]
        if s.check(trial + list(goal_lits)) == z3.unsat:
            core = trial
        else:
            i += 1
    return core


def _revert(snap: Snapshot, base: Snapshot, srcs: list[tuple]) -> Snapshot:
    out = snap.clone()
    for src in srcs:
        addr, *path = src
        if addr == "account":
            out.account[path[0]] = base.account[path[0]]
            continue
        if addr not in base.resources:
            return None
        if not path:
            out.resources[addr].attrs = copy.deepcopy(base.resources[addr].attrs)
            continue
        cur, old = out.resources[addr].attrs, base.resources[addr].attrs
        for p in path[:-1]:
            cur, old = cur[p], old[p]
        if isinstance(old, dict) and path[-1] not in old:
            cur.pop(path[-1], None)
        else:
            cur[path[-1]] = copy.deepcopy(old[path[-1]])
    return out


def all_pass(snap: Snapshot, metrics: dict, targets: dict) -> bool:
    m = AwsModel(snap, metrics, targets).build()
    s = _solver(m)
    s.add(z3.And(list(m.goals.values())))
    return s.check(m.F.lits()) == z3.sat


def diagnose(snap: Snapshot, metrics: dict, targets: dict, baseline: Snapshot | None = None) -> Report:
    t0 = time.perf_counter()
    m = AwsModel(snap, metrics, targets).build()
    base = AwsModel(baseline, metrics, targets).build() if baseline is not None else None
    t1 = time.perf_counter()
    F = m.F
    lits = F.lits()
    s = _solver(m)
    goal_lits = {}
    for g, expr in m.goals.items():
        gl = z3.Bool(f"#goal {g}")
        goal_lits[g] = gl
        s.add(z3.Implies(gl, expr))

    rep = Report(healthy=True, unmodeled=sorted(set(m.c.unmodeled)), n_facts=len(F.by_name),
                 n_settings=sum(1 for f in F.by_name.values() if f.relaxable))
    changed = _changed(m, base)
    rep.changed = sorted(changed)

    for g, gl in goal_lits.items():
        if s.check(lits + [gl]) == z3.unsat:
            rep.healthy = False
            rep.failing.append(g)
            core = [c for c in s.unsat_core() if str(c) != str(gl)]
            mus = _minimize(s, core, gl)
            rep.causes[g] = [F.fact_of(c).describe() for c in mus]
    if rep.healthy and len(goal_lits) > 1:
        # Checks can share unknowns (e.g. how traffic splits across routes): each may pass
        # alone while no single world passes them all.
        allg = list(goal_lits.values())
        if s.check(lits + allg) == z3.unsat:
            rep.healthy = False
            rep.failing.append("all checks together")
            core = [c for c in s.unsat_core() if str(c) not in {str(g) for g in allg}]
            mus = _minimize_all(s, core, allg)
            rep.causes["all checks together"] = [F.fact_of(c).describe() for c in mus]
    t2 = time.perf_counter()
    if rep.healthy:
        rep.seconds = {"build": round(t1 - t0, 3), "solve": round(t2 - t1, 3)}
        return rep

    # Fixes: MaxSAT over settings with every path required to pass.
    o = z3.Optimize()
    o.add(F.hard)
    o.add(F.pins)
    o.add(z3.And(list(m.goals.values())))
    for f in F.by_name.values():
        if not f.relaxable:
            o.add(f.lit)
    for f in F.by_name.values():
        if f.relaxable:
            o.add_soft(f.lit, 1 if (not changed or f.name in changed) else 20)
    best = None
    while len(rep.fixes) < MAX_FIXES and o.check() == z3.sat:
        mdl = o.model()
        mcs = sorted(f.name for f in F.by_name.values()
                     if f.relaxable and not z3.is_true(mdl.eval(f.lit, model_completion=True)))
        if not mcs:
            break
        size = len(mcs)
        if best is None:
            best = size
        elif size > best + 1:
            break
        rep.fixes.append(mcs)
        rep.fix_detail.append([F.by_name[n].describe() + ("  [changed]" if n in changed else "") for n in mcs])
        o.add(z3.Or([F.by_name[n].lit for n in mcs]))
    t3 = time.perf_counter()

    if rep.fixes:
        top = rep.fixes[0]
        same = [f for f in rep.fixes if len(f) == len(top)]
        if changed:
            ranked = sorted(same, key=lambda f: sum(n not in changed for n in f))
            ties = [f for f in ranked if sum(n not in changed for n in f) == sum(n not in changed for n in ranked[0])]
            rep.answer, rep.ambiguous = ranked[0], len(ties) > 1
        else:
            rep.answer, rep.ambiguous = top, len(same) > 1
        if baseline is not None:
            srcs = [F.by_name[n].src for n in rep.answer]
            if any(x is None for x in srcs):
                rep.revert_check = "not checked: a fact has no source attribute"
            else:
                rs = _revert(snap, baseline, srcs)
                if rs is None:
                    rep.revert_check = "not checked: resource missing from baseline"
                else:
                    rep.revert_check = "passes" if all_pass(rs, metrics, targets) else "still fails"
    rep.seconds = {"build": round(t1 - t0, 3), "solve": round(t2 - t1, 3), "fixes": round(t3 - t2, 3),
                   "total": round(time.perf_counter() - t0, 3)}
    return rep

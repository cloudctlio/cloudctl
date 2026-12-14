"""The combined investigation.

  1. path      read the symptom; find the request path it is about (soft:
               a change off the path is weighed down, never dropped)
  2. changes   every difference that could matter, from today's pieces:
               IaC source vs its previous version (any tool), live config vs
               the IaC (today's drift step), who made each change and when
  3. needs     check each changed value against what the path needs from it
  4. rank      blocking changes on the path first; the symptom's deploy hint
               ("after the deploy" / "nobody deployed") breaks ties
  5. confirm   when telemetry is at hand (optional), a hop's own errors can
               raise a likely cause to a proven one, or show it was already
               failing before the change (background, not the cause)
  6. fix       by rule, through the existing fix compiler: the IaC changed ->
               put the setting back in the IaC; live drifted and the IaC is
               right -> re-apply the IaC (or undo the hand change where the
               IaC doesn't set it); never an IaC edit for a hand change

No model is called. Nothing has to be turned on in the account."""

from __future__ import annotations

import difflib
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from cloudctl.debug.combined import needs as nd
from cloudctl.debug.combined.symptom import (
    IAC_CHANGE_HINT,
    Symptom,
    parse,
    path_nodes,
)
from cloudctl.debug.spg.engine import _adapter_for, build_graph
from cloudctl.debug.spg.fixgen import compile_fix
from cloudctl.debug.spg.model import IAC_CHANGE, Claim, Delta, FixPlan
from cloudctl.debug.trace import flowmap as fmod


@dataclass
class Cause:
    deltas: list[Delta]
    need: nd.Need
    on_path: bool
    hint_ok: bool | None
    score: float = 0.0
    confirmed: list[str] = field(default_factory=list)   # telemetry that backs it
    background: str = ""                                 # telemetry that shows it isn't new
    fix: FixPlan | None = None

    @property
    def address(self) -> str:
        return self.deltas[0].address

    @property
    def resource(self) -> str:
        d = self.deltas[0]
        return d.resources[0] if d.resources else d.address

    @property
    def introduced_by(self) -> str:
        return self.deltas[0].introduced_by


@dataclass
class Verdict:
    status: str                          # found | likely | no_cause | no_changes
    confidence: str
    causes: list[Cause] = field(default_factory=list)
    monitors: list[Cause] = field(default_factory=list)
    ruled_out: list[Cause] = field(default_factory=list)
    considered: list[Cause] = field(default_factory=list)
    symptom: Symptom | None = None
    path: set[str] = field(default_factory=set)
    notes: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    patch: str = ""
    elapsed_s: float = 0.0
    tools: list[str] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)   # IaC resources whose live config wasn't read


# ---- changes ----------------------------------------------------------------------
_ASSIGN = re.compile(r"^\s*(?:export\s+)?(?:const\s+|let\s+|var\s+)?([A-Za-z_][\w]*)\s*(?::\s*[\w\[\], ]+)?=\s*(.+?)\s*;?\s*$")


def unowned_changes(old_files: dict[str, str], new_files: dict[str, str], deltas: list[Delta],
                    fm: fmod.FlowMap) -> list[Delta]:
    """Changed lines no IaC adapter claimed: a module constant, a config file
    value. Each changed `NAME = value` becomes an input change, acting on the
    declarations that read NAME."""
    out: list[Delta] = []
    covered: dict[str, list[tuple[int, int]]] = {}
    for d in deltas:
        if d.file and d.line:
            covered.setdefault(d.file, []).append((d.line, d.end_line or d.line))
    for rel in sorted(set(old_files) | set(new_files)):
        a, b = old_files.get(rel), new_files.get(rel)
        if a is None or b is None or a == b:
            continue
        al, bl = a.split("\n"), b.split("\n")
        for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=al, b=bl, autojunk=False).get_opcodes():
            if tag == "equal":
                continue
            if any(lo <= j + 1 <= hi for j in range(j1, max(j2, j1 + 1)) for lo, hi in covered.get(rel, [])):
                continue
            olds = {m.group(1): m.group(2) for m in (_ASSIGN.match(x) for x in al[i1:i2]) if m}
            for j in range(j1, j2):
                m = _ASSIGN.match(bl[j])
                if not m or m.group(1) not in olds or olds[m.group(1)] == m.group(2):
                    continue
                name = m.group(1)
                readers = sorted(n for n, dd in fm.decls.items()
                                 if re.search(rf"\b{re.escape(name)}\b", dd.get("text") or ""))
                out.append(Delta(f"config.{name}", name.lower(), olds[name], m.group(2), IAC_CHANGE, tool="source",
                                 file=rel, line=j + 1, end_line=j + 1, affects=readers,
                                 source="source diff (a value no IaC block owns)"))
    return out


def gather(iac_root: str | Path, baseline=None, drift=None, events=None):
    deltas, notes, adapters, old_files, new_files = build_graph(iac_root, baseline, drift, events)
    return deltas, notes, adapters, old_files, new_files


# ---- ranking ----------------------------------------------------------------------
def _groups(checked: list[tuple[Delta, nd.Need]]) -> list[list[tuple[Delta, nd.Need]]]:
    """One candidate per resource and change: the settings that matter on it go
    together (a billing mode and its capacities, a port range's two ends); a
    harmless setting changed beside them (a raised memory size) stands alone,
    so it is neither blamed nor reverted with them."""
    by: dict[tuple, list[tuple[Delta, nd.Need]]] = {}
    alone: list[list[tuple[Delta, nd.Need]]] = []
    for d, n in checked:
        if n.level >= nd.POSSIBLE:
            by.setdefault((d.address, d.introduced_by, d.file), []).append((d, n))
        else:
            alone.append([(d, n)])
    return list(by.values()) + alone


def _moved_grants(checked: list[tuple[Delta, nd.Need]], ctx: nd.Context) -> None:
    """A permission taken from one policy and added to another (often the wrong
    role) is one change: say where it went."""
    fm = ctx.fm
    for d, n in checked:
        if n.kind != nd.PERMISSION or n.level < nd.POSSIBLE:
            continue
        lost = nd._grants(d.before)[0] - nd._grants(d.after)[0]
        for d2, n2 in checked:
            if d2 is d or fm.role(d2.address) != fmod.ACCESS:
                continue
            gained = nd._grants(d2.after)[0] - nd._grants(d2.before)[0]
            if lost and lost & gained:
                def role_of(a):
                    rs = sorted(r for r in fm.refs.get(a, set()) if re.search(r"role", fm.rtypes.get(r, "") + r, re.IGNORECASE)
                                and r != a)
                    return f"{rs[0]} ({nd.human(rs[0])})" if rs else a
                n.why += (f"; the same grant ({', '.join(f'{x}:{y}' for x, y in sorted(lost & gained))}) was added to "
                          f"{d2.address} instead, on {role_of(d2.address)}, not on {role_of(d.address)} that "
                          f"{', '.join(n.used_by) or 'the code'} runs as: the permission moved to the wrong role")


def _on_path(c_deltas: list[Delta], path: set[str], fm) -> bool:
    if not path:
        return True
    for d in c_deltas:
        for r in [d.address, *d.resources]:
            if r in path:
                return True
            try:
                if fm.affected_hops(r) & path:
                    return True
            except Exception:  # noqa: BLE001
                continue
    return False


def rank(deltas: list[Delta], ctx: nd.Context, path: set[str]) -> list[Cause]:
    checked = [(d, nd.check(d, ctx)) for d in deltas]
    _moved_grants(checked, ctx)
    out = []
    for g in _groups(checked):
        g.sort(key=lambda x: -x[1].level)
        need = g[0][1]
        ds = [d for d, _ in g]
        hint = ctx.sym.hint
        ok = None
        if hint:
            ok = (ds[0].introduced_by == IAC_CHANGE) == (hint == IAC_CHANGE_HINT)
        c = Cause(ds, need, _on_path(ds, path, ctx.fm), ok)
        c.score = need.level * 10 + (3 if c.on_path else 0) + (2 if ok else 0 if ok is None else -2)
        out.append(c)
    out.sort(key=lambda c: (-c.score, c.address))
    return out


# ---- optional telemetry -------------------------------------------------------------
_SIGNAL_FOR = {
    nd.PERMISSION: ("access_denied",),
    nd.NAME: ("not_found", "access_denied"),
    nd.TIMEOUT: ("limit_timeout", "timeout"),
    nd.NETWORK_K: ("network", "limit_timeout", "timeout"),
    nd.CAPACITY: ("throttled",),
    nd.LIMIT: ("throttled", "limit"),
    nd.OFF: ("quiet", "stalled", "backlog"),
    nd.ROUTE: ("not_found",),
    nd.EVENT: ("quiet",),
}


def confirm(causes: list[Cause], fm, observations: dict | None) -> list[str]:
    """Use the trace engine's hop reading, when there is telemetry, to back or
    weaken causes. Returns notes. Without telemetry, nothing changes."""
    if not observations:
        return []
    from cloudctl.debug.trace.path import trace
    try:
        states, broken = trace(fm, observations)
    except Exception as exc:  # noqa: BLE001
        return [f"couldn't read the telemetry ({exc})"]
    notes = []
    for c in causes:
        hops = set()
        for r in c.deltas[0].resources or [c.address]:
            try:
                hops |= fm.affected_hops(r)
            except Exception:  # noqa: BLE001
                pass
        hops |= set(c.need.used_by)
        want = _SIGNAL_FOR.get(c.need.kind, ())
        for h in sorted(hops):
            st = states.get(h)
            if not st:
                continue
            for s in st.signals:
                kind = str(getattr(s, "kind", "")).lower()
                if any(w in kind for w in want):
                    first = getattr(s, "first_seen", None)
                    when = c.deltas[0].when
                    if first and when and str(first) < str(when):
                        c.background = f"{h} was already showing {s.detail} before the change ({first} < {when})"
                        continue
                    c.confirmed.append(f"{h}: {s.detail}")
        if c.confirmed and c.need.level < nd.BLOCKS:
            c.need.level = nd.BLOCKS
            notes.append(f"{c.address}: telemetry backs it ({c.confirmed[0]})")
        if c.background:
            c.need.level = min(c.need.level, nd.POSSIBLE)
            notes.append(c.background)
    return notes


# ---- the fix ------------------------------------------------------------------------
def _line_revert(rel: str, old: str, new: str, lines: list[int]) -> str:
    """A patch that puts back the old text of the changed lines given (for a value no adapter owns)."""
    al, bl = old.split("\n"), new.split("\n")
    out = list(bl)
    for tag, i1, i2, j1, j2 in reversed(difflib.SequenceMatcher(a=al, b=bl, autojunk=False).get_opcodes()):
        if tag != "equal" and any(j1 < ln <= max(j2, j1 + 1) for ln in lines):
            out[j1:j2] = al[i1:i2]
    from cloudctl.debug.spg.fixgen import _lines
    return "".join(difflib.unified_diff(_lines(bl), _lines(out), f"a/{rel}", f"b/{rel}", n=2)), "\n".join(out)


def make_fixes(causes: list[Cause], adapters, old_files, new_files) -> str:
    """Compile each cause's fix; returns one patch for all source edits."""
    cur = dict(new_files)
    for c in causes:
        d = c.deltas[0]
        claim = Claim(c.need.why, [x.id for x in c.deltas], proposer="combined")
        if d.introduced_by == IAC_CHANGE and d.address.startswith("config.") and d.tool == "source":
            patch, after = _line_revert(d.file, old_files.get(d.file, ""), cur.get(d.file, ""),
                                        [x.line for x in c.deltas if x.line])
            from cloudctl.debug.spg.model import Owner
            c.fix = FixPlan(claim.id, "revert_change", c.resource, Owner("source", d.address, d.file, d.line, d.line,
                                                                          how="the value that changed"),
                            f"Put back {d.address.split('.', 1)[1]} = {d.before} in {d.file} (it was changed to {d.after}).",
                            patch=patch)
            if patch:
                cur[d.file] = after
            continue
        ad = _adapter_for(adapters, cur, d) if adapters else None
        try:
            fx = compile_fix(claim, d, ad, old_files, cur, also=c.deltas[1:])
        except Exception as exc:  # noqa: BLE001
            fx = FixPlan(claim.id, "none", c.resource, None, f"no fix compiled ({exc})")
        if fx.edit:
            cur[fx.edit[0]] = fx.edit[2]
        c.fix = fx
    from cloudctl.debug.spg.fixgen import _lines
    parts = []
    for rel in sorted(cur):
        if cur[rel] != new_files.get(rel):
            parts.append("".join(difflib.unified_diff(_lines(new_files.get(rel, "").split("\n")),
                                                      _lines(cur[rel].split("\n")), f"a/{rel}", f"b/{rel}", n=2)))
    return "".join(parts)


# ---- the whole pass -----------------------------------------------------------------
def investigate(iac_root: str | Path, symptom: str, baseline=None, drift: list | None = None,
                events: list | None = None, live_names: list[str] | None = None,
                observations: dict | None = None, progress=None,
                unread: list[str] | None = None) -> Verdict:
    t0 = time.monotonic()
    say = progress or (lambda _m: None)
    root = Path(iac_root)
    say("reading the IaC and mapping the request path")
    fm = fmod.from_source(root)
    sym = parse(symptom)
    path, why = path_nodes(fm, sym)
    say("comparing the IaC with its previous version and the live config with the IaC")
    deltas, notes, adapters, old_files, new_files = gather(root, baseline, drift, events)
    if old_files:
        deltas += unowned_changes(old_files, new_files, deltas, fm)
    v = Verdict("no_changes", "LOW", symptom=sym, path=path, notes=list(notes) + why,
                tools=sorted({getattr(a, "tool", "?") for a in adapters or []}))
    if baseline is None:
        v.missing.append("no previous version of the IaC to compare with, so IaC changes aren't in view")
    if drift is None:
        v.missing.append("no live config read, so hand changes aren't in view")
    elif unread:
        shown = ", ".join(sorted(unread)[:5]) + (f" and {len(unread) - 5} more" if len(unread) > 5 else "")
        v.missing.insert(0, f"live config of {len(unread)} resource(s) couldn't be read ({shown}), so hand "
                            "changes to them aren't in view")
        v.unread = sorted(unread)
    if not deltas:
        v.notes.append("nothing differs from the previous IaC or from the live config")
        v.elapsed_s = round(time.monotonic() - t0, 2)
        return v
    say(f"checking {len(deltas)} changed value(s) against what the request path needs")
    ctx = nd.Context(fm, sym, live_names, old_files)
    ranked = rank(deltas, ctx, path)
    v.considered = ranked
    v.monitors = [c for c in ranked if c.need.kind == nd.MONITOR and c.need.level >= nd.LIKELY]
    pool = [c for c in ranked if c.need.kind != nd.MONITOR]
    v.notes += confirm(pool, fm, observations)
    pool.sort(key=lambda c: (-(c.need.level * 10 + (3 if c.on_path else 0)
                               + (2 if c.hint_ok else 0 if c.hint_ok is None else -2)), c.address))
    blocks = [c for c in pool if c.need.level >= nd.BLOCKS]
    likely = [c for c in pool if c.need.level == nd.LIKELY]
    if blocks:
        chosen = blocks + [c for c in likely if c.on_path]
    elif likely:
        chosen = likely
    else:
        chosen = [c for c in pool if c.need.level == nd.POSSIBLE][:1]
    # off the path only when nothing on the path explains it
    on = [c for c in chosen if c.on_path]
    chosen = (on or chosen)[:3]
    v.causes = chosen
    v.ruled_out = [c for c in pool if c not in chosen]
    if not chosen:
        v.status, v.confidence = "no_cause", "LOW"
        v.notes.append("no changed value takes away anything the request path needs")
    else:
        top = chosen[0]
        rivals = [c for c in pool if c not in chosen and c.need.level >= top.need.level]
        if top.need.level >= nd.BLOCKS and top.on_path and not rivals and top.hint_ok is not False:
            v.confidence = "HIGH"
        elif top.need.level >= nd.LIKELY:
            v.confidence = "MEDIUM"
        else:
            v.confidence = "LOW"
        if any(c.background for c in chosen):
            v.confidence = "LOW"
        v.status = "found" if top.need.level >= nd.BLOCKS else "likely"
    say("compiling the fix")
    v.patch = make_fixes(v.causes + v.monitors, adapters, old_files, new_files)
    if not observations:
        v.missing.append("no telemetry read; causes rest on the changes and what the app needs, not on its errors")
    v.elapsed_s = round(time.monotonic() - t0, 2)
    return v

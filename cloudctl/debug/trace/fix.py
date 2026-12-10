"""Turn a proven cause into an IaC edit.

Text-level and tool-neutral: the declaration block comes from the flow map
(any IaC tool the SPG adapters read), and the edit puts back the value the
change replaced. When the old value wasn't recorded, the value comes from the
evidence instead: the path the refusal named, the port the hop needs. When
neither is known, no edit is made and the steps say what to put back."""

from __future__ import annotations

import difflib
import json
import re
from typing import Any

from cloudctl.debug.trace.flowmap import ACCESS, CONFIG, NETWORK, FlowMap
from cloudctl.debug.trace.model import ACCESS_DENIED, Candidate, HopState
from cloudctl.debug.trace.prove import _doc, _granted

_SEG = re.compile(r"[A-Za-z0-9_\-]")


def _flat(v: Any, p: str = "") -> dict[str, Any]:
    d = _doc(v) if isinstance(v, str) and v.strip().startswith(("{", "%7B")) else v
    if isinstance(d, dict):
        out = {}
        for k, x in d.items():
            out.update(_flat(x, f"{p}.{k}" if p else str(k)))
        return out
    if isinstance(d, list):
        out = {}
        for i, x in enumerate(d):
            out.update(_flat(x, f"{p}[{i}]"))
        return out
    return {p: d}


def leaf_pairs(before: Any, after: Any) -> list[tuple[str, Any, Any]]:
    fb, fa = _flat(before), _flat(after)
    if set(fb) == {""} or set(fa) == {""}:
        return [("", before, after)]
    return [(k, fb.get(k), fa.get(k)) for k in sorted(set(fb) | set(fa)) if fb.get(k) != fa.get(k)]


def mid(before: str, after: str) -> tuple[str, str]:
    """The differing middle of two strings, widened to whole path segments."""
    i = 0
    while i < min(len(before), len(after)) and before[i] == after[i]:
        i += 1
    j = 0
    while j < min(len(before), len(after)) - i and before[-1 - j] == after[-1 - j]:
        j += 1
    while i > 0 and _SEG.match(before[i - 1]) and _SEG.match(after[i - 1]):
        i -= 1
    jb, ja = len(before) - j, len(after) - j
    while jb < len(before) and ja < len(after) and _SEG.match(before[jb]) and _SEG.match(after[ja]):
        jb += 1
        ja += 1
    return before[i:jb], after[i:ja]


def _key_rx(setting: str) -> re.Pattern | None:
    leaf = re.split(r"[.\[\]]", setting or "")
    leaf = [x for x in leaf if x and not x.isdigit()]
    if not leaf:
        return None
    k = leaf[-1]
    snake = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", k).lower()
    camel = snake.replace("_", "")
    return re.compile(rf"[\"']?({re.escape(snake)}|{re.escape(camel)})[\"']?\s*[:=(]", re.I)


def _num_rx(v: Any) -> re.Pattern:
    s = str(v).strip()
    if re.fullmatch(r"-?\d+(\.\d+)?", s):
        s = re.escape(s)
        return re.compile(rf"(?<![\w.]){s}(?![\w.])")
    return re.compile(re.escape(s))


def _replacements(c: Candidate, hops: dict[str, HopState], policies: list, config: dict, fm: FlowMap | None = None) -> tuple[list[dict], str]:
    """[{key_rx, old, new}], how: 'revert' | 'evidence' | ''."""
    reps: list[dict] = []
    for ch in c.changes:
        if ch.before is None or ch.after is None:
            continue
        for path, b, a in leaf_pairs(ch.before, ch.after):
            if b is None or a is None:
                continue
            setting = path or ch.setting
            if re.fullmatch(r"\s*-?\d+(\.\d+)?\s*", str(a)) and re.fullmatch(r"\s*-?\d+(\.\d+)?\s*", str(b)):
                reps.append({"key": _key_rx(setting), "old": str(a).strip(), "new": str(b).strip(), "setting": setting})
            else:
                ob, oa = mid(str(b), str(a))
                if oa and ob and oa != ob:
                    reps.append({"key": None, "old": oa, "new": ob, "setting": setting})
    if reps:
        return reps, "revert"
    # no earlier value in the change record: look in the IaC's own history
    prev = _git_previous(c, fm) if fm is not None else []
    if prev:
        return prev, "history"
    # no earlier value: work it out from what the hop needed
    if c.kind == "permission":
        for h in c.explains:
            for s in hops[h].signals:
                if s.kind != ACCESS_DENIED or not s.target:
                    continue
                docs = policies or [ch.after for ch in c.changes if _doc(ch.after)]
                for g in _granted(docs, s.action):
                    gs, ts = g.split("/"), s.target.split("/")
                    if (gs[0] == ts[0] or "*" in gs[0] or "{" in gs[0]) and len(gs) >= 2 and len(ts) >= 2:
                        for i in range(1, min(len(gs), len(ts))):
                            if gs[i] != ts[i] and gs[i] != "*":
                                return [{"key": None, "old": gs[i], "new": ts[i], "setting": "Resource"}], "evidence"
    if c.kind == "network":
        need = str(config.get("needs_port") or 443)
        for ch in c.changes:
            if ch.after is not None and re.fullmatch(r"\s*\d+\s*", str(ch.after)) and str(ch.after).strip() != need:
                reps.append({"key": _key_rx(ch.setting), "old": str(ch.after).strip(), "new": need, "setting": ch.setting})
        if not reps:      # the record had no values: use the rules as they are now
            for r in config.get("egress") or []:
                for k in ("from_port", "to_port"):
                    v = r.get(k)
                    if v is not None and str(v) != need and str(v) not in ("-1", "0"):
                        reps.append({"key": _key_rx(k), "old": str(v), "new": need, "setting": k})
        if reps:
            return reps, "evidence"
    if c.kind == "timeout":
        est = _timeout_estimate(c, hops, config, fm)
        if est:
            return [est], "estimate"
    return [], ""


# the longest a function may run on each platform, in seconds
_PLATFORM_MAX = (("aws_lambda", 900), ("lambda", 900), ("azurerm_", 600), ("microsoft.web", 600),
                 ("google_cloudfunctions2", 3600), ("google_cloudfunctions", 540), ("google_cloud_run", 3600))


def _timeout_estimate(c: Candidate, hops: dict[str, HopState], config: dict, fm: FlowMap | None) -> dict | None:
    """With no earlier value anywhere, the runs that hit the limit show only that
    the work needs more than the limit, not how much. Suggest a raise with room
    (three times the limit, or twice the longest run that finished, whichever is
    more), kept under the platform's own maximum, and say it's an estimate."""
    cur = None
    for ch in c.changes:
        if ch.after is not None and re.fullmatch(r"\s*\d+(\.\d+)?\s*", str(ch.after)):
            cur = float(ch.after)
    if cur is None and config.get("timeout") is not None:
        cur = float(config["timeout"])
    if cur is None and fm is not None:
        from cloudctl.debug.trace.standing import _TIMEOUT  # noqa: PLC0415
        for addr in _blocks(fm, c.node)[:1]:
            m = _TIMEOUT.search(fm.decls[addr].get("text", ""))
            if m:
                cur = float(m.group(1))
    if not cur:
        return None
    longest_ok = 0.0
    for h in c.explains or c.hops:
        st = hops.get(h)
        for d in (st.durations_ms if st else []):
            if d < cur * 1000 * 0.98:
                longest_ok = max(longest_ok, d / 1000)
    rtype = (fm.rtypes.get(c.node, "") if fm else "").lower()
    cap = next((v for k, v in _PLATFORM_MAX if k in rtype), 900)
    new = min(cap, max(3 * cur, -(-2 * longest_ok // 1)))
    old_s = str(int(cur)) if cur == int(cur) else str(cur)
    new_s = str(int(new)) if new == int(new) else str(new)
    if new_s == old_s:
        return None
    return {"key": _key_rx("timeout"), "old": old_s, "new": new_s, "setting": "timeout",
            "note": f"estimate: runs used the whole {old_s} s limit, so the work needs more; "
                    f"{new_s} s leaves room. Check it against how long the slowest real run takes."}


def _git_previous(c: Candidate, fm: FlowMap) -> list[dict]:
    """The setting's value in an earlier commit of the IaC, when the IaC is a
    git checkout: the value the change replaced, read from the source's own history."""
    import subprocess  # noqa: PLC0415
    if not fm.root:
        return []
    out = []
    for addr in _blocks(fm, c.node)[:3]:
        d = fm.decls[addr]
        rel = d["file"]
        now_block = d.get("text", "")
        for ch in c.changes:
            key = _key_rx(ch.setting)
            if key is None:
                continue
            cur = next((ln for ln in now_block.split("\n") if key.search(ln)), None)
            if cur is None:
                continue
            cur_val = re.search(r"(-?\d+(?:\.\d+)?)\s*\)?\s*,?\s*$", cur)
            if not cur_val:
                continue
            try:
                revs = subprocess.run(["git", "-C", fm.root, "log", "--format=%H", "-n", "20", "--", rel],
                                      capture_output=True, text=True, timeout=10).stdout.split()
            except Exception:  # noqa: BLE001
                return []
            head = (now_block.split("\n", 1)[0] or "").strip()
            for h in revs:
                try:
                    old = subprocess.run(["git", "-C", fm.root, "show", f"{h}:{_git_rel(fm, rel)}"],
                                         capture_output=True, text=True, timeout=10).stdout
                except Exception:  # noqa: BLE001
                    break
                i = old.find(head) if head else -1
                if i < 0:
                    continue
                for ln in old[i:i + 4000].split("\n")[1:120]:
                    if key.search(ln):
                        m = re.search(r"(-?\d+(?:\.\d+)?)\s*\)?\s*,?\s*$", ln)
                        if m and m.group(1) != cur_val.group(1):
                            out.append({"key": key, "old": cur_val.group(1), "new": m.group(1), "setting": ch.setting})
                        break
                if any(r["setting"] == ch.setting for r in out):
                    break
    return out


def _git_rel(fm: FlowMap, rel: str) -> str:
    import subprocess  # noqa: PLC0415
    try:
        top = subprocess.run(["git", "-C", fm.root, "rev-parse", "--show-prefix"], capture_output=True, text=True,
                             timeout=10).stdout.strip()
    except Exception:  # noqa: BLE001
        top = ""
    return f"{top}{rel}"


def _blocks(fm: FlowMap, node: str) -> list[str]:
    fam = [node] + sorted(n for n in fm.refs.get(node, set())
                          if fm.nodes.get(n) in (ACCESS, NETWORK, CONFIG) and n in fm.decls)
    return [n for n in dict.fromkeys(fam) if n in fm.decls]


def _reapply(fm: FlowMap, rel: str, address: str) -> list[str]:
    try:
        from pathlib import Path  # noqa: PLC0415

        from cloudctl.debug.spg import adapters as ad  # noqa: PLC0415
        a = ad.for_file(ad.detect(Path(fm.root)), rel, fm.files.get(rel, ""))
        return [x.split("  #", 1)[0].strip() for x in (a.reapply(address) if a else []) if x.strip()]
    except Exception:  # noqa: BLE001
        return []


def build_fix(c: Candidate, fm: FlowMap, hops: dict[str, HopState], policies: list | None = None,
              config: dict | None = None) -> dict:
    reps, how = _replacements(c, hops, policies or [], config or {}, fm)
    blocks = _blocks(fm, c.node)
    base = {"source": "trace", "iac_root": fm.root, "status": "none", "resource": c.node,
            "resource_type": fm.rtypes.get(c.node, ""), "kind": (fm.tools or [""])[0], "file": None, "lines": None,
            "diff": "", "summary": "", "remediation_steps": [], "verified": False,
            "check": {"status": "not_run", "detail": "the edit wasn't run through the IaC tool's own check"}}
    if not blocks:
        base["summary"] = "The changed resource isn't declared in the IaC, so there's no source line to fix."
        base["remediation_steps"] = [f"Put back {c.change.setting or 'the setting'} on {c.change.resource} as it was "
                                     "before the change, then bring it under the IaC."]
        return base
    for addr in blocks:
        d = fm.decls[addr]
        rel, start, end = d["file"], int(d["start"]), int(d["end"])
        text = fm.files.get(rel, "")
        lines = text.split("\n")
        new = list(lines)
        touched = []
        for r in reps:
            for n in range(start - 1, min(end, len(lines))):
                ln = new[n]
                if r["key"] is not None and not r["key"].search(ln):
                    continue
                rx = _num_rx(r["old"])
                if rx.search(ln):
                    new[n] = rx.sub(r["new"], ln, count=1)
                    touched.append(n + 1)
        if not touched:
            continue
        after = "\n".join(new)
        diff = "".join(difflib.unified_diff(text.splitlines(True), after.splitlines(True),
                                            fromfile=f"a/{rel}", tofile=f"b/{rel}"))
        what = ", ".join(dict.fromkeys(f"{_leaf(r['setting'])} {r['old']} -> {r['new']}" for r in reps))
        steps = [f"In {rel} line {min(touched)}, change {what} on {addr}."]
        steps += [f"Run `{x}`." for x in _reapply(fm, rel, addr)] or ["Apply it through your IaC pipeline."]
        base.update(status="suggested", resource=addr, resource_type=fm.rtypes.get(addr, ""),
                    kind=d.get("tool", base["kind"]), file=rel, lines=f"{min(touched)}-{max(touched)}", diff=diff,
                    summary=(f"Put back {what} on {addr}, as it was before the change." if how == "revert" else
                             f"Put back {what} on {addr}: the earlier value comes from the IaC's git history."
                             if how == "history" else
                             f"Raise {what} on {addr}. The earlier value wasn't recorded, so the new one is an "
                             f"estimate: {reps[0].get('note', '')}" if how == "estimate" else
                             f"Change {what} on {addr}: the value comes from what the failing hop needed, "
                             "because the earlier value wasn't recorded."),
                    remediation_steps=steps, how=how, edited_resources=[addr])
        return base
    # nothing in the source matches the new value: the IaC may still hold the old one (a hand change)
    addr = blocks[0]
    d = fm.decls[addr]
    olds = [r["new"] for r in reps]
    if olds and all(_num_rx(o).search(d.get("text", "")) for o in olds):
        cmds = _reapply(fm, d["file"], addr)
        base.update(status="reapply", resource=addr, file=d["file"], lines=f"{d['start']}-{d['end']}",
                    summary=f"The IaC still declares the earlier value on {addr}; the live resource was changed outside it.",
                    remediation_steps=["Re-apply the IaC to put the declared value back."] + [f"Run `{x}`." for x in cmds],
                    check={"status": "not_run", "detail": "re-apply only; no source edit"})
        return base
    base.update(resource=addr, file=d["file"], lines=f"{d['start']}-{d['end']}",
                summary=f"Couldn't work out the value to put back on {addr}.",
                remediation_steps=[f"Set {c.change.setting or 'the changed setting'} on {addr} (in {d['file']}) back to the "
                                   "value it had before the change, then apply it through your IaC."])
    return base


def _leaf(s: str) -> str:
    parts = [x for x in re.split(r"[.\[\]]", s or "") if x and not x.isdigit()]
    return parts[-1] if parts else (s or "value")


def short_value(v: Any, n: int = 60) -> str:
    s = json.dumps(v) if isinstance(v, (dict, list)) else str(v)
    return s if len(s) <= n else s[: n - 3] + "..."

"""The fix compiler: turns a verified claim into a fix at the line that owns
the setting, in the direction the provenance says.

  iac_change   the source changed  -> revert that setting's lines (a patch)
  out_of_band  live drifted        -> re-apply the IaC to that resource
                                      (the tool's own commands); the source
                                      is already right and is left alone"""

from __future__ import annotations

import difflib

from cloudctl.debug.spg.model import IAC_CHANGE, OUT_OF_BAND, FixPlan, Owner


def _owned(adapter, rel: str, text: str, n: int, address: str, setting: str) -> bool:
    o = adapter.owner_at(rel, text, n)
    if not o or o.address != address:
        return False
    s = o.setting or ""
    return s == setting or s.startswith(setting + ".") or s.startswith(setting + "[") or setting.startswith(s + ".") and not s == ""


def revert_patch(adapter, rel: str, old: str, new: str, address: str, setting: str) -> tuple[str, int | None]:
    """A unified diff (a/ b/ paths) that puts back the old lines of one
    setting and nothing else, and the first line it touches."""
    a, b = old.split("\n"), new.split("\n")
    sm = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
    out = list(b)
    shift = 0
    first = None
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        old_own = [i for i in range(i1, i2) if _owned(adapter, rel, old, i + 1, address, setting)]
        new_own = [j for j in range(j1, j2) if _owned(adapter, rel, new, j + 1, address, setting)]
        if not old_own and not new_own:
            continue
        kept = [b[j] for j in range(j1, j2) if j not in new_own]
        restored = [a[i] for i in old_own]
        # put the restored lines where the first owned line was
        if new_own:
            at = sum(1 for j in range(j1, new_own[0]) if j not in new_own)
        else:
            at = sum(1 for i in range(i1, old_own[0]) if i not in old_own)
            at = min(at, len(kept))
        block = kept[:at] + restored + kept[at:]
        s, e = j1 + shift, j2 + shift
        out[s:e] = block
        shift += len(block) - (j2 - j1)
        first = first or (j1 + 1)
    if first is None:
        return "", None
    diff = difflib.unified_diff([x + "\n" for x in b], [x + "\n" for x in out], f"a/{rel}", f"b/{rel}", n=2)
    return "".join(diff), first


def compile_fix(claim, delta, adapter, old_files: dict[str, str], new_files: dict[str, str]) -> FixPlan:
    resource = delta.resources[0] if delta.resources else delta.address
    if delta.introduced_by == IAC_CHANGE and delta.file and adapter is not None:
        patch, line = revert_patch(adapter, delta.file, old_files.get(delta.file, ""),
                                   new_files.get(delta.file, ""), delta.address, delta.setting)
        owner = Owner(adapter.tool, delta.address, delta.file, line or delta.line, delta.end_line,
                      how="the source line that changed")
        via = "" if delta.address == resource else f" ({delta.address}, read by {resource})"
        return FixPlan(claim.id, "revert_change", resource, owner,
                       f"Put back {delta.setting} on {delta.address}{via} as it was before the change "
                       f"({_short(delta.after)} -> {_short(delta.before)}).",
                       patch=patch, commands=adapter.reapply(resource) if hasattr(adapter, "reapply") else [],
                       alternative="If the new value was intended, fix what it points at instead.")
    if delta.introduced_by == OUT_OF_BAND:
        owner, declared = None, False
        if adapter is not None:
            loc = adapter.locate(new_files, resource)
            if loc:
                rel, start, end = loc
                owner = Owner(adapter.tool, resource, rel, start, end, how="the declaration the live resource came from")
                body = "\n".join(new_files.get(rel, "").split("\n")[start - 1:end])
                leaf = delta.setting.split(".")[-1].strip("[]")
                declared = leaf.lower() in body.lower() or delta.setting == "(resource)"
        cmds = adapter.reapply(resource) if adapter is not None and hasattr(adapter, "reapply") else []
        what = "recreate it" if delta.setting == "(resource)" else f"put {delta.setting} back to {_short(delta.before)}"
        alt = ("" if declared or delta.setting == "(resource)" else
               f"The IaC doesn't set {delta.setting}, so a re-apply may not reset it: reset it on the resource, "
               f"or declare it in the IaC so it can't drift again.")
        return FixPlan(claim.id, "reapply_iac", resource, owner,
                       f"{resource} was changed outside the IaC; re-apply the IaC to {what}. The source is already right.",
                       commands=cmds, alternative=alt)
    return FixPlan(claim.id, "none", resource, None, "Provenance unknown; no fix compiled.")


def _short(v, n: int = 50) -> str:
    s = "unset" if v is None else " ".join(str(v).split())
    return s if len(s) <= n else s[: n - 1] + "…"

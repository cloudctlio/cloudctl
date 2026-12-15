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


def revert_patch(adapter, rel: str, old: str, new: str, address: str, setting,
                 with_text: bool = False):
    """A unified diff (a/ b/ paths) that puts back the old lines of the
    given setting(s) of one address and nothing else, and the first line it
    touches. Several settings of one block go in one patch, so the patch
    applies as a whole."""
    settings = [setting] if isinstance(setting, str) else list(setting)
    owned = lambda txt, n: any(_owned(adapter, rel, txt, n, address, st) for st in settings)  # noqa: E731
    a, b = old.split("\n"), new.split("\n")
    sm = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
    out = list(b)
    shift = 0
    first = None
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        old_own = [i for i in range(i1, i2) if owned(old, i + 1)]
        new_own = [j for j in range(j1, j2) if owned(new, j + 1)]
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
        return ("", None, new) if with_text else ("", None)
    diff = difflib.unified_diff(_lines(b), _lines(out), f"a/{rel}", f"b/{rel}", n=2)
    return ("".join(diff), first, "\n".join(out)) if with_text else ("".join(diff), first)


def _lines(xs: list[str]) -> list[str]:
    """Lines of a text split on newlines, as diff lines: the empty piece
    after a final newline is not a line of its own."""
    if xs and xs[-1] == "":
        return [x + "\n" for x in xs[:-1]]
    return [x + "\n" for x in xs]


def compile_fix(claim, delta, adapter, old_files: dict[str, str], new_files: dict[str, str],
                also: list | None = None) -> FixPlan:
    """`also`: other verified source changes on the same address and file;
    they go in the same patch, so the fix applies as one edit."""
    resource = delta.resources[0] if delta.resources else delta.address
    if delta.introduced_by == IAC_CHANGE and delta.file and adapter is not None:
        group = [delta] + [x for x in (also or []) if x.address == delta.address and x.file == delta.file]
        patch, line, after = revert_patch(adapter, delta.file, old_files.get(delta.file, ""),
                                          new_files.get(delta.file, ""), delta.address,
                                          [x.setting for x in group], with_text=True)
        ends = [x.end_line for x in group if x.end_line]
        owner = Owner(adapter.tool, delta.address, delta.file, line or delta.line, max(ends) if ends else delta.end_line,
                      how="the source line that changed")
        via = "" if delta.address == resource else f" ({delta.address}, read by {resource})"
        what = ", ".join(f"{x.setting} ({_short(x.after)} -> {_short(x.before)})" for x in group)
        return FixPlan(claim.id, "revert_change", resource, owner,
                       f"Put back {what} on {delta.address}{via} as it was before the change.",
                       patch=patch, commands=adapter.reapply(resource) if hasattr(adapter, "reapply") else [],
                       alternative="If the new value was intended, fix what it points at instead.",
                       edit=(delta.file, new_files.get(delta.file, ""), after) if patch else None)
    if delta.introduced_by == OUT_OF_BAND:
        owner, declared = None, None          # None: the declaration wasn't found
        if adapter is not None:
            loc = adapter.locate(new_files, resource)
            if loc:
                rel, start, end = loc
                owner = Owner(adapter.tool, resource, rel, start, end, how="the declaration the live resource came from")
                body = "\n".join(new_files.get(rel, "").split("\n")[start - 1:end])
                declared = delta.setting == "(resource)" or declares(body, delta.setting)
        cmds = adapter.reapply(resource) if adapter is not None and hasattr(adapter, "reapply") else []
        what = "recreate it" if delta.setting == "(resource)" else f"put {delta.setting} back to {_short(delta.before)}"
        if declared or delta.setting == "(resource)":
            alt = ""
        elif declared is False:
            alt = (f"The IaC doesn't set {delta.setting}, so a re-apply may not reset it: reset it on the resource, "
                   f"or declare it in the IaC so it can't drift again.")
        else:
            alt = (f"I couldn't find {resource}'s declaration to check that it sets {delta.setting}; if it doesn't, "
                   f"a re-apply won't reset it, so reset it on the resource instead.")
        if declared is False:
            summary = (f"{resource} was changed outside the IaC, and the IaC doesn't set {delta.setting}: "
                       f"put {delta.setting} back to {_short(delta.before)} on the resource, then declare it in the IaC.")
        else:
            summary = f"{resource} was changed outside the IaC; re-apply the IaC to {what}. The source is already right."
        return FixPlan(claim.id, "reapply_iac", resource, owner, summary,
                       commands=cmds, alternative=alt, declared=declared)
    return FixPlan(claim.id, "none", resource, None, "Provenance unknown; no fix compiled.")


def _setting_names(body: str) -> set[str]:
    """Normalised names of the settings a declaration sets, in any IaC
    language: ``desired_count = 4`` (HCL), ``DesiredCount: 4`` (YAML/JSON),
    ``desired_count=4`` (CDK/Pulumi Python), ``desiredCount: 4`` (TypeScript),
    and HCL blocks (``network_configuration {``)."""
    import re as _re
    names = _re.findall(r"""["']?([A-Za-z_][A-Za-z0-9_\-]*)["']?\s*[:=](?!=)""", body or "")
    names += _re.findall(r"^\s*([A-Za-z_][A-Za-z0-9_\-]*)\s*\{", body or "", _re.MULTILINE)   # HCL blocks
    return {_re.sub(r"[^a-z0-9]", "", n.lower()) for n in names}


def declares(body: str, setting: str) -> bool:
    """Does this declaration set ``setting``? The drift path is normalised
    (``desiredcount``, ``networkconfiguration.subnets``) while the source
    spells it its own way (``desired_count``, ``DesiredCount``), so names are
    compared normalised. A nested path counts when its last named part is set;
    a variable (``var.worker_count``) still counts as set."""
    import re as _re
    parts = [p for p in _re.split(r"[.\[\]]", setting or "") if p and not p.isdigit()]
    if not parts:
        return False
    names = _setting_names(body)
    leaf = _re.sub(r"[^a-z0-9]", "", parts[-1].lower())
    return leaf in names or any(_re.sub(r"[^a-z0-9]", "", p.lower()) in names for p in parts[:-1])


def _short(v, n: int = 50) -> str:
    s = "unset" if v is None else " ".join(str(v).split())
    return s if len(s) <= n else s[: n - 1] + "…"

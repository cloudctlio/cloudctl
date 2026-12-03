"""The engine's fixes as cctl's `iac_fix` result, so `cctl debug` can use the
Setting Provenance Graph to pick the fix instead of the model-proposed edit.

Same keys as cloudctl.debug.iac_fix.suggest_fix (status, resource, file,
lines, diff, summary, remediation_steps, check, verified, ...), plus
source="spg" and the engine's claims, so everything downstream (rendering,
the remediation check, --resolve, the eval-set scorer) reads it unchanged."""

from __future__ import annotations

from pathlib import Path

from cloudctl.debug.spg.model import SPGResult

_KIND = {"terraform": "terraform", "opentofu": "terraform", "cdktf": "terraform", "cdk": "cdk"}


def to_iac_fix(res: SPGResult, iac_root: str | Path, deadline: float | None = None,
               check: bool = True) -> dict | None:
    """None when the engine proved no fix (the caller falls back)."""
    fixes = [f for f in res.fixes if f.direction in ("revert_change", "reapply_iac")]
    if not fixes:
        return None
    root = Path(iac_root)
    first = fixes[0]
    o = first.owner
    # one combined edit per file: from the text as it is now to the text after
    # every fix in that file (the engine chained them)
    changed: dict[str, tuple[str, str]] = {}
    for f in fixes:
        if f.edit:
            rel, before, after = f.edit
            changed[rel] = (changed[rel][0] if rel in changed else before, after)
    import difflib  # noqa: PLC0415
    diff = "".join(
        "".join(difflib.unified_diff(b.splitlines(True), a.splitlines(True), fromfile=f"a/{rel}", tofile=f"b/{rel}"))
        for rel, (b, a) in changed.items())
    steps: list[str] = []
    for f in fixes:
        where = f" ({f.owner.where()})" if f.owner and f.owner.file else ""
        steps.append(f"{f.summary.rstrip('.')}{where}." if f.direction == "revert_change"
                     else f.summary)
    cmds: list[str] = []
    for f in fixes:
        for c in f.commands:
            c = c.split("  #", 1)[0].strip()
            if c and c not in cmds:
                cmds.append(c)
    steps += [f"Run `{c}`." for c in cmds]
    out = {
        "source": "spg",
        "iac_root": str(root),
        "status": "suggested" if diff else "reapply",
        "resource": first.resource,
        "resource_type": first.resource.split(".")[0] if "." in first.resource else "",
        "kind": _KIND.get(o.tool, o.tool) if o else "",
        "file": o.file if o else None,
        "lines": (f"{o.line}-{o.end_line or o.line}" if o and o.line else None),
        "matched": first.resource,
        "how": "setting provenance graph: " + (o.how if o else "the change it proved"),
        "related": [],
        "summary": " ".join(f.summary for f in fixes),
        "diff": diff,
        "edited_resources": sorted({f.resource for f in fixes}),
        "remediation_steps": steps,
        "alternative": first.alternative,
        "claims": [v.claim_id for v in res.verdicts],
        "verified": False,
        "rejected_edits": [],
    }
    if diff and check and out["kind"] in ("terraform", "cdk"):
        from cloudctl.debug.iac_fix import _check  # noqa: PLC0415
        out["check"] = _check(root, out["kind"], changed, deadline=deadline)
        out["verified"] = out["check"].get("status") == "passed"
    elif not diff:
        out["check"] = {"status": "not_run", "detail": "re-apply only; no source edit to check"}
    return out

"""Offline check of the pre-deploy warning (cloudctl.debug.spg.predeploy).

Question: if each catalog fault had gone through the IaC as a planned change,
would the pre-deploy check have warned, on the right resource, with the
request path it breaks? And does it stay quiet on everyday harmless changes?

  * IaC faults: the fault's edits against the untouched app, read as the
    source diff against the last deployed commit (what any tool can give).
  * Out-of-band faults: the same change written as a Terraform plan
    (terraform show -json shape), as if someone had made it in the IaC.
    Synthetic, built from the driver action.
  * Harmless changes: hand-written everyday edits per app (more memory, a
    longer timeout, longer log retention, a new tag, a reworded
    description, bigger ECS tasks). Hand-written, so a small and friendly
    negative set; real false-positive rates need real plans.

No model, no AWS, no Terraform binary.

    python e2e/evalset/spg_predeploy.py [--out FILE]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent))

import catalog  # noqa: E402
from spg_bench import drift_for, gt_targets  # noqa: E402

from cloudctl.debug.spg import predeploy  # noqa: E402
from cloudctl.debug.spg.source_diff import diff_sources  # noqa: E402

HARMLESS = {
    "*": [
        ("more memory for every function", r"(memory_size\s*=\s*)(\d+)", lambda m: f"{m.group(1)}{int(m.group(2)) * 2}"),
        ("longer function timeout", r"(\n  timeout\s*=\s*)10\b", lambda m: f"{m.group(1)}20"),
        ("longer log retention", r'(variable "log_retention_days" \{[^}]*default\s*=\s*)1\b', lambda m: f"{m.group(1)}7"),
        ("a new default tag", r"(ManagedBy\s*=\s*\"terraform\")", lambda m: f'{m.group(1)}\n      team      = "platform"'),
        ("reworded variable description", r'(description\s*=\s*")Name prefix for every resource\.', lambda m: f"{m.group(1)}Prefix used in every resource name."),
    ],
    "worker": [
        ("bigger ECS task", r'(cpu\s*=\s*")256(")', lambda m: f"{m.group(1)}512{m.group(2)}"),
        ("more ECS memory", r'(\n  memory\s*=\s*")512(")', lambda m: f"{m.group(1)}1024{m.group(2)}"),
    ],
}


def tf_plan_from(deltas) -> dict:
    """The resource_changes a terraform plan would show for these changes."""
    rcs: dict[str, dict] = {}
    for d in deltas:
        rc = rcs.setdefault(d.address, {"address": d.address, "mode": "managed",
                                        "type": d.address.split(".")[0], "name": d.address.split(".")[-1],
                                        "change": {"actions": ["update"], "before": {}, "after": {}, "after_unknown": {}}})
        if d.setting == "(resource)":
            rc["change"]["actions"] = ["delete"]
            rc["change"]["before"] = {"id": "x"}
            rc["change"]["after"] = None
            continue
        _put(rc["change"]["before"], d.setting, d.before)
        _put(rc["change"]["after"], d.setting, d.after)
    return {"format_version": "1.2", "resource_changes": list(rcs.values())}


def _put(obj: dict, path: str, v) -> None:
    parts = path.split(".")
    for p in parts[:-1]:
        obj = obj.setdefault(p, {})
    obj[parts[-1]] = v


def run(out_md: Path | None) -> dict:
    faults = catalog.load()
    rows, harmless = [], []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for f in faults:
            base = catalog.copy_app(f.app, tmp / f.id / "base")
            inj = catalog.copy_app(f.app, tmp / f.id / "inj")
            catalog.apply_edits(inj, catalog.final_edits(f))
            _, _, files = diff_sources(inj, base)
            drift = drift_for(f, files)
            plan = None
            if drift:
                plan = tmp / f.id / "plan.json"
                plan.write_text(json.dumps(tf_plan_from(drift)), encoding="utf-8")
            ws = predeploy.check(inj, baseline=base, plan=plan)
            gts = gt_targets(f)
            allgt = set().union(*gts) if gts else set()
            hi = [w for w in ws if w.risk == predeploy.HIGH]

            def on_gt(w):
                return w.address in allgt or bool(set(_targets(w, ws)) & allgt)
            caught = [w for w in hi if on_gt(w)]
            rows.append({"id": f.id, "app": f.app, "split": f.split, "gt": sorted(allgt),
                         "via": "plan (synthetic)" if drift else ("source diff" if allgt else "-"),
                         "warnings": [w.to_dict() for w in ws],
                         "caught": bool(caught) if allgt else None,
                         "any_warning_on_gt": any(on_gt(w) for w in ws) if allgt else None,
                         "path_shown": bool(caught and caught[0].path),
                         "top": ws[0].line() if ws else "",
                         "high_elsewhere": len([w for w in hi if not on_gt(w)])})
        for app in ("orders", "worker", "pipeline"):
            for name, rx, sub in HARMLESS["*"] + HARMLESS.get(app, []):
                base = catalog.copy_app(app, tmp / "h" / app / name / "base")
                new = catalog.copy_app(app, tmp / "h" / app / name / "new")
                n = 0
                for p in new.glob("*.tf"):
                    t = p.read_text(encoding="utf-8")
                    t2, k = re.subn(rx, sub, t)
                    if k:
                        p.write_text(t2, encoding="utf-8")
                        n += k
                if not n:
                    continue
                ws = predeploy.check(new, baseline=base)
                harmless.append({"app": app, "change": name, "edits": n,
                                 "worst": ws[0].risk if ws else None,
                                 "warnings": [w.line() for w in ws]})
    s = summarize(rows, harmless)
    if out_md:
        out_md.write_text(markdown(s, rows, harmless), encoding="utf-8")
    return {"summary": s, "rows": rows, "harmless": harmless}


def _targets(w, ws):
    return [w.address] + list(w.affects)


def summarize(rows, harmless) -> dict:
    faulty = [r for r in rows if r["gt"]]
    hold = [r for r in faulty if r["split"] == "holdout"]
    return {"faults": len(faulty), "caught_high": sum(bool(r["caught"]) for r in faulty),
            "warned_any": sum(bool(r["any_warning_on_gt"]) for r in faulty),
            "path_shown": sum(r["path_shown"] for r in faulty),
            "holdout": len(hold), "holdout_caught": sum(bool(r["caught"]) for r in hold),
            "faults_with_other_high": sum(r["high_elsewhere"] > 0 for r in faulty),
            "harmless": len(harmless), "harmless_high": sum(h["worst"] == "high" for h in harmless),
            "harmless_medium": sum(h["worst"] == "medium" for h in harmless),
            "controls_clean": sum(not r["warnings"] for r in rows if not r["gt"])}


def markdown(s, rows, harmless) -> str:
    L = ["# Pre-deploy check, offline", "",
         "Each catalog fault read as a planned change (IaC faults as the source diff; out-of-band faults as a",
         "synthetic Terraform plan). A fault counts as caught when a high-risk warning lands on the fault's resource.", "",
         f"- caught with a high-risk warning: **{s['caught_high']}/{s['faults']}** (any warning on the right resource: {s['warned_any']})",
         f"- held-out app: {s['holdout_caught']}/{s['holdout']}",
         f"- the warning names the request or event path it breaks: {s['path_shown']}",
         f"- faults that also raised a high-risk warning on another resource: {s['faults_with_other_high']}",
         f"- everyday harmless changes rated high: **{s['harmless_high']}/{s['harmless']}** (medium: {s['harmless_medium']})",
         f"- controls (no change) with no warning: {s['controls_clean']}", "",
         "## Read this before trusting the numbers", "",
         "- The first run caught 17 of 27. The rules were then widened after reading the ten misses: a swapped",
         "  permission or route value counts as narrowing, a value that stops pointing at a declared resource counts",
         "  as re-pointing, a new limit where there was none counts as lowering, an input is judged by its own name,",
         "  and paths may not pass through data stores or policies. The rules stay generic (setting kind, direction",
         "  of change, reference path; no service names), but this is the set they were fitted on, held-out app included.",
         "- Lowering any timeout is rated high on a path. That is right for these faults and will be noisy for teams",
         "  that shorten timeouts on purpose.",
         "- The harmless set is hand-written and small. Real false-positive rates need real plans from real repos.",
         "- Out-of-band faults are turned into Terraform plans from the driver action, not from a real `terraform plan`.",
         "- No CDK, Pulumi or what-if output from a real tool run here; those readers are tested on fixtures only.", "",
         "## Per fault", "", "| fault | via | caught | top warning |", "|---|---|---|---|"]
    for r in rows:
        c = "-" if r["caught"] is None else ("yes" if r["caught"] else "no")
        L.append(f"| {r['id']} | {r['via']} | {c} | {r['top'].replace('|', '/')[:160]} |")
    L += ["", "## Harmless changes", "", "| app | change | worst warning |", "|---|---|---|"]
    for h in harmless:
        L.append(f"| {h['app']} | {h['change']} | {h['worst'] or 'none'} |")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=HERE / "SPG_PREDEPLOY.md")
    a = ap.parse_args()
    res = run(a.out)
    print(json.dumps(res["summary"], indent=1))
    for r in res["rows"]:
        if r["gt"] and not r["caught"]:
            print("MISS", r["id"], r["gt"], "|", r["top"])
        if r["high_elsewhere"]:
            print("NOISE", r["id"], r["high_elsewhere"])
    for h in res["harmless"]:
        if h["worst"] in ("high", "medium"):
            print("HARMLESS", h["app"], h["change"], h["warnings"][:3])

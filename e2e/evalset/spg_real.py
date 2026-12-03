"""Run the SPG engine on real recorded cctl diagnoses, offline.

Reads <runs>/<fault>/live.json (cctl's real output from a laptop run), feeds
its root cause and evidence to the engine the way debug's _spg_pass does,
with the catalog app as the healthy baseline and the catalog app plus the
fault's edits as the IaC, and compares the fix with what today's fix step
picked (live.json's iac_fix). No model, no AWS, no Terraform.

    python e2e/evalset/spg_real.py RUNS_DIR [--out FILE]
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent))

import catalog  # noqa: E402

from cloudctl.debug.spg.engine import analyze  # noqa: E402


def _hits(patch: str, sign: str, pats: list[str]) -> bool:
    lines = [ln[1:] for ln in patch.splitlines() if ln.startswith(sign) and not ln.startswith(sign * 3)]
    return any(re.search(p, ln) for p in pats for ln in lines)


def run(runs: Path) -> list[dict]:
    faults = {f.id: f for f in catalog.load()}
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for live_p in sorted(runs.glob("*/live.json")):
            fid = live_p.parent.name
            f = faults.get(fid)
            if f is None:
                continue
            live = json.loads(live_p.read_text(encoding="utf-8"))
            text = " ".join([str(live.get("root_cause") or "")] + [str(e) for e in live.get("evidence") or []])
            base = catalog.copy_app(f.app, tmp / fid / "base")
            inj = catalog.copy_app(f.app, tmp / fid / "inj")
            catalog.apply_edits(inj, catalog.final_edits(f))
            r = analyze(inj, text, f.symptom, baseline=base)
            gt = f.gt["faults"][0]
            want = set(gt.get("iac_resources") or [])
            work = tmp / fid / "apply"
            shutil.copytree(inj, work)
            subprocess.run(["git", "init", "-q"], cwd=work, check=True)
            applies = True
            for i, fx in enumerate(r.fixes):
                pf = tmp / fid / f"fix{i}.diff"
                pf.write_text(fx.patch, encoding="utf-8")
                applies &= subprocess.run(["git", "apply", str(pf)], cwd=work, capture_output=True).returncode == 0
            undone = all((work / e["file"]).read_text(encoding="utf-8") == (base / e["file"]).read_text(encoding="utf-8")
                         for e in catalog.final_edits(f))
            spg = [{"resource": x.resource, "at": x.owner.where() if x.owner else None, "direction": x.direction,
                    "removes_bad": _hits(x.patch, "-", gt.get("fix_remove_any", [])),
                    "adds_good": _hits(x.patch, "+", gt.get("fix_add_any", [])), "patch": x.patch} for x in r.fixes]
            today = live.get("iac_fix") or {}
            rows.append({"id": fid, "confidence": live.get("confidence"), "blamed": f.gt.get("blamed_resource"),
                         "today": {"resource": today.get("resource"), "file": today.get("file"), "lines": today.get("lines"),
                                   "first_step": (live.get("remediation_steps") or [""])[0]},
                         "spg": spg, "spg_on_target": bool(spg) and all(x["resource"] in want for x in spg),
                         "spg_applies": applies, "spg_fault_undone": undone})
    return rows


def markdown(rows: list[dict]) -> str:
    L = ["# SPG on real recorded diagnoses", "",
         "cctl's own root cause and evidence from laptop runs on Dec 3, fed to the engine offline. The IaC is the",
         "catalog app plus the fault's edits (what the laptop deployed); the healthy baseline is the untouched app.", "",
         "| fault | cctl confidence | today's fix step points at | SPG fix | SPG patch applies and undoes the fault |",
         "|---|---|---|---|---|"]
    for r in rows:
        t = r["today"]
        s = "; ".join(f"{x['resource']} at {x['at']}" for x in r["spg"]) or "none"
        L.append(f"| {r['id']} | {r['confidence']} | {t['resource']} ({t['file']} {t['lines']}) | {s} | "
                 f"{'yes' if r['spg_applies'] and r['spg_fault_undone'] else 'no'} |")
    L += ["", "## Read this before trusting it", "",
          "- Three faults, each with one changed setting since the baseline, and cctl had the cause right on all three.",
          "  This checks where the fix lands and that the patch is right, not diagnosis accuracy.",
          "- The engine needs the healthy baseline (CLOUDCTL_SPG_BASELINE in a real run); here it is the catalog app.",
          "- The laptop run's own IaC copy was not saved; it is rebuilt from the catalog, which is what was deployed.",
          "- On these runs today's fix check never ran for o01 and p03 (the laptop used Terraform 0.12.28 from PATH).", ""]
    for r in rows:
        for x in r["spg"]:
            L += [f"### {r['id']}: {x['resource']}", "", "```diff", x["patch"].rstrip(), "```", ""]
    return "\n".join(L)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", type=Path)
    ap.add_argument("--out", type=Path, default=HERE / "SPG_REAL_RUNS.md")
    a = ap.parse_args()
    rows = run(a.runs)
    a.out.write_text(markdown(rows), encoding="utf-8")
    for r in rows:
        print(r["id"], "today:", r["today"]["resource"], "| spg:", [x["resource"] for x in r["spg"]],
              "| on target:", r["spg_on_target"], "| applies+undoes:", r["spg_applies"] and r["spg_fault_undone"])

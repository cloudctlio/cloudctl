"""Same fault, any IaC tool: run SPG on the orders faults in Terraform, AWS CDK
(Python) and Pulumi (Python) and check it blames the same resource and the
same kind of setting, and picks the same fix direction, in every tool.

    python e2e/evalset/spg_parity.py [--out FILE]

Offline: no cdk/pulumi/terraform binary, no AWS. Drift faults use drift
written out from the driver action."""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent))

import catalog  # noqa: E402
import spg_bench  # noqa: E402

from cloudctl.debug.spg import analyze  # noqa: E402
from cloudctl.debug.spg.model import OUT_OF_BAND, Delta  # noqa: E402
from cloudctl.debug.spg.signatures import setting_kind  # noqa: E402
from cloudctl.debug.spg.source_diff import diff_sources  # noqa: E402

PARITY = json.loads((HERE / "parity" / "parity.json").read_text(encoding="utf-8"))


def _copy(src: Path, dest: Path) -> Path:
    shutil.copytree(src, dest)
    return dest


def outcome(r, kinds_for) -> list[tuple[str, str, str]]:
    """(resource, setting kind, direction) per fix, sorted."""
    out = []
    by_claim = {c.id: c for c in r.claims}
    by_id = {d.id: d for d in r.deltas}
    for fx in r.fixes:
        c = by_claim.get(fx.claim_id)
        d = by_id.get(c.delta_ids[0]) if c else None
        out.append((fx.resource, kinds_for(d) if d else "?", fx.direction))
    return sorted(set(out))


def run() -> dict:
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for fid, spec in PARITY["faults"].items():
            f = catalog.load(ids=[fid])[0]
            text = f.gt["root_cause"]
            want = {a for g in f.gt["faults"] for a in g["iac_resources"]}
            res = {}
            # Terraform: the catalog itself
            base = catalog.copy_app("orders", tmp / fid / "tf-base")
            inj = catalog.copy_app("orders", tmp / fid / "tf-inj")
            catalog.apply_edits(inj, catalog.final_edits(f))
            _, _, files = diff_sources(inj, base)
            r = analyze(inj, text, f.symptom, baseline=base, drift=spg_bench.drift_for(f, files))
            res["terraform"] = [(a, k, d) for a, k, d in outcome(r, lambda d: setting_kind(d.setting, d.address))]
            for tool in ("cdk", "pulumi"):
                app = HERE / "parity" / PARITY["apps"][tool]
                base = _copy(app, tmp / fid / f"{tool}-base")
                inj = _copy(app, tmp / fid / f"{tool}-inj")
                if spec.get(tool):
                    catalog.apply_edits(inj, spec[tool])
                drift = [Delta(PARITY["addresses"][x["tf"]][tool], x["setting"][tool], x["before"], x["after"],
                               OUT_OF_BAND, tool=tool, source="live drift (synthetic)") for x in spec.get("drift", [])]
                r = analyze(inj, text, f.symptom, baseline=base, drift=drift)
                res[tool] = outcome(r, lambda d: setting_kind(d.setting, d.address))
            # map back to Terraform names for comparison
            back = {v[t]: k for k, v in PARITY["addresses"].items() for t in ("cdk", "pulumi")}
            norm = {t: sorted({(back.get(a, a), k, d) for a, k, d in v}) for t, v in res.items()}
            same = norm["terraform"] == norm["cdk"] == norm["pulumi"]
            right = {t: bool(v) and all(a in want for a, _, _ in v) for t, v in norm.items()}
            rows.append({"id": fid, "same": same, "right": right, "fixes": norm})
    return {"rows": rows, "same": sum(r["same"] for r in rows), "n": len(rows),
            "right": {t: sum(r["right"][t] for r in rows) for t in ("terraform", "cdk", "pulumi")}}


def markdown(res: dict) -> str:
    L = ["# SPG across IaC tools (orders app)", "",
         f"Same fix in Terraform, CDK and Pulumi: {res['same']} of {res['n']} faults.",
         f"Right resource in each tool: Terraform {res['right']['terraform']}, CDK {res['right']['cdk']}, "
         f"Pulumi {res['right']['pulumi']} of {res['n']}.", "",
         "Offline only: the CDK and Pulumi apps are not synthesized or deployed here, and drift is synthetic.", "",
         "| fault | same | Terraform | CDK | Pulumi |", "|---|---|---|---|---|"]
    for r in res["rows"]:
        cell = {t: "; ".join(f"{a.split('.')[-1]} {k} {d}" for a, k, d in r["fixes"][t]) or "none"
                for t in ("terraform", "cdk", "pulumi")}
        L.append(f"| {r['id']} | {'yes' if r['same'] else 'no'} | {cell['terraform']} | {cell['cdk']} | {cell['pulumi']} |")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    res = run()
    if a.out:
        a.out.write_text(markdown(res), encoding="utf-8")
    print(markdown(res))

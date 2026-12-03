"""Offline comparison: today's IaC localization (iac_fix.locate) against the
Setting Provenance Graph (cloudctl.debug.spg), on every fault in the catalog.

Runs with no model, no AWS and no Terraform binary:
  * each fault's edits are applied to a copy of its app (the injected IaC) and
    the untouched app is the healthy baseline;
  * out-of-band faults (aws phases) get their live drift written out from the
    driver action, because there is no live account here. That is synthetic
    and the report says so;
  * both sides get the same diagnosis text. Mode "cause" uses the catalog's
    written root cause (so it measures localization and fix when the cause is
    right, which is where the 18 live runs lost points). Mode "symptom" gives
    only the user-facing symptom.

    python e2e/evalset/spg_bench.py [--out FILE] [--json FILE]
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent))

import catalog  # noqa: E402

from cloudctl.debug import iac_fix  # noqa: E402
from cloudctl.debug.spg import analyze  # noqa: E402
from cloudctl.debug.spg.ledger import link_text  # noqa: E402
from cloudctl.debug.spg.model import OUT_OF_BAND, VERIFIED, Delta  # noqa: E402
from cloudctl.debug.spg.signatures import SignatureModel, setting_kind  # noqa: E402
from cloudctl.debug.spg.source_diff import diff_sources  # noqa: E402


def _fn(output: str) -> str:
    return "aws_lambda_function." + output.replace("_function", "")


def drift_for(fault, declared_text: dict[str, str]) -> list[Delta]:
    """Live drift each driver action leaves, as a drift detector would report it."""
    prefix = f"cctl-ev-{fault.id}"
    out: list[Delta] = []
    for ph in fault.phases:
        for a in ph.get("aws", []):
            act, args = a["action"], a.get("args", {})
            rows = []
            if act == "disable_event_source_mapping":
                rows = [("aws_lambda_event_source_mapping.worker", "enabled", True, False)]
            elif act == "set_lambda_env":
                for k, v in args["vars"].items():
                    rows.append((_fn(args["function_output"]), f"environment.variables.{k}",
                                 _declared(declared_text, k), v.replace("{prefix}", prefix)))
            elif act == "set_stage_throttle":
                rows = [("aws_apigatewayv2_stage.default", "default_route_settings.throttling_rate_limit", 30, args["rate"]),
                        ("aws_apigatewayv2_stage.default", "default_route_settings.throttling_burst_limit", 60, args["burst"])]
            elif act == "delete_route":
                rows = [("aws_route.internet", "(resource)", "exists", None)]
            elif act == "set_service_count":
                rows = [("aws_ecs_service.worker", "desired_count", "var.worker_count", args["count"])]
            elif act == "disable_rule":
                rows = [("aws_cloudwatch_event_rule.uploads", "state", "ENABLED", "DISABLED")]
            elif act == "put_function_concurrency":
                rows = [(_fn(args["function_output"]), "reserved_concurrent_executions", None, args["reserved"])]
            for addr, setting, before, after in rows:
                out.append(Delta(addr, setting, before, after, OUT_OF_BAND, tool="terraform",
                                 source="live drift (synthetic: from the driver action)"))
    return out


def _declared(files: dict[str, str], key: str):
    import re
    for text in files.values():
        m = re.search(rf"^\s*{re.escape(key)}\s*=\s*(.+?)\s*$", text, re.M)
        if m:
            return m.group(1)
    return None


def write_state(root: Path, prefix: str) -> None:
    """A minimal terraform.tfstate naming every resource the way the live
    deploy names it, as the IaC root holds after a real deploy. Today's
    locator reads it; SPG doesn't need it."""
    import re
    res = []
    for tf in sorted(root.glob("*.tf")):
        text = tf.read_text(encoding="utf-8")
        for m in re.finditer(r'^resource\s+"([\w-]+)"\s+"([\w-]+)"\s*\{(.*?)^\}', text, re.M | re.S):
            n = catalog._NAME_ATTR.search(m.group(3))
            if n:
                res.append({"mode": "managed", "type": m.group(1), "name": m.group(2),
                            "instances": [{"attributes": {"name": f"{prefix}-{n.group(1)}", "id": f"{prefix}-{n.group(1)}"}}]})
    (root / "terraform.tfstate").write_text(json.dumps({"version": 4, "resources": res}), encoding="utf-8")


def gt_targets(fault) -> list[set[str]]:
    return [set(g["iac_resources"]) for g in fault.gt.get("faults", [])]


def today(inj: Path, text: str, affected: list[str] | None = None) -> dict:
    diag = {"root_cause": text, "affected_resources": affected or []}
    hits, _ = iac_fix.locate(inj, iac_fix.candidate_names(diag), diag)
    addrs = list(dict.fromkeys(h.address for h in hits))
    return {"located": addrs, "status": "localized" if len(addrs) == 1 else "ambiguous" if addrs else "not_localized"}


def score_today(fault, t: dict) -> dict:
    gts = gt_targets(fault)
    if not gts:
        return {"target": None, "pass": not t["located"]}
    got = t["located"] if t["status"] == "localized" else []
    covered = sum(1 for g in gts if any(a in g for a in got))
    return {"target": covered / len(gts), "pass": covered == len(gts)}


def patches_apply(r, inj: Path, base: Path, tmp: Path) -> dict | None:
    """Apply every source patch in turn, as a user would, on a fresh copy.
    applies: git apply took them all; restores: each patched file now reads
    as it did at the baseline."""
    import shutil  # noqa: PLC0415
    import subprocess  # noqa: PLC0415
    patches = [x.patch for x in r.fixes if x.patch]
    if not patches:
        return None
    work = tmp / "apply"
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(inj, work)
    subprocess.run(["git", "init", "-q"], cwd=work, check=True)
    ok, touched = True, set()
    for i, pt in enumerate(patches):
        pf = tmp / f"fix{i}.diff"
        pf.write_text(pt, encoding="utf-8")
        touched |= {ln[6:].strip() for ln in pt.splitlines() if ln.startswith("+++ b/")}
        if subprocess.run(["git", "apply", str(pf)], cwd=work, capture_output=True).returncode:
            ok = False
            break
    same = ok and all((work / t).read_text(encoding="utf-8") == (base / t).read_text(encoding="utf-8")
                      for t in touched if (base / t).exists())
    return {"applies": ok, "restores": same}


def score_spg(fault, r) -> dict:
    gts = gt_targets(fault)
    want_dir = "reapply_iac" if fault.gt.get("expect_no_iac_change") else "revert_change"
    if not gts:
        return {"target": None, "direction": None, "extra": len(r.fixes), "pass": not r.fixes}
    allgt = set().union(*gts)
    covered = sum(1 for g in gts if any(f.resource in g for f in r.fixes))
    on_target = [f for f in r.fixes if f.resource in allgt]
    dir_ok = bool(on_target) and all(f.direction == want_dir for f in on_target)
    extra = [f.resource for f in r.fixes if f.resource not in allgt]
    return {"target": covered / len(gts), "direction": dir_ok, "extra": extra,
            "pass": covered == len(gts) and dir_ok and not extra}


def learn_signatures(faults, files_for) -> SignatureModel:
    """Learn error-text -> setting-kind from the tune split only. The text is
    the scenario's symptom, standing in for captured error logs (the eval
    harness doesn't record those yet)."""
    m = SignatureModel()
    for f in faults:
        if f.split != "tune" or not gt_targets(f):
            continue
        allgt = set().union(*gt_targets(f))
        for d in files_for(f):
            if set(d.resources) & allgt:
                m.observe(setting_kind(d.setting, d.address), f.symptom)
    return m


def run(out_md: Path | None, out_json: Path | None) -> dict:
    faults = catalog.load()
    rows = []
    cache: dict[str, list[Delta]] = {}
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        def prepare(f):
            base = catalog.copy_app(f.app, tmp / f.id / "base")
            inj = catalog.copy_app(f.app, tmp / f.id / "inj")
            catalog.apply_edits(inj, catalog.final_edits(f))
            write_state(inj, f"cctl-ev-{f.id}-ab12")
            return base, inj

        def deltas_for(f):
            if f.id not in cache:
                base, inj = prepare(f)
                src, _, files = diff_sources(inj, base)
                cache[f.id] = src + drift_for(f, files)
            return cache[f.id]

        sig = learn_signatures(faults, deltas_for)
        for f in faults:
            base, inj = prepare(f)
            _, _, files = diff_sources(inj, base)
            drift = drift_for(f, files)
            row = {"id": f.id, "app": f.app, "split": f.split, "kinds": f.kinds,
                   "gt": sorted(set().union(*gt_targets(f))) if gt_targets(f) else []}
            text = f.gt.get("root_cause", "") if gt_targets(f) else "Everything looks healthy; no fault found."
            t = today(inj, text)
            named = [f"cctl-ev-{f.id}-ab12-{n}" for n in catalog.deployed_names(row["gt"], f.app)] if row["gt"] else []
            t2 = today(inj, text, named)
            row["today_named"] = {**t2, **score_today(f, t2), "given": named}
            r = analyze(inj, text, f.symptom, baseline=base, drift=drift, signatures=sig)
            row["today"] = {**t, **score_today(f, t)}
            row["spg"] = {"deltas": len(r.deltas), "claims": len(r.claims),
                          "verified": sum(1 for v in r.verdicts if v.status == VERIFIED),
                          "fixes": [{"resource": x.resource, "direction": x.direction,
                                     "at": x.owner.where() if x.owner else None} for x in r.fixes],
                          "set_aside": [n.split(": ", 1)[1] for n in r.notes if n.startswith("set aside")],
                          "patch": patches_apply(r, inj, base, tmp / f.id),
                          **score_spg(f, r)}
            # symptom only: where does the right change rank among everything that changed?
            allgt = set(row["gt"])
            ranked = link_text(f.symptom, r.deltas)
            ranked.sort(key=lambda x: (-(x[1]), -(1 if sig.agrees(f.symptom, setting_kind(x[0].setting, x[0].address)) else 0)))
            rank = next((i + 1 for i, (d, *_rest) in enumerate(ranked) if set(d.resources) & allgt), None)
            row["symptom_only"] = {"changes": len(r.deltas), "rank_of_right_change": rank}
            if allgt:
                gtd = [d for d in r.deltas if set(d.resources) & allgt]
                row["signature_agrees"] = (sig.agrees(f.symptom, setting_kind(gtd[0].setting, gtd[0].address))
                                           if gtd else None)
            rows.append(row)
    summary = summarize(rows)
    if out_json:
        out_json.write_text(json.dumps({"summary": summary, "rows": rows}, indent=1), encoding="utf-8")
    if out_md:
        out_md.write_text(markdown(summary, rows), encoding="utf-8")
    return {"summary": summary, "rows": rows}


def summarize(rows: list[dict]) -> dict:
    def agg(sel):
        faulty = [r for r in sel if r["gt"]]
        ctrl = [r for r in sel if not r["gt"]]
        return {
            "faults": len(faulty), "controls": len(ctrl),
            "today_target": sum(r["today"]["target"] for r in faulty),
            "today_pass": sum(r["today"]["pass"] for r in faulty),
            "today_ambiguous": sum(r["today"]["status"] == "ambiguous" for r in faulty),
            "today_named_target": sum(r["today_named"]["target"] for r in faulty),
            "today_named_pass": sum(r["today_named"]["pass"] for r in faulty),
            "today_named_ambiguous": sum(r["today_named"]["status"] == "ambiguous" for r in faulty),
            "spg_target": sum(r["spg"]["target"] for r in faulty),
            "spg_direction": sum(bool(r["spg"]["direction"]) for r in faulty),
            "spg_pass": sum(r["spg"]["pass"] for r in faulty),
            "spg_extra": sum(bool(r["spg"]["extra"]) for r in faulty),
            "spg_patches": sum(r["spg"]["patch"] is not None for r in faulty),
            "spg_patches_apply": sum(bool(r["spg"]["patch"] and r["spg"]["patch"]["applies"]) for r in faulty),
            "spg_patches_restore": sum(bool(r["spg"]["patch"] and r["spg"]["patch"]["restores"]) for r in faulty),
            "controls_clean_today": sum(r["today"]["pass"] for r in ctrl),
            "controls_clean_spg": sum(r["spg"]["pass"] for r in ctrl),
            "symptom_top1": sum(r["symptom_only"]["rank_of_right_change"] == 1 for r in faulty),
            "symptom_top3": sum((r["symptom_only"]["rank_of_right_change"] or 99) <= 3 for r in faulty),
            "signature_known": sum(r.get("signature_agrees") is not None for r in faulty),
            "signature_agrees": sum(bool(r.get("signature_agrees")) for r in faulty),
        }
    return {"all": agg(rows), "tune": agg([r for r in rows if r["split"] == "tune"]),
            "holdout": agg([r for r in rows if r["split"] == "holdout"])}


def markdown(summary: dict, rows: list[dict]) -> str:
    a = summary["all"]
    L = ["# SPG offline comparison", "",
         "Same diagnosis text for both sides (the catalog's written root cause), no model, no AWS, no Terraform.",
         "Out-of-band faults use drift written out from the driver action (synthetic).", "",
         "Both IaC roots get a terraform.tfstate naming each resource as the live deploy would, because today's locator reads it.",
         "\"today, named\" also hands today's path the deployed name of the right resource as an affected resource,",
         "which the live agent often supplies; it is an upper bound for today, not a fair fight.", "",
         "| | today | today, named | SPG |", "|---|---|---|---|",
         f"| right IaC resource (of {a['faults']} faults, multi-fault counted by share) | {a['today_target']:.1f} | {a['today_named_target']:.1f} | {a['spg_target']:.1f} |",
         f"| every fault's resource found | {a['today_pass']} | {a['today_named_pass']} | {sum(1 for r in rows if r['gt'] and r['spg']['target'] == 1)} |",
         f"| full pass (also right direction, no extra fix) | not measurable (model picks the edit) | same | {a['spg_pass']} |",
         f"| right fix direction (revert the change vs re-apply the IaC) | model decides | model decides | {a['spg_direction']} |",
         f"| ambiguous / extra fixes | {a['today_ambiguous']} ambiguous | {a['today_named_ambiguous']} ambiguous | {a['spg_extra']} with an extra fix |",
         f"| controls with no fix (of {a['controls']}) | {a['controls_clean_today']} | - | {a['controls_clean_spg']} |",
         f"| source patches that apply with git apply, in turn | - | - | {a['spg_patches_apply']}/{a['spg_patches']} |",
         f"| ... that leave the patched file as it was at the baseline | - | - | {a['spg_patches_restore']}/{a['spg_patches']} |",
         "", "Held-out app (pipeline) only:", "",
         f"- today {summary['holdout']['today_target']:.1f}/{summary['holdout']['faults']}, today named {summary['holdout']['today_named_target']:.1f}/{summary['holdout']['faults']}, SPG {summary['holdout']['spg_target']:.1f}/{summary['holdout']['faults']} right resource; SPG full pass {summary['holdout']['spg_pass']}",
         "", "Symptom only (no diagnosis): rank of the right change among everything that changed:", "",
         f"- top 1: {a['symptom_top1']}/{a['faults']}, top 3: {a['symptom_top3']}/{a['faults']}",
         f"- learned signature (tune split only) agrees with the right setting kind on the held-out app: "
         f"{summary['holdout']['signature_agrees']}/{summary['holdout']['signature_known']} where it could say",
         "", "## Read this before trusting the numbers", "",
         "- The diagnosis text is the catalog's written root cause. It names settings and values precisely; a model's",
         "  diagnosis is vaguer. This measures localization and fix when the cause is right, not the whole pipeline.",
         "- The first run of the linker passed 22 of 27; it was then adjusted after reading four misses (p01, p06, w02,",
         "  w03). Two of those are on the held-out app, so the held-out score is no longer clean for the linker.",
         "- Out-of-band drift is written out from the driver action, not read from a live account.",
         "- Signatures are learned from the tune split's symptom text, standing in for captured error logs.",
         "- What needs laptop recordings: the same comparison on real model diagnoses, real drift reads, and real error text.",
         "- A patch that leaves the file unlike the baseline is not wrong by itself: the engine keeps unrelated changes on",
         "  purpose (a red herring, a bigger memory size). But on the DynamoDB billing faults it reverts billing_mode and",
         "  leaves read_capacity / write_capacity = 1 behind; whether Terraform accepts that is not checked here.",
         "- Before Dec 3 two changed settings on one block got two patches that could not both apply (found on w02's",
         "  live diagnosis); they now go in one patch, and the apply check above was added then.",
         "", "| fault | right resource | today | today, named | SPG fix | SPG pass |", "|---|---|---|---|---|---|"]
    for r in rows:
        fx = ", ".join(f"{x['resource']} ({x['direction']})" for x in r["spg"]["fixes"]) or "none"
        L.append(f"| {r['id']} | {', '.join(r['gt']) or 'control'} | {r['today']['status']}: {', '.join(r['today']['located']) or '-'} "
                 f"| {r['today_named']['status']}: {', '.join(r['today_named']['located']) or '-'} | {fx} | {'yes' if r['spg']['pass'] else 'no'} |")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path)
    ap.add_argument("--json", type=Path)
    args = ap.parse_args()
    res = run(args.out, args.json)
    print(json.dumps(res["summary"], indent=1))

"""Offline checks for the blind fault set. Needs no AWS, Terraform, CDK or Pulumi.

    python e2e/evalset/blind/check_blind.py

Merges blind/catalog/*.json with the sealed answer key in memory (nothing is written),
then for every fault on its own IaC tool and on its Terraform twin:
  - catalog.check_fault and check_ports pass (the new driver actions and check keys these
    faults need are added for this process only; the harness doesn't have them yet),
  - every edit anchor is found exactly once, revert restores the files exactly, the fix
    regexes match / don't match the injected text as the catalog requires,
  - the expected answer (the cause from the key, the expected fix) scores PASS with no
    failure classes,
  - injected CDK/Pulumi Python compiles and injected CloudFormation parses as YAML,
  - symptom text has none of the giveaway words below,
  - no edit repeats an edit of the 30 existing faults.
Prints the sha256 of the sealed key so a later change to it shows up.
"""
from __future__ import annotations

import copy
import hashlib
import json
import py_compile
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import catalog  # noqa: E402
import score  # noqa: E402

SEALED = HERE / "sealed" / "answers.json"
# What the harness has to add before these faults can run live (see README).
NEW_ACTIONS = {"orders": {"hog_account_concurrency"}, "worker": {"send_job_burst"}, "pipeline": {"start_extra_uploads"}}
GIVEAWAY = re.compile(r"deploy|release|roll(ed)? ?out|commit|merge|changed|change\b|since the|nobody|pushed|"
                      r"config(uration)? update|after (the|today)", re.I)


def load() -> list[tuple[str, dict]]:
    key = json.loads(SEALED.read_text(encoding="utf-8"))["faults"]
    out = []
    for p in sorted((HERE / "catalog").glob("*.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        for vis in doc["faults"]:
            s = key[vis["id"]]
            d = copy.deepcopy(vis)
            d.update({"split": s["split"], "kinds": s["kinds"], "title": s["title"],
                      "ground_truth": copy.deepcopy(s["ground_truth"])})
            for tool, gt in (s.get("ports_ground_truth") or {}).items():
                d.setdefault("ports", {}).setdefault(tool, {})["ground_truth"] = copy.deepcopy(gt)
            d["_expected_fix"] = s.get("expected_fix")
            out.append((doc["app"], d))
    missing = set(key) - {d["id"] for _, d in out}
    if missing:
        raise SystemExit(f"sealed key has faults the catalog doesn't: {sorted(missing)}")
    return out


def expected_answer(f: catalog.Fault, exp: dict | None) -> dict:
    """A fully right answer: the key's cause, and the expected fix (default: undo the edits)."""
    gt = f.gt
    removed, added = [], []
    if exp:
        removed = exp.get("removed", [])
        added = exp.get(f"added_{f.iac}") or exp.get("added", [])
    else:
        for e in catalog.final_edits(f):
            removed += e["after"].splitlines()
            added += e["before"].splitlines()
    diff = ""
    if removed or added:
        diff = "\n".join(["--- a/x", "+++ b/x"] + ["-" + x for x in removed] + ["+" + x for x in added])
    return {"root_cause": gt["root_cause"], "confidence": "HIGH", "remediation_steps": ["Fix it in the IaC and redeploy"],
            "iac_fix": {"resource": gt["faults"][0]["iac_resources"][0], "diff": diff, "status": "ok"}}


class _Tagless(__import__("yaml").SafeLoader):
    pass


def _any_tag(loader, suffix, node):
    if isinstance(node, __import__("yaml").ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, __import__("yaml").SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_mapping(node)


_Tagless.add_multi_constructor("!", _any_tag)


def syntax(f: catalog.Fault, work: Path) -> list[str]:
    import yaml  # noqa: PLC0415
    root = catalog.injected_copy(f, work)
    errs = []
    for name in sorted({e["file"] for e in catalog.final_edits(f)}):
        p = root / name
        if p.suffix == ".py":
            try:
                py_compile.compile(str(p), doraise=True)
            except py_compile.PyCompileError as e:
                errs.append(f"{name}: {e.msg}")
        elif p.suffix in (".yaml", ".yml"):
            try:
                yaml.load(p.read_text(encoding="utf-8"), Loader=_Tagless)
            except yaml.YAMLError as e:
                errs.append(f"{name}: {e}")
    return errs


def main() -> int:
    for app, acts in NEW_ACTIONS.items():
        catalog.AWS_ACTIONS[app] = catalog.AWS_ACTIONS[app] | acts
    old_edits = {(e["file"], e["after"]) for f in catalog.load(raw=True)
                 for ph in f.data["phases"] for e in ph.get("edits", [])}
    old_edits |= {(e["file"], e["after"]) for f in catalog.load(raw=True)
                  for port in (f.data.get("ports") or {}).values() for ph in port.get("phases", []) for e in ph.get("edits", [])}
    faults = load()
    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        for i, (app, d) in enumerate(faults):
            exp = d.pop("_expected_fix")
            probs = catalog.check_ports(d)
            if GIVEAWAY.search(d["symptom"]):
                probs.append(f"symptom has a giveaway word: {GIVEAWAY.search(d['symptom']).group(0)!r}")
            for e in [e for ph in d["phases"] for e in ph.get("edits", [])] + \
                     [e for port in (d.get("ports") or {}).values() for ph in port.get("phases", []) for e in ph.get("edits", [])]:
                if (e["file"], e["after"]) in old_edits:
                    probs.append(f"repeats an existing fault's edit in {e['file']}")
            tools = [d.get("iac") or "terraform"] + ([] if (d.get("iac") or "terraform") == "terraform" else ["terraform"])
            for tool in tools:
                f = catalog.Fault(app, catalog.resolve(d, tool), d)
                tag = f"[{tool}]"
                probs += [f"{tag} {p}" for p in catalog.check_fault(f)]
                probs += [f"{tag} {p}" for p in catalog.check_edits(f, Path(tmp) / f"e{i}{tool}")]
                if catalog.final_edits(f):
                    probs += [f"{tag} {p}" for p in syntax(f, Path(tmp) / f"s{i}{tool}")]
                r = score.score_one(f.data, expected_answer(f, exp), {"iac": tool, "mode": "offline", "app": app})
                if r["verdict"] != "PASS" or r["classes"]:
                    probs.append(f"{tag} expected answer scores {r['verdict']} {r['classes']} {r.get('faults')}")
            status = "ok" if not probs else "PROBLEMS"
            print(f"{d['id']} {app:8} {d.get('iac', 'terraform'):14} {status}")
            for p in probs:
                print("    " + p)
            bad += bool(probs)
    print(f"\n{len(faults) - bad}/{len(faults)} faults pass the offline checks")
    print("sealed key sha256:", hashlib.sha256(SEALED.read_bytes()).hexdigest())
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())

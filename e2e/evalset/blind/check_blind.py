"""Offline checks for the blind fault set. Needs no AWS, Terraform, CDK or Pulumi.

    python e2e/evalset/blind/check_blind.py

Loads the faults the way the harness does (catalog.load(set="blind")): with the sealed answers
merged in memory for checking, and with none at all for recording (answers=False). Then:
  - the recording view holds nothing from the answer key,
and for every fault on its own IaC tool and on its Terraform twin:
  - catalog.check_fault and check_ports pass,
  - every edit anchor is found exactly once, revert restores the files exactly, the fix
    regexes match / don't match the injected text as the catalog requires,
  - the expected answer (the cause from the key, the expected fix) scores PASS with no
    failure classes, and so do the other fair fixes (b05 key taken off the queue, b07 more
    workers, b10 the missing SKU added); an unrelated IaC removal on a no-change fault and a
    kms:* grant on b05 do not,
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

SEALED = catalog.SEALED_KEY
GIVEAWAY = re.compile(r"deploy|release|roll(ed)? ?out|commit|merge|changed|change\b|since the|nobody|pushed|"
                      r"config(uration)? update|after (the|today)", re.I)


def load() -> list[tuple[str, dict]]:
    key = catalog.sealed_answers()
    out = []
    for f in catalog.load(set="blind", raw=True):
        d = dict(f.data)
        d["_expected_fix"] = key[f.id].get("expected_fix")
        out.append((f.app, d))
    missing = set(key) - {d["id"] for _, d in out}
    if missing:
        raise SystemExit(f"sealed key has faults the catalog doesn't: {sorted(missing)}")
    return out


def leaks(f: catalog.Fault, key: dict) -> list[str]:
    """Anything from the answer key in the fault as the recorder (and so the engines' side of
    the harness) gets it with answers=False."""
    text = json.dumps(f.data).lower()
    out = []
    if f.data.get("ground_truth") or f.data.get("kinds"):
        out.append("recording view has ground truth or kinds")
    for k in ("title",):
        if key.get(k) and key[k].lower() in text:
            out.append(f"recording view contains the sealed {k}")
    gt = key.get("ground_truth") or {}
    for snippet in [gt.get("root_cause", ""), gt.get("blamed_resource", "")]:
        if snippet and snippet.lower()[:60] in text:
            out.append("recording view contains sealed ground-truth text")
    return out


def diff_text(minus: list[str], plus: list[str], context: list[str] | None = None, hunk: str = "") -> str:
    return "\n".join(["--- a/x", "+++ b/x", f"@@ -1 +1 @@ {hunk}".rstrip()] + [" " + c for c in context or []]
                     + ["-" + x for x in minus] + ["+" + x for x in plus])


# Other fixes a right answer may give, and fixes that must not pass: (fault, tool, resource, diff, should_pass).
EXTRA = [
    ("b05", "terraform", "aws_sqs_queue.jobs",
     diff_text(["  kms_master_key_id          = aws_kms_key.jobs.arn"], []), True),
    ("b05", "pulumi", "jobs-queue", diff_text(["    kms_master_key_id=jobs_key.arn,"], []), True),
    ("b05", "terraform", "aws_iam_role_policy.task",
     diff_text([], ['        Action   = ["kms:*"]', "        Resource = \"*\""]), False),
    ("b07", "terraform", "var.worker_count",
     diff_text(["  default = 4"], ["  default = 8"], ["  type        = number"], 'variable "worker_count" {'), True),
    ("b07", "cloudformation", "WorkerCount",
     diff_text(["    Default: 4"], ["    Default: 8"], ["  WorkerCount:", "    Type: Number"]), True),
    ("b07", "cloudformation", "JobsQueue", diff_text(["      VisibilityTimeout: 60"], ["      VisibilityTimeout: 120"]), False),
    ("b10", "cdk", "CatalogTable",
     diff_text(['CATALOG_PRICES = {"sku-1": 5, "sku-2": 12, "sku-3": 30, "sku-4": 7, "sku-5": 99}'],
               ['CATALOG_PRICES = {"sku-1": 5, "sku-2": 12, "sku-3": 30, "sku-4": 7, "sku-5": 99, "sku-6": 10}']), True),
    ("b10", "terraform", "aws_lambda_function.enrich", diff_text(["  timeout       = 30"], ["  timeout       = 60"]), False),
]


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
    old_edits = {(e["file"], e["after"]) for f in catalog.load(raw=True)
                 for ph in f.data["phases"] for e in ph.get("edits", [])}
    old_edits |= {(e["file"], e["after"]) for f in catalog.load(raw=True)
                  for port in (f.data.get("ports") or {}).values() for ph in port.get("phases", []) for e in ph.get("edits", [])}
    faults = load()
    key = catalog.sealed_answers()
    sealed_view = {f.id: f for f in catalog.load(set="blind", answers=False)}
    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        for i, (app, d) in enumerate(faults):
            exp = d.pop("_expected_fix")
            probs = catalog.check_ports(d)
            probs += leaks(sealed_view[d["id"]], key[d["id"]])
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
            for fid, tool, res, diff, should in EXTRA:
                if fid != d["id"]:
                    continue
                f = catalog.Fault(app, catalog.resolve(d, tool), d)
                ans = {**expected_answer(f, exp), "iac_fix": {"resource": res, "diff": diff, "status": "ok"}}
                r = score.score_one(f.data, ans, {"iac": tool, "mode": "offline", "app": app})
                ok = r["verdict"] == "PASS" and not r["classes"]
                if ok != should:
                    probs.append(f"[{tool}] other fix on {res} scores {r['verdict']} {r['classes']}, expected "
                                 f"{'PASS' if should else 'not PASS'}")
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

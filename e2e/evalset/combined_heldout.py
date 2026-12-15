"""Faults that are not in the catalog, written after the combined engine's
need rules and before it was run on them, to see how the rules do on changes
they weren't shaped around. Small (10 cases) and written by the same author as
the rules, so it is a sanity check, not an accuracy number.

    python e2e/evalset/combined_heldout.py
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent))

import catalog

from cloudctl.debug.combined import investigate, to_result
from cloudctl.debug.spg.model import OUT_OF_BAND, Delta
from cloudctl.debug.trace import flowmap

CASES = [
    {"id": "h01", "app": "orders", "iac": "terraform",
     "edits": [("messaging.tf", "visibility_timeout_seconds = 30", "visibility_timeout_seconds = 5")],
     "symptom": "Since this morning's deploy, some orders are processed twice and customers get two confirmation "
                "notifications.",
     "expect": {"resource": r"aws_sqs_queue\.orders$", "direction": "revert_change"}},
    {"id": "h02", "app": "orders", "iac": "terraform",
     "edits": [("lambda.tf", "      TABLE_NAME = aws_dynamodb_table.orders.name\n      QUEUE_URL",
                "      TABLE_NAME = \"${var.prefix}-order\"\n      QUEUE_URL")],
     "symptom": "After the deploy, POST /orders returns 500 for every request.",
     "expect": {"resource": r"aws_lambda_function\.api$", "direction": "revert_change"}},
    {"id": "h03", "app": "pipeline", "iac": "cloudformation",
     "edits": [("template.yaml", "          - Sid: ReadLimit\n            Effect: Allow\n            Action: [ssm:GetParameter]\n"
                "            Resource: !Sub arn:${AWS::Partition}:ssm:${AWS::Region}:${AWS::AccountId}:parameter/${Prefix}/*\n", "")],
     "symptom": "Every upload fails validation since the last deploy.",
     "expect": {"resource": r"^ValidatePolicy$", "direction": "revert_change"}},
    {"id": "h04", "app": "orders", "iac": "cdk",
     "edits": [("orders_stack.py", '"BUS_NAME": orders_bus.event_bus_name,', '"BUS_NAME": f"{prefix}-bus-old",')],
     "symptom": "Orders complete, but no confirmation notifications go out since today's deploy.",
     "expect": {"resource": r"^WorkerFunction$", "direction": "revert_change"}},
    {"id": "h05", "app": "worker", "iac": "pulumi",
     "edits": [("__main__.py", '    to_port=443,\n    cidr_ipv4="0.0.0.0/0",', '    to_port=443,\n    cidr_ipv4="10.42.0.0/16",')],
     "symptom": "Since the deploy, jobs pile up and nothing gets processed, though the workers are running.",
     "expect": {"resource": r"worker-https-egress", "direction": "revert_change"}},
    {"id": "h06", "app": "orders", "iac": "cloudformation",
     "edits": [("template.yaml", "RouteKey: POST /orders", "RouteKey: POST /order")],
     "symptom": "Customers get 404 Not Found from POST /orders since the release.",
     "expect": {"resource": r"^CreateOrderRoute$", "direction": "revert_change"}},
    {"id": "h07", "app": "pipeline", "iac": "terraform",
     "drift": [("aws_lambda_function.validate", "handler", "validate.handler", "validate.main")],
     "symptom": "Nobody deployed anything, but every upload has failed for the last hour.",
     "expect": {"resource": r"aws_lambda_function\.validate$", "direction": "reapply_iac"}},
    {"id": "h08", "app": "orders", "iac": "terraform",
     "drift": [("aws_lambda_function.worker", "timeout", 10, 1)],
     "symptom": "No deploy today, but orders are stuck PENDING and the dead-letter queue is filling up.",
     "expect": {"resource": r"aws_lambda_function\.worker$", "direction": "reapply_iac"}},
    {"id": "h09", "app": "pipeline", "iac": "cdk",
     "edits": [("config.py", "LOG_RETENTION = logs.RetentionDays.ONE_DAY", "LOG_RETENTION = logs.RetentionDays.ONE_WEEK"),
               ("pipeline_stack.py", "            memory_size=256,", "            memory_size=512,")],
     "symptom": "Uploads feel slower today.",
     "expect": {"no_cause": True}},
    {"id": "h10", "app": "worker", "iac": "terraform",
     "edits": [("network.tf", "  from_port         = 443\n  to_port           = 443",
                "  from_port         = 8443\n  to_port           = 8443")],
     "symptom": "Something is wrong with the worker since yesterday.",
     "expect": {"resource": r"aws_vpc_security_group_egress_rule\.worker_https", "direction": "revert_change"}},
]


def run_case(c: dict, tmp: Path) -> dict:
    base = catalog.copy_app(c["app"], tmp / "base", c["iac"])
    inj = catalog.copy_app(c["app"], tmp / "inj", c["iac"])
    for rel, before, after in c.get("edits", []):
        p = inj / rel
        t = p.read_text(encoding="utf-8")
        assert before in t, f"{c['id']}: edit text not found in {rel}"
        p.write_text(t.replace(before, after, 1), encoding="utf-8")
    drift = [Delta(a, s, b, v, OUT_OF_BAND, source="live drift (synthetic)") for a, s, b, v in c.get("drift", [])]
    v = investigate(inj, c["symptom"], baseline=base, drift=drift)
    fm = flowmap.from_source(inj)
    res = to_result(v, fm.rtypes)
    exp = c["expect"]
    applies = None
    if v.patch:
        work = tmp / "apply"
        shutil.copytree(inj, work)
        subprocess.run(["git", "init", "-q"], cwd=work, check=True)
        (tmp / "fix.diff").write_text(v.patch, encoding="utf-8")
        applies = subprocess.run(["git", "apply", str(tmp / "fix.diff")], cwd=work, capture_output=True).returncode == 0
    if exp.get("no_cause"):
        ok = not v.causes and not v.patch
        why = "no cause, no fix" if ok else f"blamed {[c2.address for c2 in v.causes]}"
    else:
        top = v.causes[0] if v.causes else None
        res_ok = bool(top and re.search(exp["resource"], top.resource))
        dir_ok = bool(top and top.fix and top.fix.direction == exp["direction"])
        edit_ok = (exp["direction"] != "revert_change") or bool(applies)
        no_edit = exp["direction"] != "reapply_iac" or not v.patch
        ok = res_ok and dir_ok and edit_ok and no_edit
        why = (f"top {top.address if top else None} ({top.need.kind if top else '-'}, level {top.need.level if top else '-'}), "
               f"fix {top.fix.direction if top and top.fix else None}, patch applies {applies}")
    return {"id": c["id"], "iac": c["iac"], "ok": ok, "confidence": v.confidence, "why": why,
            "root_cause": res.get("root_cause", "")}


def main() -> int:
    rows = []
    for c in CASES:
        with tempfile.TemporaryDirectory() as t:
            try:
                rows.append(run_case(c, Path(t)))
            except Exception as exc:  # noqa: BLE001
                rows.append({"id": c["id"], "iac": c["iac"], "ok": False, "confidence": "-", "why": repr(exc)[:200],
                             "root_cause": ""})
    print("NOT AN ACCURACY NUMBER: 10 cases written by the rules' author, with an untouched copy as the "
          "previous IaC. A sanity check only.\n")
    print(f"held-out: {sum(r['ok'] for r in rows)}/{len(rows)} right\n")
    for r in rows:
        print(f"{r['id']} {r['iac']:15} {'OK  ' if r['ok'] else 'MISS'} {r['confidence']:6} {r['why']}")
    if "-v" in sys.argv:
        for r in rows:
            print(f"\n{r['id']}: {r['root_cause']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

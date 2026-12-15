"""False-alarm check: changes that AWS semantics say are harmless at the practice load.

The list was written before running it. Each change is applied to the healthy snapshot;
the solver should stay quiet. This checks false alarms only; it says nothing about
whether a real fault would be caught.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from cloudctl.solver.diagnose import diagnose  # noqa: E402
from cloudctl.solver.hcl_snapshot import snapshot_from_terraform  # noqa: E402
from run_practice import APP, metrics_for  # noqa: E402

LOAD = {"rps": 5, "get_ratio": 0.3}


def change(snap, name):
    r = snap.resources
    if name == "worker timeout 10 -> 60":
        r["aws_lambda_function.worker"].attrs["timeout"] = 60
    elif name == "api reserved concurrency unset -> 50":
        r["aws_lambda_function.api"].attrs["reserved_concurrency"] = 50
    elif name == "queue visibility 30 -> 120":
        r["aws_sqs_queue.orders"].attrs["visibility_timeout"] = 120
    elif name == "queue delay 0 -> 5 s":
        r["aws_sqs_queue.orders"].attrs["delay_seconds"] = 5
    elif name == "stage throttle 30 -> 20 rps":
        r["aws_apigatewayv2_stage.default"].attrs["rate_limit"] = 20.0
    elif name == "worker memory 256 -> 1024":
        r["aws_lambda_function.worker"].attrs["memory"] = 1024
    elif name == "extra worker IAM statement (GetItem on table)":
        pol = r["aws_iam_role_policy.worker"].attrs["statements"]
        pol.append({"Sid": "ReadOrders", "Effect": "Allow", "Action": ["dynamodb:GetItem"],
                    "Resource": r["aws_dynamodb_table.orders"].attrs["arn"]})
    elif name == "table on-demand -> provisioned 100/100":
        r["aws_dynamodb_table.orders"].attrs.update(billing_mode="PROVISIONED", rcu=100, wcu=100)
    elif name == "notifier env gets an unused extra var":
        r["aws_lambda_function.notifier"].attrs["env"]["LOG_LEVEL"] = "debug"
    elif name == "account concurrency 1000 -> 100":
        snap.account["lambda_concurrency_limit"] = 100
    else:
        raise KeyError(name)


NAMES = ["worker timeout 10 -> 60", "api reserved concurrency unset -> 50", "queue visibility 30 -> 120",
         "queue delay 0 -> 5 s", "stage throttle 30 -> 20 rps", "worker memory 256 -> 1024",
         "extra worker IAM statement (GetItem on table)", "table on-demand -> provisioned 100/100",
         "notifier env gets an unused extra var", "account concurrency 1000 -> 100"]


def main():
    targets = json.loads((HERE / "targets.json").read_text())
    base = snapshot_from_terraform(APP)
    rows = []
    for n in NAMES:
        s = snapshot_from_terraform(APP)
        change(s, n)
        for mode, b in (("solver only", None), ("with history", base)):
            rep = diagnose(s, metrics_for(LOAD), targets, baseline=b)
            rows.append({"change": n, "mode": mode, "quiet": rep.healthy, "failing": rep.failing, "answer": rep.answer})
    (HERE / "benign_results.json").write_text(json.dumps(rows, indent=1))
    for r in rows:
        print(("quiet " if r["quiet"] else "ALARM ") + r["mode"].ljust(13) + r["change"], r["failing"] or "")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Coverage sweep: while the fault is live, call cctl's own read tools for every
resource in the Terraform state, with CLOUDCTL_RECORD set, so a later replay can
answer reads the live run didn't happen to make. No model calls, no writes.

  CLOUDCTL_RECORD=sweep.jsonl python sweep.py --state terraform.tfstate --region us-east-1 --symptom "..."

Run with the Python that has cctl installed (the harness does this for you).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

# Terraform type -> (cctl service_type, attribute holding the name)
TYPES = {
    "aws_lambda_function": ("lambda", "function_name"),
    "aws_dynamodb_table": ("dynamodb", "name"),
    "aws_sqs_queue": ("sqs", "name"),
    "aws_sns_topic": ("sns", "name"),
    "aws_s3_bucket": ("s3", "bucket"),
    "aws_sfn_state_machine": ("stepfunctions", "name"),
    "aws_cloudwatch_event_rule": ("eventbridge", "name"),
    "aws_ssm_parameter": ("ssm", "name"),
    "aws_ecs_service": ("ecs", "name"),
    "aws_apigatewayv2_api": ("api_gateway", "name"),
    "aws_iam_role": ("iam", "name"),
}

# service_type -> (namespace, [(metric, stat)], dimension builder)
METRICS = {
    "lambda": ("AWS/Lambda", [("Errors", "Sum"), ("Throttles", "Sum"), ("Invocations", "Sum"),
                              ("Duration", "Maximum"), ("ConcurrentExecutions", "Maximum")],
               lambda a: {"FunctionName": a["function_name"]}),
    "sqs": ("AWS/SQS", [("ApproximateNumberOfMessagesVisible", "Maximum"), ("ApproximateAgeOfOldestMessage", "Maximum"),
                        ("NumberOfMessagesReceived", "Sum"), ("NumberOfMessagesDeleted", "Sum"),
                        ("NumberOfMessagesSent", "Sum")],
            lambda a: {"QueueName": a["name"]}),
    "dynamodb": ("AWS/DynamoDB", [("ThrottledRequests", "Sum"), ("WriteThrottleEvents", "Sum"),
                                  ("ReadThrottleEvents", "Sum"), ("ConsumedWriteCapacityUnits", "Sum"),
                                  ("ConsumedReadCapacityUnits", "Sum"), ("UserErrors", "Sum"), ("SystemErrors", "Sum")],
                 lambda a: {"TableName": a["name"]}),
    "stepfunctions": ("AWS/States", [("ExecutionsFailed", "Sum"), ("ExecutionsStarted", "Sum"),
                                     ("ExecutionsSucceeded", "Sum"), ("ExecutionsTimedOut", "Sum")],
                      lambda a: {"StateMachineArn": a["arn"]}),
    "ecs": ("AWS/ECS", [("CPUUtilization", "Average"), ("MemoryUtilization", "Average")],
            lambda a: {"ClusterName": a["cluster"].rsplit("/", 1)[-1], "ServiceName": a["name"]}),
    "api_gateway": ("AWS/ApiGateway", [("4xx", "Sum"), ("5xx", "Sum"), ("Count", "Sum"), ("Latency", "Maximum")],
                    lambda a: {"ApiId": a["id"]}),
    "eventbridge": ("AWS/Events", [("Invocations", "Sum"), ("TriggeredRules", "Sum"), ("FailedInvocations", "Sum"),
                                   ("MatchedEvents", "Sum")],
                    lambda a: {"RuleName": a["name"]}),
}


def resources(state_path: str) -> list[tuple[str, str, dict]]:
    st = json.load(open(state_path, encoding="utf-8"))
    out = []
    for r in st.get("resources", []):
        if r.get("mode") != "managed" or r["type"] not in TYPES:
            continue
        svc, attr = TYPES[r["type"]]
        for inst in r.get("instances", []):
            a = inst.get("attributes") or {}
            if a.get(attr):
                out.append((svc, a[attr], a))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", required=True)
    ap.add_argument("--region", required=True)
    ap.add_argument("--symptom", default="")
    ap.add_argument("--minutes", type=int, default=60)
    a = ap.parse_args()
    if not os.environ.get("CLOUDCTL_RECORD"):
        sys.exit("set CLOUDCTL_RECORD to the file the sweep should write")
    from cloudctl.mcp.tools import debug as t  # noqa: PLC0415

    region, m = a.region, a.minutes
    calls: list[tuple[str, object]] = [
        ("list_resources", lambda: t.list_resources("", None, region)),
        ("get_dependency_graph", lambda: t.get_dependency_graph(None, region)),
        ("get_traces", lambda: t.get_traces(None, region, m)),
    ]
    if a.symptom:
        calls.append(("get_event_timeline", lambda: t.get_event_timeline(a.symptom, None, region, m)))
    seen_types = set()
    for svc, name, attrs in resources(a.state):
        if svc not in seen_types:
            seen_types.add(svc)
            calls.append((f"list_resources {svc}", lambda s=svc: t.list_resources(s, None, region)))
        calls += [
            (f"get_service_config {name}", lambda s=svc, n=name: t.get_service_config(s, n, None, region)),
            (f"search_cloudtrail {name}", lambda n=name: t.search_cloudtrail(n, None, region)),
            (f"get_prior_config {name}", lambda s=svc, n=name: t.get_prior_config(n, s, None, region)),
            (f"get_deployment_info {name}", lambda s=svc, n=name: t.get_deployment_info(n, s, None, region)),
        ]
        if svc in ("lambda", "ecs", "stepfunctions", "api_gateway"):
            calls.append((f"tail_logs {name}", lambda n=name: t.tail_logs(n, m, None, region, 200)))
        if svc in METRICS:
            ns, mets, dims = METRICS[svc]
            try:
                d = dims(attrs)
            except (KeyError, AttributeError):
                d = None
            for metric, stat in mets if d else []:
                calls.append((f"query_metrics {name} {metric}",
                              lambda ns=ns, mt=metric, d=d, st=stat: t.query_metrics(ns, mt, d, None, region, m, st)))
    t0, ok, bad = time.time(), 0, []
    for label, fn in calls:
        try:
            fn()
            ok += 1
        except Exception as exc:  # noqa: BLE001
            bad.append(f"{label}: {type(exc).__name__}")
    print(json.dumps({"calls": len(calls), "ok": ok, "failed": bad, "seconds": round(time.time() - t0, 1)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())

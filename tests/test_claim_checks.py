"""Claim checks: every claim in a report is checked against what cctl read,
contradicted ones are removed, unbacked ones flagged, and confidence follows."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from cloudctl.debug.claims import check_report
from cloudctl.debug.claims.aws import AwsReader
from cloudctl.debug.claims.check import has_fact
from cloudctl.debug.claims.extract import clauses, extract, sentences

NOW = datetime(2026, 12, 3, 19, 25, tzinfo=timezone.utc)

W02_RC = ("The worker security group sg-069b4eb336a37e7da has a single egress rule allowing TCP port 80 "
          "instead of TCP port 443. Deployed by Terraform (ModifySecurityGroupRules at 19:14:39Z), this blocks "
          "all HTTPS calls to SQS/DynamoDB/AWS APIs, silently killing workers after the last successful job at "
          "19:14:34Z.")

FETCHED = {
    "aws_read:service=ec2|operation=describe_security_group_rules": {
        "SecurityGroupRules": [{"GroupId": "sg-069b4eb336a37e7da", "IsEgress": True, "FromPort": 80, "ToPort": 80}]},
    "cloudtrail:ModifySecurityGroupRules": [{"EventName": "ModifySecurityGroupRules", "EventTime": "2026-12-03T19:14:39Z"}],
    "tail_logs:filter_pattern=job|resource_hint=/ecs/app-worker": {
        "events": [{"time": "2026-12-03T19:14:34Z", "event": "processed job 41"}]},
}


def ecs_reader(running=4, desired=4, stopped=()):
    def read(svc, op, params):
        if op == "list_clusters":
            return {"clusterArns": ["arn:aws:ecs:us-east-1:1:cluster/app"]}
        if op == "list_services":
            return {"serviceArns": ["arn:aws:ecs:us-east-1:1:service/app/app-worker",
                                    "arn:aws:ecs:us-east-1:1:service/app/app-api"]}
        if op == "describe_services":
            assert params["services"] == ["arn:aws:ecs:us-east-1:1:service/app/app-worker"]
            return {"services": [{"serviceName": "app-worker", "runningCount": running,
                                  "desiredCount": desired, "serviceArn": "svc/app-worker"}]}
        if op == "list_tasks":
            return {"taskArns": [f"t{i}" for i in range(len(stopped))]}
        if op == "describe_tasks":
            return {"tasks": [{"stoppedAt": at, "stoppedReason": why} for at, why in stopped]}
        if op == "describe_auto_scaling_groups":
            return {"AutoScalingGroups": []}
        return {}
    return AwsReader(read)


def report(**kw):
    base = {"root_cause": W02_RC, "confidence": "HIGH", "evidence": [],
            "resources_investigated": ["app-worker (ECS service)", "app-worker-sg (security group)"]}
    base.update(kw)
    return base


# ── splitting and kinds ──────────────────────────────────────────────────────

def test_sentences_and_clauses_keep_parentheses_and_dotted_tokens():
    s = sentences(W02_RC)
    assert len(s) == 2
    parts = [c for _, c in clauses(s[1])]
    assert parts[0] == "Deployed by Terraform (ModifySecurityGroupRules at 19:14:39Z)"
    assert parts[-1].startswith("silently killing workers")
    assert sentences("Timeout is 3.00 s in worker.py. Next one.") == ["Timeout is 3.00 s in worker.py.", "Next one."]


def test_kinds():
    kinds = {c.text[:20]: (c.kind, c.subject) for c in extract(report(evidence=[
        "Zero 'processed job' log entries exist after 19:14:39Z",
        "DynamoDB WriteThrottleEvents = 0 datapoints",
        "Lambda timeout reduced from 30 to 3",
        "orders stay PENDING"]), has_fact)}
    assert kinds["silently killing wor"] == ("workload", "worker")
    assert kinds["Zero 'processed job'"] == ("absence", "processed job")
    assert kinds["Lambda timeout reduc"][0] == "change"
    assert kinds["orders stay PENDING"][0] == "inference"
    assert kinds["DynamoDB WriteThrottl"[:20]][0] == "absence"


def test_stop_processing_is_not_a_workload_claim():
    c = extract({"root_cause": "Workers stop processing jobs after the change."}, has_fact)[0]
    assert c.kind != "workload"


# ── workload claims ──────────────────────────────────────────────────────────

def test_killed_workers_refuted_when_all_running_and_none_stopped():
    r = report()
    fetched = dict(FETCHED)
    rec = check_report(r, fetched, reader=ecs_reader(), now=NOW)
    assert "killing workers" not in r["root_cause"]
    assert r["root_cause"].endswith("this blocks all HTTPS calls to SQS/DynamoDB/AWS APIs.")
    assert r["root_cause"].startswith("The worker security group sg-069b4eb336a37e7da")
    assert r["confidence"] == "MEDIUM"
    assert "contradicted" in rec["confidence"]["reason"]
    assert rec["removed_from_root_cause"][0]["why"].startswith("app-worker: 4/4 running")
    # the reads that refuted it are part of the fetched data now
    assert any(k.startswith("claim_check:aws_read:ecs:describe_services") for k in fetched)


def test_killed_workers_supported_when_tasks_stopped_in_window():
    r = report()
    rec = check_report(r, dict(FETCHED), reader=ecs_reader(
        running=2, stopped=[("2026-12-03T19:16:00Z", "Essential container in task exited")]), now=NOW)
    assert "killing workers" in r["root_cause"]
    assert r["confidence"] == "HIGH"
    w = [c for c in rec["checks"] if c["claim"]["kind"] == "workload"][0]
    assert w["status"] == "supported" and "Essential container" in w["why"]


def test_stops_before_the_window_do_not_count():
    r = report()
    check_report(r, dict(FETCHED), reader=ecs_reader(
        stopped=[("2026-12-03T16:00:00Z", "Scaling activity")]), now=NOW)
    assert "killing workers" not in r["root_cause"]


def test_no_long_running_workload_falls_back_to_the_logs():
    # A function's "crash" is one run failing: its log lines back it.
    r = {"root_cause": "Policy denies receipts/*. Worker crashes at worker.py line 39 with AccessDenied.",
         "confidence": "HIGH", "evidence": [], "resources_investigated": ["fn-worker (Lambda)"]}
    fetched = {"tail_logs:x": {"events": [{"event": "AccessDenied at worker.py line 39"}]}}
    rec = check_report(r, fetched, reader=ecs_reader(), now=NOW)
    w = [c for c in rec["checks"] if c["claim"]["kind"] == "workload"][0]
    assert w["status"] == "supported" and "no long-running workload" in w["why"]
    assert r["confidence"] == "HIGH" and "crashes" in r["root_cause"]


def test_without_a_reader_a_workload_claim_is_not_checkable_and_nothing_changes():
    r = report()
    rec = check_report(r, dict(FETCHED), reader=None, now=NOW)
    w = [c for c in rec["checks"] if c["claim"]["kind"] == "workload"][0]
    assert w["status"] == "not_checkable"
    assert r["root_cause"] == W02_RC and r["confidence"] == "HIGH"


def test_refuted_opening_claim_keeps_text_and_goes_low():
    r = report(root_cause="The worker tasks were killed by the OOM killer. Memory limit is 512.")
    check_report(r, {"x": {"memory": 512}}, reader=ecs_reader(), now=NOW)
    assert r["root_cause"].startswith("The worker tasks were killed")
    assert r["confidence"] == "LOW"


# ── absence claims ───────────────────────────────────────────────────────────

def _log_reader(lines):
    def tail(hint, minutes, pattern):
        return {"events": [{"time": t, "event": m} for t, m in lines]}
    return AwsReader(lambda *a: {}, tail)


def test_absence_refuted_by_a_search_that_finds_it_after_the_time():
    ev = ["SG egress allows 80 only on sg-069b4eb336a37e7da",
          "Zero 'processed job' log entries exist after 19:14:39Z in the window",
          "Last 'processed job' at 19:14:34Z"]
    r = report(evidence=ev, root_cause_evidence=[0, 1, 2])
    fetched = dict(FETCHED)
    check_report(r, fetched, reader=_log_reader([("2026-12-03T19:20:01Z", "processed job 52")]), now=NOW)
    assert r["refuted_claims"][0]["claim"] == ev[1]
    assert "19:20:01" in r["refuted_claims"][0]["why"]
    assert r["evidence"] == [ev[0], ev[2]]
    assert r["root_cause_evidence"] == [0, 1]
    assert any(k.startswith("claim_check:tail_logs:/ecs/app-worker") for k in fetched)


def test_absence_supported_by_a_search_that_finds_none_after():
    ev = ["Zero 'processed job' log entries exist after 19:14:39Z"]
    r = report(evidence=ev)
    rec = check_report(r, dict(FETCHED), reader=_log_reader([("2026-12-03T19:14:34Z", "processed job 41")]), now=NOW)
    a = [c for c in rec["checks"] if c["claim"]["kind"] == "absence"][0]
    assert a["status"] == "supported"
    assert r["evidence"] == ev


def test_absence_nothing_could_search_is_flagged_unverified():
    ev = ["No 'retry exhausted' entries appear in the logs"]
    r = report(evidence=ev)
    rec = check_report(r, dict(FETCHED), reader=_log_reader([]), now=NOW)
    a = [c for c in rec["checks"] if c["claim"]["kind"] == "absence"][0]
    assert a["status"] == "unbacked"
    assert r["unverified_claims"] == ev and r["evidence"] == []


def test_unbacked_absence_in_root_cause_lowers_confidence_once():
    rc = "Port 80 instead of 443 on sg-069b4eb336a37e7da, and no 'retry exhausted' entries were logged."
    r = report(root_cause=rc)
    rec = check_report(r, dict(FETCHED), reader=_log_reader([]), now=NOW)
    assert r["confidence"] == "MEDIUM" and "not backed" in rec["confidence"]["reason"]
    # ... but not twice when the untraced-claims rule already lowered it
    r = report(root_cause=rc, confidence="MEDIUM",
               confidence_override_reason="Confidence weakened from HIGH to MEDIUM: 1 of 3 root-cause claim(s) could not be traced")
    check_report(r, dict(FETCHED), reader=_log_reader([]), now=NOW)
    assert r["confidence"] == "MEDIUM"


def test_absence_scoped_to_baseline_or_a_metric_is_not_checkable():
    r = report(evidence=["zero errors in baseline window", "WriteThrottleEvents = 0 datapoints"])
    rec = check_report(r, dict(FETCHED), reader=_log_reader([("2026-12-03T19:20:00Z", "errors")]), now=NOW)
    assert [c["status"] for c in rec["checks"] if c["claim"]["kind"] == "absence"] == ["not_checkable"] * 2


# ── change and fact claims ───────────────────────────────────────────────────

SPG = {"deltas": [{"id": "d1", "address": "aws_lambda_function.enrich", "setting": "timeout",
                   "before": "30", "after": "3"}]}


def test_change_backed_or_contradicted_by_the_iac_history():
    rec = check_report({"root_cause": "The enrich timeout was reduced from 30s to 3s.", "confidence": "HIGH"},
                       {}, spg=SPG)
    assert rec["checks"][0]["status"] == "supported" and "30 -> 3" in rec["checks"][0]["why"]
    r = {"root_cause": "Files are large. The enrich timeout was raised from 3s to 30s.", "confidence": "HIGH"}
    rec = check_report(r, {}, spg=SPG)
    assert [c["status"] for c in rec["checks"]][-1] == "refuted"
    assert r["root_cause"] == "Files are large." and r["confidence"] == "MEDIUM"


def test_change_about_another_resource_is_not_judged_by_an_unrelated_delta():
    rec = check_report({"root_cause": "The queue visibility timeout went from 3 to 30.", "confidence": "HIGH"},
                       {}, spg=SPG)
    assert rec["checks"][0]["status"] != "refuted"


def test_fact_with_no_trace_in_fetched_data_is_unbacked_but_left_to_provenance():
    r = report(root_cause="Port 80 on sg-0123456789abcdef0 was set at 11:11:11Z.")
    rec = check_report(r, dict(FETCHED), now=NOW)
    assert rec["checks"][0]["status"] == "unbacked"
    assert r["confidence"] == "HIGH"   # the provenance pass weighs facts; not counted twice


def test_saved_run_without_fetched_data_uses_the_provenance_record():
    r = report(root_cause="Introduced at 17:31:15Z. Policy grants arn:aws:s3:::bkt/invoices/*.",
               provenance=[{"claim": "get_role_policy allows only arn:aws:s3:::bkt/invoices/*", "evidence_keys": ["k1"]}],
               unsourced_claims=["Introduced at 17:31:15Z."])
    rec = check_report(r, None, now=NOW)
    assert [c["status"] for c in rec["checks"]] == ["unbacked", "supported"]


def test_no_root_cause_does_nothing():
    assert check_report({"confidence": "LOW"}, {}) is None


# ── the AWS reader ───────────────────────────────────────────────────────────

def test_aws_reader_auto_scaling_group():
    def read(svc, op, params):
        if op == "list_clusters":
            return {"clusterArns": []}
        if op == "describe_auto_scaling_groups":
            return {"AutoScalingGroups": [{"AutoScalingGroupName": "web-asg", "DesiredCapacity": 3,
                                           "Instances": [{"LifecycleState": "InService"}] * 2}]}
        if op == "describe_scaling_activities":
            return {"Activities": [{"Description": "Terminating EC2 instance: i-1", "EndTime": "2026-12-03T19:00:00Z"}]}
        return {}
    w = AwsReader(read).workloads("web")
    assert w == [{"id": "web-asg", "kind": "autoscaling_group", "running": 2, "desired": 3,
                  "stopped": [{"at": "2026-12-03T19:00:00Z", "reason": "Terminating EC2 instance: i-1"}],
                  "events": []}]


def test_aws_reader_read_errors_are_recorded_not_raised():
    def read(*a):
        raise RuntimeError("AccessDenied")
    rd = AwsReader(read)
    assert rd.workloads("worker") is None
    assert all("AccessDenied" in json.dumps(v) for v in rd.fetched.values())


# ── wiring ───────────────────────────────────────────────────────────────────

def test_debug_cmd_switch_and_errors(monkeypatch):
    from cloudctl.commands import debug_cmd
    monkeypatch.setenv("CLOUDCTL_CLAIM_CHECKS", "0")
    d = report()
    debug_cmd._check_claims(d, dict(FETCHED), None, None, "us-east-1")
    assert "claim_checks" not in d
    monkeypatch.setenv("CLOUDCTL_CLAIM_CHECKS", "offline")
    debug_cmd._check_claims(d, dict(FETCHED), None, None, "us-east-1")
    assert d["claim_checks"]["reader"] is None and d["root_cause"] == W02_RC
    import cloudctl.debug.claims as cl
    monkeypatch.setattr(cl, "check_report", lambda *a, **k: 1 / 0)
    d2 = report()
    debug_cmd._check_claims(d2, {}, None, None, "us-east-1")
    assert d2["claim_checks"]["error"].startswith("ZeroDivisionError")

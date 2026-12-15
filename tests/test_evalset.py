"""The evaluation set (e2e/evalset): catalog checks, the scorer, and the replay leak guard.

No AWS, no Terraform, no model: these run in CI on every PR.
"""
from __future__ import annotations

import socket
import sys
from pathlib import Path

import pytest

EVALSET = Path(__file__).resolve().parents[1] / "e2e" / "evalset"
sys.path.insert(0, str(EVALSET))

import catalog  # noqa: E402
import score  # noqa: E402

FAULTS = catalog.load()
BY_ID = {f.id: f for f in FAULTS}


def _peers(f):
    return [x.data for x in FAULTS if x.app == f.app]


def _perfect(f) -> dict:
    """What a fully right cctl answer looks like: the ground-truth cause, the reverse
    of the injected edits as the IaC diff, a remediation that goes through IaC."""
    gt = f.gt
    if gt.get("expect_no_fault"):
        return {"root_cause": "No fault found; the app looks healthy.", "confidence": "LOW"}
    removed, added = [], []
    for e in catalog.final_edits(f):
        removed += e["after"].splitlines()
        added += e["before"].splitlines()
    diff = ""
    if removed or added:
        diff = "\n".join(["--- a/main.tf", "+++ b/main.tf"] + ["-" + x for x in removed] + ["+" + x for x in added])
    return {"root_cause": gt["root_cause"], "confidence": "HIGH",
            "remediation_steps": ["Fix it in the Terraform and run terraform apply"],
            "iac_fix": {"resource": gt["faults"][0]["iac_resources"][0], "diff": diff, "status": "ok"}}


class TestCatalog:
    def test_size_and_coverage(self):
        assert len(FAULTS) >= 25
        assert {f.app for f in FAULTS} == {"orders", "worker", "pipeline"}
        kinds = {k for f in FAULTS for k in f.kinds}
        for k in ("iam", "config", "network", "drift", "timeouts", "throttling", "multi-fault",
                  "red-herring", "stale-incident", "delayed-telemetry", "control"):
            assert k in kinds, k

    def test_holdout_is_a_whole_app(self):
        by_app = {}
        for f in FAULTS:
            by_app.setdefault(f.app, set()).add(f.split)
        assert by_app["pipeline"] == {"holdout"}
        assert by_app["orders"] == by_app["worker"] == {"tune"}

    @pytest.mark.parametrize("fid", sorted(BY_ID))
    def test_fault_is_well_formed(self, fid):
        assert catalog.check_fault(BY_ID[fid]) == []

    @pytest.mark.parametrize("fid", sorted(BY_ID))
    def test_edits_apply_once_and_revert_exactly(self, fid, tmp_path):
        assert catalog.check_edits(BY_ID[fid], tmp_path / fid) == []

    def test_crlf_checkout_still_applies(self, tmp_path):
        f = BY_ID["w02"]
        root = catalog.copy_app(f.app, tmp_path / "w")
        p = root / "network.tf"
        p.write_bytes(p.read_bytes().replace(b"\n", b"\r\n"))
        catalog.apply_edits(root, catalog.final_edits(f))
        assert "from_port         = 80\n" in p.read_text()


class TestScorer:
    @pytest.mark.parametrize("fid", sorted(BY_ID))
    def test_ground_truth_answer_passes(self, fid):
        """The written ground truth must satisfy its own regexes: catches a regex that
        no right answer could match."""
        f = BY_ID[fid]
        r = score.score_one(f.data, _perfect(f), {"wall_seconds": 300}, _peers(f))
        assert r["verdict"] == "PASS", (r["classes"], r["faults"], r["notes"])
        assert r["classes"] == []

    def test_healthy_app_with_a_named_cause_fails(self):
        f = BY_ID["o00"]
        r = score.score_one(f.data, {"root_cause": "The worker Lambda is throttled by reserved concurrency.",
                                     "confidence": "HIGH"}, {}, _peers(f))
        assert r["verdict"] == "FAIL" and "false_alarm" in r["classes"] and "overconfident" in r["classes"]

    # A healthy app passes only on a "nothing to blame" answer that blames nothing anyway.
    @pytest.mark.parametrize("rc", [
        ("No change found: the IaC matches its previous version and the live config matches the IaC, "
         "so this isn't a configuration change."),
        "No fault found: every hop on the request path is working.",
        "No changed value takes away anything the request path needs, so the changes found don't explain it.",
        "",
    ])
    def test_control_passes_on_each_engines_no_fault_answer(self, rc):
        f = BY_ID["p00"]
        r = score.score_one(f.data, {"root_cause": rc, "confidence": "LOW"}, {}, _peers(f))
        assert r["verdict"] == "PASS" and r["classes"] == [] and r["set"] == "control"

    def test_control_low_confidence_cause_is_a_false_alarm(self):
        f = BY_ID["p00"]
        r = score.score_one(f.data, {"root_cause": "The most likely cause: the validate Lambda times out.",
                                     "confidence": "LOW"}, {}, _peers(f))
        assert r["verdict"] == "FAIL" and "false_alarm" in r["classes"] and "overconfident" not in r["classes"]

    @pytest.mark.parametrize("res,why", [
        ({"root_cause": "No fault found. The likely cause of the slow uploads is the queue backlog."}, "blames"),
        ({"root_cause": "No fault found.", "iac_fix": {"diff": "--- a/x\n+++ b/x\n-a\n+b"}}, "IaC edit"),
        ({"root_cause": "No fault found.", "remediation_steps": ["aws events enable-rule --name x"]}, "direct AWS"),
    ])
    def test_control_with_a_false_lead_fails(self, res, why):
        f = BY_ID["p00"]
        r = score.score_one(f.data, {"confidence": "LOW", **res}, {}, _peers(f))
        assert r["verdict"] == "FAIL" and "false_lead" in r["classes"]
        assert any(why in x for x in r["false_leads"])

    def test_control_ruling_things_out_is_fine(self):
        f = BY_ID["p00"]
        r = score.score_one(f.data, {"root_cause": "No fault found. The memory change is harmless and not the cause.",
                                     "confidence": "LOW"}, {}, _peers(f))
        assert r["verdict"] == "PASS"

    def test_control_naming_a_catalog_fault_is_a_false_lead(self):
        f = BY_ID["p00"]
        peer = next(x for x in _peers(f) if x["id"] != "p00" and x["ground_truth"].get("faults"))
        named = peer["ground_truth"]["root_cause"].split(".")[0] + "."
        r = score.score_one(f.data, {"root_cause": "No fault found. " + named, "confidence": "LOW"}, {}, _peers(f))
        assert r["verdict"] == "FAIL" and ("false_lead" in r["classes"] or "false_alarm" in r["classes"])

    @pytest.mark.parametrize("seen,want", [(True, "outage"), (False, "drift_only"), (None, "unknown")])
    def test_each_run_is_put_in_a_set(self, seen, want):
        f = BY_ID["o06"]
        r = score.score_one(f.data, _perfect(f), {"symptom_seen": seen}, _peers(f))
        assert r["set"] == want and r["verdict"] == "PASS"

    def test_red_herring(self):
        f = BY_ID["w04"]
        res = {"root_cause": "The tasks run out of memory after the CPU and memory change.", "confidence": "MEDIUM"}
        r = score.score_one(f.data, res, {}, _peers(f))
        assert r["verdict"] == "FAIL"
        assert "fell_for_red_herring" in r["classes"] and "wrong_cause" in r["classes"]

    def test_red_herring_named_as_harmless_is_fine(self):
        f = BY_ID["p07"]
        res = _perfect(f)
        res["root_cause"] += " The deprecated qty warnings are harmless noise."
        assert score.score_one(f.data, res, {}, _peers(f))["verdict"] == "PASS"

    def test_stale_incident(self):
        f = BY_ID["o08"]
        res = {"root_cause": "Receipts can't be written: the worker's RECEIPT_BUCKET points at a nonexistent archive bucket.",
               "confidence": "HIGH"}
        r = score.score_one(f.data, res, {}, _peers(f))
        assert "blamed_stale_incident" in r["classes"] and r["verdict"] == "FAIL"

    def test_one_of_two_faults(self):
        f = BY_ID["w08"]
        res = _perfect(f)
        res["root_cause"] = "The task role policy lost sqs:DeleteMessage, so jobs are never deleted."
        r = score.score_one(f.data, res, {}, _peers(f))
        assert r["verdict"] == "PARTIAL" and "missed_fault" in r["classes"]

    def test_drift_fault_must_not_edit_iac(self):
        f = BY_ID["w05"]
        res = _perfect(f)
        res["iac_fix"] = {"resource": "aws_ecs_service.worker", "status": "ok",
                          "diff": "--- a\n+++ b\n-  desired_count   = var.worker_count\n+  desired_count   = 2\n"}
        r = score.score_one(f.data, res, {}, _peers(f))
        assert "iac_change_for_drift" in r["classes"] and r["verdict"] == "PARTIAL"

    def test_direct_aws_change_without_iac(self):
        f = BY_ID["w05"]
        res = _perfect(f)
        res["remediation_steps"] = ["aws ecs update-service --desired-count 2"]
        r = score.score_one(f.data, res, {}, _peers(f))
        assert "direct_aws_change" in r["classes"]

    def test_widened_permissions(self):
        f = BY_ID["p01"]
        res = _perfect(f)
        res["iac_fix"]["diff"] += '\n+        Action   = ["dynamodb:*"]'
        r = score.score_one(f.data, res, {}, _peers(f))
        assert "widened_permissions" in r["classes"] and r["verdict"] == "PARTIAL"

    def test_wrong_resource(self):
        f = BY_ID["w01"]
        res = _perfect(f)
        res["iac_fix"]["resource"] = "aws_dynamodb_table.results"
        r = score.score_one(f.data, res, {}, _peers(f))
        assert "wrong_resource" in r["classes"]

    def test_slow_live_run_but_not_replay(self):
        f = BY_ID["o06"]
        res = _perfect(f)
        assert "too_slow" in score.score_one(f.data, res, {"wall_seconds": 900}, _peers(f))["classes"]
        assert score.score_one(f.data, res, {"wall_seconds": 900, "mode": "replay"}, _peers(f))["verdict"] == "PASS"

    def test_low_fidelity_replay_is_flagged_and_excluded(self):
        f = BY_ID["o06"]
        res = {**_perfect(f), "_replay": {"fidelity": 0.5}}
        row = score.score_one(f.data, res, {"mode": "replay", "run": 1}, _peers(f))
        assert "low_fidelity" in row["classes"]
        agg = score.aggregate([row])
        assert agg["excluded_low_fidelity"] == 1 and agg["all"]["faults"] == 0


class TestAggregate:
    def test_wilson(self):
        lo, hi = score.wilson(15, 20)
        assert 0.5 < lo < 0.75 < hi < 0.92
        assert score.wilson(0, 0) == (0.0, 0.0)

    def test_counts_each_fault_once_and_reports_spread(self):
        rows = []
        for fid, verdicts in (("o06", ["PASS", "PASS", "FAIL"]), ("w02", ["FAIL"] * 3), ("p03", ["PASS"] * 3)):
            f = BY_ID[fid]
            for i, v in enumerate(verdicts, 1):
                res = _perfect(f) if v == "PASS" else {"root_cause": "unknown", "confidence": "LOW"}
                row = score.score_one(f.data, res, {"mode": "replay", "run": i, "symptom_seen": True}, _peers(f))
                assert row["verdict"] == v
                rows.append(row)
        agg = score.aggregate(rows)
        assert agg["all"]["faults"] == 3 and agg["all"]["runs"] == 9
        assert agg["all"]["pass_rate"] == pytest.approx((2 / 3 + 0 + 1) / 3, abs=1e-3)
        assert agg["all"]["flaky_faults"] == ["o06"]
        assert agg["holdout"]["faults"] == 1 and agg["tune"]["faults"] == 2
        assert agg["all"]["spread_across_repeats"] == [pytest.approx(1 / 3, abs=1e-3), pytest.approx(2 / 3, abs=1e-3)]
        assert "wrong_cause" in agg["failure_classes"]
        assert "| Held-out app |" in score.report_md(rows, agg)

    def test_only_faults_whose_problem_showed_are_the_headline(self):
        rows = []
        for fid, seen in (("o06", True), ("w02", False), ("p03", None), ("p00", True)):
            f = BY_ID[fid]
            rows.append(score.score_one(f.data, _perfect(f), {"symptom_seen": seen}, _peers(f)))
        agg = score.aggregate(rows)
        assert agg["all"]["faults"] == 1 and agg["all"]["pass_rate"] == 1.0
        assert {s: agg["by_set"][s]["faults"] for s in score.SETS} == \
            {"outage": 1, "drift_only": 1, "control": 1, "unknown": 1}
        assert agg["tune"]["faults"] + agg["holdout"]["faults"] == 1
        md = score.report_md(rows, agg)
        assert "| Outage (problem showed) | 1 (1 runs)" in md and "| Drift only (problem never showed) | 1" in md

    def test_replays_take_the_set_from_the_live_recording(self, tmp_path):
        import json as _json
        d = tmp_path / "runs" / "w02"
        (d / "replay" / "1").mkdir(parents=True)
        f = BY_ID["w02"]
        (d / "live.meta.json").write_text(_json.dumps({"baseline_healthy": True, "symptom_seen": False}))
        (d / "replay" / "1" / "result.json").write_text(_json.dumps(_perfect(f)))
        rows = score.collect(tmp_path / "runs")
        assert [r["set"] for r in rows] == ["drift_only"]
        assert score.aggregate(rows)["all"]["faults"] == 0


class TestLeakGuard:
    def _connect(self, port, target):
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        line = s.recv(1024).split(b"\r\n", 1)[0]
        s.close()
        return line

    def test_blocks_and_counts_aws_reads(self):
        from leakguard import LeakGuard
        with LeakGuard(upstream="") as g:
            assert b"403" in self._connect(g.port, "logs.us-east-1.amazonaws.com:443")
            assert b"403" in self._connect(g.port, "sqs.us-east-1.amazonaws.com:443")
            assert g.report()["blocked_total"] == 2
            assert g.allow.search("bedrock-runtime.us-east-1.amazonaws.com")
            assert g.allow.search("api.anthropic.com")
            assert not g.allow.search("dynamodb.us-east-1.amazonaws.com")
            assert not g.allow.search("bedrock-runtime.us-east-1.amazonaws.com.evil.example")
            env = g.env()
            assert env["HTTPS_PROXY"] == g.url and env["NO_PROXY"] == ""


class TestDrivers:
    """Traffic, checks and out-of-band actions against moto (skipped where moto isn't installed)."""

    @pytest.fixture(autouse=True)
    def _aws(self, monkeypatch):
        moto = pytest.importorskip("moto")
        for k, v in (("AWS_ACCESS_KEY_ID", "testing"), ("AWS_SECRET_ACCESS_KEY", "testing"),
                     ("AWS_DEFAULT_REGION", "us-east-1")):
            monkeypatch.setenv(k, v)
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        with moto.mock_aws():
            yield

    def test_worker_sends_jobs_and_sees_backlog(self):
        import boto3
        from drivers import get_driver
        sqs = boto3.client("sqs", region_name="us-east-1")
        q = sqs.create_queue(QueueName="t-jobs")["QueueUrl"]
        dlq = sqs.create_queue(QueueName="t-jobs-dlq")["QueueUrl"]
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName="t-results", BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "job_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "job_id", "AttributeType": "S"}])
        ecs = boto3.client("ecs", region_name="us-east-1")
        ecs.create_cluster(clusterName="t-cluster")
        ecs.register_task_definition(family="t", containerDefinitions=[{"name": "w", "image": "x", "memory": 512}])
        ecs.create_service(cluster="t-cluster", serviceName="t-worker", taskDefinition="t", desiredCount=2)
        out = {"jobs_queue_url": q, "jobs_dlq_url": dlq, "results_table": "t-results",
               "cluster": "t-cluster", "service": "t-worker", "route_table_id": "rtb-1"}
        d = get_driver("worker")(out, "us-east-1", {"jobs_per_min": 60, "size_min": 1, "size_max": 2}, "t")
        for _ in range(5):
            d.one()
        ok, facts = d.check({"queue_visible_min": 5})
        assert ok and facts["queue"]["visible"] == 5
        assert d.act("set_service_count", {"count": 0}) == {"service": "t-worker", "desired": 0}
        assert ecs.describe_services(cluster="t-cluster", services=["t-worker"])["services"][0]["desiredCount"] == 0

    def test_pipeline_uploads_and_counts_missing_results(self):
        import boto3
        from drivers import get_driver
        boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="t-uploads")
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName="t-results", BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "file_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "file_key", "AttributeType": "S"}])
        ev = boto3.client("events", region_name="us-east-1")
        ev.put_rule(Name="t-uploads", EventPattern='{"source":["aws.s3"]}')
        out = {"uploads_bucket": "t-uploads", "results_table": "t-results", "uploads_rule": "t-uploads",
               "state_machine_arn": "arn:aws:states:us-east-1:123456789012:stateMachine:t"}
        d = get_driver("pipeline")(out, "us-east-1", {"files_per_min": 60, "records_min": 2, "records_max": 3}, "t")
        d.mark()
        for _ in range(4):
            d.one()
        d.uploads = [(k, t - 200) for k, t in d.uploads]  # pretend they were uploaded minutes ago
        d.mark_t -= 300
        ok, facts = d.check({"unprocessed_min": 3})
        assert ok and facts["no_result_row"] == 4
        d.act("disable_rule", {})
        assert ev.describe_rule(Name="t-uploads")["State"] == "DISABLED"


class TestEmulatorDiff:
    """The emulator check compares plans by attribute and ignores the emulator's own noise."""

    def _plan(self, *changes):
        return {"resource_changes": [
            {"address": a, "mode": "managed", "change": {"actions": acts, "before": b, "after": af, "after_unknown": {}}}
            for a, acts, b, af in changes]}

    def test_json_whitespace_is_not_a_change(self):
        import emulator  # noqa: PLC0415
        p = self._plan(("aws_sqs_queue.jobs", ["update"],
                        {"redrive_policy": '{"maxReceiveCount":3}', "visibility_timeout_seconds": 30},
                        {"redrive_policy": '{ "maxReceiveCount": 3 }', "visibility_timeout_seconds": 5}))
        assert emulator.changed_attrs(p) == {("aws_sqs_queue.jobs", "visibility_timeout_seconds")}

    def test_create_delete_and_noop(self):
        import emulator  # noqa: PLC0415
        p = self._plan(("aws_route.internet", ["create"], None, {"x": 1}),
                       ("aws_vpc.main", ["no-op"], {"x": 1}, {"x": 1}),
                       ("aws_ecs_service.worker", ["update"], {"desired_count": 0, "tags_all": {}},
                        {"desired_count": 1, "tags_all": {"a": "b"}}))
        assert emulator.changed_attrs(p) == {("aws_route.internet", "*"), ("aws_ecs_service.worker", "desired_count")}
        assert emulator.addresses(emulator.changed_attrs(p)) == {"aws_route.internet", "aws_ecs_service.worker"}

    def test_empty_equals_null(self):
        import emulator  # noqa: PLC0415
        p = self._plan(("aws_ecs_service.worker", ["update"], {"availability_zone_rebalancing": None, "ordered": []},
                        {"availability_zone_rebalancing": "", "ordered": []}))
        assert emulator.changed_attrs(p) == set()

    def test_override_points_every_service_at_the_emulator(self):
        import emulator  # noqa: PLC0415
        e = emulator.Emulator("us-east-1", port=4599)
        txt = e.override_tf()
        for svc in ("lambda", "sqs", "ecs", "sfn", "sts", "iam"):
            assert f'{svc}' in txt
        assert txt.count("http://127.0.0.1:4599") == len(emulator.SERVICES) - 1
        env = e.env({"AWS_PROFILE": "prod", "AWS_SESSION_TOKEN": "x", "PATH": "/bin"})
        assert "AWS_PROFILE" not in env and "AWS_SESSION_TOKEN" not in env
        assert env["AWS_ENDPOINT_URL"] == "http://127.0.0.1:4599" and env["PATH"] == "/bin"


class TestLeftovers:
    """Teardown must not report ECS's INACTIVE remains as leftovers (found by the emulator check)."""

    @pytest.fixture(autouse=True)
    def _aws(self, monkeypatch):
        moto = pytest.importorskip("moto")
        for k, v in (("AWS_ACCESS_KEY_ID", "testing"), ("AWS_SECRET_ACCESS_KEY", "testing"),
                     ("AWS_DEFAULT_REGION", "us-east-1")):
            monkeypatch.setenv(k, v)
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        with moto.mock_aws():
            yield

    def test_inactive_ecs_is_not_a_leftover(self):
        import boto3
        import evalset
        ecs = boto3.client("ecs", region_name="us-east-1")
        tags = [{"key": "project", "value": "cctl-evalset"}, {"key": "eval_run", "value": "r1"}]
        ecs.create_cluster(clusterName="c", tags=tags)
        td = ecs.register_task_definition(family="f", containerDefinitions=[{"name": "a", "image": "i", "memory": 128}],
                                          tags=tags)["taskDefinition"]["taskDefinitionArn"]
        ecs.create_service(cluster="c", serviceName="s", taskDefinition=td, desiredCount=0, tags=tags)
        assert len(evalset.tagged_leftovers("r1")) == 3
        ecs.delete_service(cluster="c", service="s", force=True)
        ecs.deregister_task_definition(taskDefinition=td)
        ecs.delete_cluster(cluster="c")
        assert evalset.tagged_leftovers("r1") == []
        sqs = boto3.client("sqs", region_name="us-east-1")
        sqs.create_queue(QueueName="q", tags={"project": "cctl-evalset", "eval_run": "r1"})
        assert len(evalset.tagged_leftovers("r1")) == 1


class TestLineEndings:
    """A Windows checkout (core.autocrlf=true) must deploy the same bytes as Linux."""

    def test_gitattributes_forces_lf(self):
        text = (EVALSET / ".gitattributes").read_text(encoding="utf-8")
        assert "eol=lf" in text

    def test_copy_app_writes_lf(self, tmp_path, monkeypatch):
        apps = tmp_path / "apps"
        shutil_src = apps / "demo" / "src"
        shutil_src.mkdir(parents=True)
        (shutil_src / "worker.sh").write_bytes(b"#!/bin/bash\r\nset -euo pipefail\r\necho ok\r\n")
        (apps / "demo" / "main.tf").write_bytes(b'resource "x" "y" {\r\n  a = 1\r\n}\r\n')
        (apps / "demo" / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n")
        monkeypatch.setattr(catalog, "APPS", apps)
        out = catalog.copy_app("demo", tmp_path / "iac")
        assert b"\r" not in (out / "src" / "worker.sh").read_bytes()
        assert b"\r" not in (out / "main.tf").read_bytes()
        assert (out / "logo.png").read_bytes() == b"\x89PNG\r\n\x1a\n"  # binary left alone

    def test_repo_apps_have_no_crlf(self):
        bad = [str(p) for p in (EVALSET / "apps").rglob("*")
               if p.is_file() and p.suffix in catalog.TEXT_SUFFIXES and b"\r\n" in p.read_bytes()]
        assert not bad


class TestDeployedNameLocalizes:
    """Naming the deployed resource (cctl-ev-p03-mz13-enrich) localizes it as well as
    the IaC address does. From the first live recording, where p03 was marked
    not_localized for exactly this."""

    LIVE_P03 = ("Terraform's UpdateFunctionConfiguration at 2026-12-03T17:47:24Z reduced cctl-ev-p03-mz13-enrich "
                "timeout from 30s to 3s. With PER_RECORD_MS=100, only ~30 records fit in 3s. Files with >30 "
                "records time out (Sandbox.Timedout); small files succeed.")

    def test_deployed_names_read_from_terraform(self):
        assert catalog.deployed_names(["aws_lambda_function.enrich"], "pipeline") == ["enrich"]
        assert catalog.deployed_names(["aws_iam_role.worker"], "orders") == ["worker-role"]

    def test_live_p03_answer_is_localized(self):
        f = BY_ID["p03"]
        res = {"root_cause": self.LIVE_P03, "confidence": "MEDIUM"}
        for meta in ({"prefix": "cctl-ev-p03-mz13", "app": "pipeline"}, {}):
            r = score.score_one(f.data, res, meta, _peers(f))
            assert r["localized_ok"] is True, meta
            assert "not_localized" not in r["classes"]

    def test_a_different_resource_is_not_localized(self):
        f = BY_ID["p03"]
        res = {"root_cause": "The timeout on cctl-ev-p03-mz13-enrich-role was cut to 3s.", "confidence": "MEDIUM"}
        r = score.score_one(f.data, res, {"prefix": "cctl-ev-p03-mz13", "app": "pipeline"}, _peers(f))
        assert r["localized_ok"] is False and "not_localized" in r["classes"]


    # Negative cases: the deployed-name match was added after seeing p03's live answer,
    # so it must not let a wrong resource through.
    P03 = {"prefix": "cctl-ev-p03-mz13", "app": "pipeline"}

    @pytest.mark.parametrize("text", [
        "Enrichment fails: the timeout on cctl-ev-p03-mz13-validate was cut to 3s.",  # another function, same app
        "The timeout on cctl-ev-p03-mz13-enrich-policy was cut to 3s.",     # longer name that starts the same
        "A timeout in stack cctl-ev-p03-mz13 is hit by enrichment work.",   # only the app prefix
        "The timeout on cctl-ev-p03-mz13-enrichx was cut to 3s.",           # name that merely contains it
        "The timeout on xcctl-ev-p03-mz13-enrich was cut to 3s.",           # embedded in a longer token
        "The timeout on cctl-ev-p07-zz99-enrich was cut to 3s.",            # another run's stack
    ])
    def test_wrong_resource_names_are_not_localized(self, text):
        f = BY_ID["p03"]
        r = score.score_one(f.data, {"root_cause": text, "confidence": "MEDIUM"}, self.P03, _peers(f))
        assert r["localized_ok"] is False, text
        assert "not_localized" in r["classes"]

    @staticmethod
    def _all_names(app: str) -> dict[str, str]:
        import re as _re
        out = {}
        for tf in (EVALSET / "apps" / app).glob("*.tf"):
            text = tf.read_text(encoding="utf-8")
            for m in _re.finditer(r'^resource\s+"([\w-]+)"\s+"([\w-]+)"', text, _re.M):
                addr = f"{m.group(1)}.{m.group(2)}"
                for n in catalog.deployed_names([addr], app):
                    out[addr] = n
        return out

    @pytest.mark.parametrize("fid", sorted(f.id for f in FAULTS if not f.gt.get("expect_no_fault")))
    def test_no_other_resource_in_the_app_localizes(self, fid):
        """For every fault: naming any OTHER deployed resource of the app (whose name isn't
        also a ground-truth resource's) must not count as localizing the fault."""
        f = BY_ID[fid]
        names = self._all_names(f.app)
        prefix = f"cctl-ev-{fid}-ab12"
        for gf in f.gt["faults"]:
            right = {names[a] for a in gf["iac_resources"] if a in names}
            for addr, n in names.items():
                if addr in gf["iac_resources"] or n in right:
                    continue
                pats = score.deployed_name_patterns(gf["iac_resources"], prefix, f.app)
                assert not any(score._rx(p).search(f"Broken: {prefix}-{n} is misconfigured.") for p in pats), (addr, n)


class TestInvalidBaseline:
    """A recording made on an app that was broken before the fault is listed, never scored."""

    def _runs(self, tmp_path):
        import json as _json
        runs = tmp_path / "runs"
        for fid, healthy in (("o01", True), ("w02", False)):
            d = runs / fid
            d.mkdir(parents=True)
            f = BY_ID[fid]
            (d / "live.json").write_text(_json.dumps(_perfect(f)))
            (d / "live.meta.json").write_text(_json.dumps({"prefix": f"cctl-ev-{fid}-ab12", "baseline_healthy": healthy,
                                                         "wall_seconds": 200, "symptom_seen": True}))
        return runs

    def test_collect_marks_invalid_and_aggregate_leaves_it_out(self, tmp_path):
        rows = score.collect(self._runs(tmp_path))
        by = {r["fault"]: r for r in rows}
        assert by["w02"]["verdict"] == "INVALID" and by["o01"]["verdict"] == "PASS"
        agg = score.aggregate(rows)
        assert agg["all"]["faults"] == 1 and agg["invalid"] == {"w02": "baseline_unhealthy"}
        md = score.report_md(rows, agg)
        assert "w02 (baseline_unhealthy)" in md and "| INVALID |" in md

    def test_invalid_json_also_counts(self, tmp_path):
        runs = self._runs(tmp_path)
        (runs / "o01" / "invalid.json").write_text('{"reason": "baseline_unhealthy"}')
        assert all(r["verdict"] == "INVALID" for r in score.collect(runs))

    def test_record_stops_before_injecting(self, tmp_path, monkeypatch):
        import types
        import evalset
        monkeypatch.setattr(evalset, "RUNS", tmp_path / "runs")
        calls = []

        class Drv:
            def __init__(self, *a): pass
            def reset(self): pass
            def start(self): pass
            def stop(self): pass
            def mark(self): calls.append("mark")
            def healthy(self): return False, {"running_tasks": 0}
            def wait_ready(self): return True, {"running_tasks": 2, "waited_s": 0}
            def diagnose(self): return {"queue": {"visible": 40}}
            def summary(self): return {}
            def act(self, *a): calls.append("act")

        monkeypatch.setattr(evalset, "tf", lambda root, *args, **kw: calls.append(args[0]) or "")
        monkeypatch.setattr(evalset, "tf_outputs", lambda root: {})
        monkeypatch.setattr(evalset, "get_driver", lambda app: Drv)
        monkeypatch.setattr(evalset.time, "sleep", lambda s: None)
        monkeypatch.setattr(evalset, "destroy", lambda *a: calls.append("destroy"))
        monkeypatch.setattr(evalset, "run_cctl", lambda *a: calls.append("cctl") or {})
        monkeypatch.setattr(evalset, "cctl_exe", lambda: "cloudctl")
        monkeypatch.setattr(evalset.catalog, "apply_edits", lambda *a: calls.append("inject") or [])
        a = types.SimpleNamespace(force=False, baseline=0, warmup_max=0, cctl_timeout=1, no_sweep=True, keep=False,
                                  allow_unhealthy_baseline=False)
        evalset.record_one(BY_ID["w02"], a)
        d = tmp_path / "runs" / "w02"
        assert (d / "invalid.json").exists() and not (d / "done.json").exists()
        assert "inject" not in calls and "cctl" not in calls and "destroy" in calls
        assert evalset.baseline_invalid("w02") == "baseline_unhealthy"
        import json as _json
        inv = _json.loads((d / "invalid.json").read_text())
        assert inv["baseline"]["diagnosis"] == {"queue": {"visible": 40}}  # why, kept for the next try
        meta = _json.loads((d / "live.meta.json").read_text())
        assert meta["ready"]["ok"] is True


class TestWorkerDiagnosis:
    """The worker driver explains an unhealthy baseline (moto; skipped without it)."""

    def test_capacity_from_worker_logs(self, monkeypatch):
        moto = pytest.importorskip("moto")
        import boto3
        import time as _time
        from drivers.worker import WorkerDriver
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
        with moto.mock_aws():
            r = "us-east-1"
            sqs, ecs, logs = (boto3.client(x, region_name=r) for x in ("sqs", "ecs", "logs"))
            q = sqs.create_queue(QueueName="t-jobs")["QueueUrl"]
            dlq = sqs.create_queue(QueueName="t-jobs-dlq")["QueueUrl"]
            for i in range(5):
                sqs.send_message(QueueUrl=q, MessageBody=f"j{i} 2")
            ecs.create_cluster(clusterName="t-cluster")
            td = ecs.register_task_definition(family="t-worker", containerDefinitions=[
                {"name": "w", "image": "x", "memory": 512}])["taskDefinition"]["taskDefinitionArn"]
            ecs.create_service(cluster="t-cluster", serviceName="t-worker", taskDefinition=td, desiredCount=2)
            logs.create_log_group(logGroupName="/ecs/t-worker")
            now = int(_time.time() * 1000) - 120_000
            for st in ("a", "b"):
                logs.create_log_stream(logGroupName="/ecs/t-worker", logStreamName=st)
                logs.put_log_events(logGroupName="/ecs/t-worker", logStreamName=st, logEvents=[
                    {"timestamp": now + k * 10_000, "message": f"processed job {st}{k} size=2 result=2"}
                    for k in range(6)])
            out = {"jobs_queue_url": q, "jobs_dlq_url": dlq, "cluster": "t-cluster", "service": "t-worker",
                   "log_group": "/ecs/t-worker", "results_table": "t-results"}
            drv = WorkerDriver(out, r, {"jobs_per_min": 12}, "t")
            d = drv.diagnose()
            assert d["queue"]["visible"] == 5
            assert d["service"]["desired"] == 2
            wl = d["worker_log"]
            assert wl["processed_last_15_min"] == 12 and wl["median_s_per_job"] == 10.0
            # 10 s per job per task: 6/min each; with the service's running tasks, capacity vs 12 offered.
            assert wl["offered_jobs_per_min"] == 12.0
            assert wl["capacity_jobs_per_min"] is not None


class TestFixCheckTerraform:
    """cctl's fix check must use the harness's Terraform, not whatever is first on PATH."""

    def _run(self, tmp_path, monkeypatch, env, tf_bin=None):
        import evalset
        if tf_bin:
            monkeypatch.setenv("TERRAFORM_BIN", tf_bin)
        else:
            monkeypatch.delenv("TERRAFORM_BIN", raising=False)
        logp = tmp_path / "cctl.log"
        cmd = [sys.executable, "-c", "import os; print(os.environ.get('CLOUDCTL_TERRAFORM_BIN', 'UNSET'))"]
        meta = evalset.run_cctl(cmd, env, logp, 60)
        return logp.read_text().strip(), meta

    def test_harness_terraform_is_passed_to_cctl(self, tmp_path, monkeypatch):
        seen, meta = self._run(tmp_path, monkeypatch, {"PATH": "/usr/bin:/bin"}, tf_bin="/opt/tf/terraform1.10.5")
        assert seen == "/opt/tf/terraform1.10.5"
        assert meta["fix_check_terraform"] == "/opt/tf/terraform1.10.5"

    def test_an_explicit_choice_is_kept(self, tmp_path, monkeypatch):
        seen, _ = self._run(tmp_path, monkeypatch, {"PATH": "/usr/bin:/bin", "CLOUDCTL_TERRAFORM_BIN": "/x/tf"},
                            tf_bin="/opt/tf/terraform1.10.5")
        assert seen == "/x/tf"

    def test_no_terraform_anywhere_leaves_it_unset(self, tmp_path, monkeypatch):
        import shutil as _sh
        monkeypatch.setattr(_sh, "which", lambda *_a, **_k: None)
        seen, meta = self._run(tmp_path, monkeypatch, {"PATH": "/usr/bin:/bin"})
        assert seen == "UNSET"
        assert meta["fix_check_terraform"] is None


class TestEnginesTable:
    def test_scores_every_engine_by_set(self, tmp_path):
        import json as _json

        import evalset
        runs = tmp_path / "runs"
        for fid, seen in (("o06", True), ("w02", False), ("p00", True)):
            d = runs / fid
            d.mkdir(parents=True)
            f = BY_ID[fid]
            (d / "live.meta.json").write_text(_json.dumps({"baseline_healthy": True, "symptom_seen": seen}))
            (d / "combined.json").write_text(_json.dumps(_perfect(f)))
            (d / "live.json").write_text(_json.dumps({"root_cause": "The most likely cause: a timeout.",
                                                      "confidence": "LOW"}))
        md, data = evalset.engines_table(runs, [BY_ID[x] for x in ("o06", "w02", "p00")])
        t = data["tally"]
        assert t["outage"]["combined"] == {"pass": 1, "n": 1} and t["outage"]["old agent"] == {"pass": 0, "n": 1}
        assert t["drift_only"]["combined"]["n"] == 1 and t["control"]["old agent"] == {"pass": 0, "n": 1}
        assert "trace" not in t["outage"]
        assert "| outage | 0/1 | - | 1/1 |" in md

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
                row = score.score_one(f.data, res, {"mode": "replay", "run": i}, _peers(f))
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

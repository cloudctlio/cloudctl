"""The blind fault set (e2e/evalset/blind): loading with the answers sealed, scoring the
other fair fixes, the healthy-commit option, the new driver actions and their cleanup.

No AWS, no Terraform, no model: AWS clients are fakes.
"""
from __future__ import annotations

import json
import shutil
import sys
import types
from pathlib import Path

import pytest

EVALSET = Path(__file__).resolve().parents[1] / "e2e" / "evalset"
sys.path.insert(0, str(EVALSET))
sys.path.insert(0, str(EVALSET / "blind"))

import catalog  # noqa: E402
import hintfree  # noqa: E402
import score  # noqa: E402
from drivers.base import cleanup_out_of_band  # noqa: E402
from drivers.orders import OrdersDriver  # noqa: E402
from drivers.pipeline import PipelineDriver  # noqa: E402
from drivers.worker import WorkerDriver  # noqa: E402

BLIND_IDS = {f"b{i:02d}" for i in range(1, 11)}


# ── loading ───────────────────────────────────────────────────────────────────

class TestLoading:
    def test_sets(self):
        assert len(catalog.load()) == 30
        assert {f.id for f in catalog.load(set="blind")} == BLIND_IDS
        assert len(catalog.load(set="all")) == 40
        with pytest.raises(catalog.CatalogError):
            catalog.load(set="nope")

    def test_recording_view_has_no_answers(self):
        key = catalog.sealed_answers()
        for f in catalog.load(set="blind", answers=False):
            assert f.data["ground_truth"] == {} and f.data["kinds"] == [] and f.data["answers_sealed"]
            assert f.title == f.name
            text = json.dumps(f.data)
            assert key[f.id]["ground_truth"]["root_cause"][:60] not in text
            assert key[f.id]["title"] not in text

    def test_answered_merges_only_at_scoring(self):
        for f in catalog.load(set="blind", answers=False):
            fa = catalog.answered(f)
            ref = next(x for x in catalog.load(set="blind", ids=[f.id]))
            assert fa.data == ref.data
            assert fa.gt["faults"]
        main = catalog.load(ids=["o01"])[0]
        assert catalog.answered(main) is main

    def test_split_filter_sees_the_holdout_split_without_answers(self):
        assert {f.id for f in catalog.load(set="blind", split="holdout", answers=False)} == BLIND_IDS

    def test_peers_stay_in_their_set(self):
        b = catalog.load(set="blind", ids=["b01"])[0]
        assert {p["id"] for p in catalog.peers(b)} == {"b01", "b02", "b03", "b04"}
        o = catalog.load(ids=["o01"])[0]
        assert all(not p["id"].startswith("b") for p in catalog.peers(o))

    def test_every_blind_fault_checks_clean(self):
        for f in catalog.load(set="blind"):
            assert catalog.check_fault(f) == [], f.id
            assert catalog.check_ports(f.raw) == [], f.id

    def test_new_ground_truth_keys_are_checked(self):
        f = catalog.load(set="blind", ids=["b07"])[0]
        bad = json.loads(json.dumps(f.data))
        bad["ground_truth"].pop("iac_change_optional")
        assert any("optional_fix_any needs iac_change_optional" in p
                   for p in catalog.check_fault(catalog.Fault(f.app, bad, f.raw)))
        f5 = catalog.load(set="blind", ids=["b05"])[0]
        bad5 = json.loads(json.dumps(f5.data))
        bad5["ground_truth"]["faults"][0]["fix_alternatives"] = [{"fix_add_any": ["(unclosed"]}]
        assert any("bad regex" in p for p in catalog.check_fault(catalog.Fault(f5.app, bad5, f5.raw)))


def test_offline_checker_passes():
    import check_blind
    assert check_blind.main() == 0


# ── scoring ───────────────────────────────────────────────────────────────────

def _answer(f, resource, diff):
    return {"root_cause": f.gt["root_cause"], "confidence": "HIGH", "remediation_steps": ["Fix it in the IaC"],
            "iac_fix": {"resource": resource, "diff": diff, "status": "ok"}}


class TestScoring:
    def test_alternative_fix_passes_and_primary_still_does(self):
        f = catalog.load(set="blind", ids=["b05"], iac="terraform")[0]
        alt = "--- a/data.tf\n+++ b/data.tf\n-  kms_master_key_id          = aws_kms_key.jobs.arn\n"
        prim = "--- a/iam.tf\n+++ b/iam.tf\n+        Action   = [\"kms:Decrypt\"]\n"
        none = "--- a/data.tf\n+++ b/data.tf\n-  threshold           = 300\n+  threshold           = 180\n"
        assert score.score_one(f.data, _answer(f, "aws_sqs_queue.jobs", alt))["verdict"] == "PASS"
        assert score.score_one(f.data, _answer(f, "aws_iam_role_policy.task", prim))["verdict"] == "PASS"
        assert score.score_one(f.data, _answer(f, "aws_sqs_queue.jobs", none))["verdict"] != "PASS"

    def test_optional_fix_on_a_no_change_fault(self):
        f = catalog.load(set="blind", ids=["b10"])[0]           # cdk
        sku = "--- a/config.py\n+++ b/config.py\n+CATALOG_PRICES = {\"sku-6\": 10}\n-CATALOG_PRICES = {}\n"
        other = "--- a/x.py\n+++ b/x.py\n-timeout=30\n+timeout=60\n"
        assert score.score_one(f.data, _answer(f, "CatalogTable", sku))["verdict"] == "PASS"
        r = score.score_one(f.data, _answer(f, "EnrichFunction", other))
        assert r["verdict"] != "PASS" and "iac_change_for_drift" in r["classes"]
        assert score.score_one(f.data, _answer(f, "CatalogTable", ""))["verdict"] == "PASS"

    def test_main_catalog_drift_scoring_unchanged(self):
        f = catalog.load(ids=["w05"])[0]                        # drift, no optional fix
        diff = "--- a/ecs.tf\n+++ b/ecs.tf\n-  desired_count   = var.worker_count\n+  desired_count   = 4\n"
        r = score.score_one(f.data, _answer(f, "aws_ecs_service.worker", diff))
        assert "iac_change_for_drift" in r["classes"]

    def test_collect_scores_blind_runs_with_blind_peers(self, tmp_path):
        f = catalog.load(set="blind", ids=["b03"])[0]
        d = tmp_path / "b03"
        d.mkdir()
        diff = ("--- a/template.yaml\n+++ b/template.yaml\n-      SourceArn: !GetAtt OrdersBus.Arn\n"
                "+      SourceArn: !GetAtt OrderProcessedRule.Arn\n")
        (d / "live.json").write_text(json.dumps(_answer(f, "NotifierEventsPermission", diff)))
        (d / "live.meta.json").write_text(json.dumps({"prefix": "cctl-ev-b03-ab12", "iac": "cloudformation",
                                                      "wall_seconds": 100, "symptom_seen": True}))
        rows = score.collect(tmp_path)
        assert [(r["fault"], r["verdict"]) for r in rows] == [("b03", "PASS")]


# ── recording: answers sealed while the engines run; the healthy commit ───────

class FakeBackend:
    def __init__(self, *a, **kw): pass
    def deploy(self): pass
    def outputs(self): return {}
    def cctl_env(self): return {}
    def state_view(self): return None
    def destroy(self): pass


class FakeDriver:
    oob: list = []

    def __init__(self, *a): self.oob = []
    def wait_ready(self): return True, {}
    def reset(self): pass
    def start(self): pass
    def stop(self): pass
    def mark(self): pass
    def healthy(self): return True, {}
    def check(self, spec): return True, {"ok": True}
    def summary(self): return {}
    def act(self, action, args):
        self.oob.append({"type": "lambda", "name": "other-team-fn"})
        return {"action": action}


def _record_env(monkeypatch, tmp_path, seen):
    import evalset
    monkeypatch.setattr(evalset, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(evalset, "backend", lambda *a, **kw: FakeBackend())
    monkeypatch.setattr(evalset.backends, "preflight", lambda tool: [])
    monkeypatch.setattr(evalset, "get_driver", lambda app: FakeDriver)
    monkeypatch.setattr(evalset.time, "sleep", lambda s: None)
    monkeypatch.setattr(evalset, "destroy", lambda *a: seen.setdefault("destroyed", True))
    monkeypatch.setattr(evalset, "cctl_exe", lambda: "cloudctl")
    monkeypatch.setattr(evalset, "cleanup_out_of_band",
                        lambda region, items: [f"{i['type']} {i['name']}: deleted" for i in items])

    def run_cctl(cmd, env, logp, timeout):
        out = Path(cmd[cmd.index("--json-out") + 1])
        d = out.parent
        # What the engines can see at this point: the run folder holds no answers yet.
        seen.setdefault("files_during_engines", set()).update(p.name for p in d.iterdir())
        seen.setdefault("cmds", []).append(cmd)
        seen.setdefault("envs", []).append(dict(env))
        out.write_text(json.dumps(seen["answer"]))
        return {"wall_seconds": 10, "exit_code": 0}
    monkeypatch.setattr(evalset, "run_cctl", run_cctl)
    return evalset


@pytest.mark.skipif(not hintfree.git_available(), reason="needs git")
class TestRecordBlind:
    def _args(self, **kw):
        base = dict(force=False, baseline=0, warmup_max=60, cctl_timeout=1, no_sweep=True, keep=False,
                    allow_unhealthy_baseline=False, history="plain", engine="spg", with_combined=True,
                    with_trace=False, healthy_ref="prev", allow_account_wide=False)
        base.update(kw)
        return types.SimpleNamespace(**base)

    def test_older_commit_with_release_ref(self, tmp_path, monkeypatch):
        seen: dict = {}
        evalset = _record_env(monkeypatch, tmp_path, seen)
        f = catalog.load(set="blind", ids=["b06"], answers=False)[0]
        fa = catalog.answered(f)
        import check_blind
        seen["answer"] = check_blind.expected_answer(fa, None)
        evalset.record_one(f, self._args(healthy_ref="release"))
        d = tmp_path / "runs" / "b06"
        meta = json.loads((d / "live.meta.json").read_text())
        ref = meta["harness"]["healthy_ref"]
        assert ref["mode"] == "release" and ref["commits_after"] == 2
        assert meta["harness"]["blind"] and meta["harness"]["answers_sealed_during_run"]
        healthy = d / "healthy-release"
        # The healthy commit is the app before both later commits (the bad one and the red herring).
        assert "aws_region" not in (healthy / "variables.tf").read_text()
        assert (healthy / "variables.tf").read_text() == (catalog.APPS / "worker" / "variables.tf").read_text()
        spg = [e for e in seen["envs"] if e.get("CLOUDCTL_SPG_BASELINE")]
        assert spg and all(e["CLOUDCTL_SPG_BASELINE"] == str(healthy.resolve()) for e in spg)
        combined = [c for c in seen["cmds"] if "combined" in c]
        assert combined and all(c[c.index("--baseline") + 1] == str(healthy) for c in combined)
        assert not {"done.json", "combined.done.json"} & seen["files_during_engines"]
        done = json.loads((d / "done.json").read_text())
        assert done["verdict"] == "PASS"                            # scored, with the sealed answers
        assert json.loads((d / "combined.done.json").read_text())["verdict"] == "PASS"

    def test_prev_ref_keeps_head_minus_one(self, tmp_path, monkeypatch):
        seen: dict = {}
        evalset = _record_env(monkeypatch, tmp_path, seen)
        f = catalog.load(set="blind", ids=["b09"], answers=False)[0]
        seen["answer"] = {"root_cause": "x"}
        evalset.record_one(f, self._args())
        assert all(e.get("CLOUDCTL_SPG_BASELINE") in (None, "HEAD~1") for e in seen["envs"])
        assert all("--baseline" not in c for c in seen["cmds"])
        assert not (tmp_path / "runs" / "b09" / "healthy-release").exists()

    def test_out_of_band_things_are_cleaned_up(self, tmp_path, monkeypatch):
        seen: dict = {}
        evalset = _record_env(monkeypatch, tmp_path, seen)
        f = catalog.load(set="blind", ids=["b07"], answers=False)[0]
        seen["answer"] = {"root_cause": "x"}
        evalset.record_one(f, self._args())
        d = tmp_path / "runs" / "b07"
        meta = json.loads((d / "live.meta.json").read_text())
        assert meta["out_of_band_cleanup"] == ["lambda other-team-fn: deleted"]
        assert json.loads((d / "state.json").read_text())["oob"] == []

    def test_account_wide_fault_needs_the_flag(self, tmp_path, monkeypatch):
        seen: dict = {}
        evalset = _record_env(monkeypatch, tmp_path, seen)
        monkeypatch.setattr(evalset, "lambda_account_limit", lambda: 10)
        f = catalog.load(set="blind", ids=["b04"], answers=False)[0]
        assert "--allow-account-wide" in evalset.unmet_requirements(f, self._args())
        assert evalset.unmet_requirements(f, self._args(allow_account_wide=True)) is None
        monkeypatch.setattr(evalset, "lambda_account_limit", lambda: 1000)
        assert "1000" in evalset.unmet_requirements(f, self._args(allow_account_wide=True))


@pytest.mark.skipif(not hintfree.git_available(), reason="needs git")
def test_export_commit(tmp_path):
    import evalset
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "a.tf").write_text("one\n")
    h = hintfree.GitHistory(repo)
    h.init()
    first = h.commit("Initial version")
    (repo / "a.tf").write_text("two\n")
    h.commit("Update infrastructure")
    out = evalset.export_commit(repo, first, tmp_path / "out")
    assert (out / "a.tf").read_text() == "one\n" and not (out / ".git").exists()
    shutil.rmtree(out)


# ── drivers ───────────────────────────────────────────────────────────────────

class Rec:
    """A fake boto3 client: records calls, answers from a table."""

    def __init__(self, answers=None):
        self.calls: list = []
        self.answers = answers or {}

    def __getattr__(self, name):
        def call(*a, **kw):
            self.calls.append((name, kw))
            ans = self.answers.get(name, {})
            return ans(**kw) if callable(ans) else ans
        return call

    def get_waiter(self, name):
        return types.SimpleNamespace(wait=lambda **kw: self.calls.append(("wait_" + name, kw)))


def _with_clients(drv, **clients):
    drv._clients.update(clients)
    return drv


class TestDrivers:
    def test_hog_account_concurrency(self):
        lam = Rec({"get_account_settings": {"AccountLimit": {"ConcurrentExecutions": 10}}})
        iam = Rec({"create_role": {"Role": {"Arn": "arn:aws:iam::1:role/x"}}})
        drv = _with_clients(OrdersDriver({"api_url": "http://x"}, "us-east-1", {}, "cctl-ev-b04-ab12"),
                            **{"lambda": lam, "iam": iam})
        r = drv.act("hog_account_concurrency", {"function_name": "reports-export-{rand}", "sleep_s": 300,
                                                 "timeout_s": 900, "memory_mb": 128,
                                                 "invocations_per_concurrency": 4})
        name = r["function"]
        assert name.startswith("reports-export-") and "{rand}" not in name
        assert r["invocations"] == 40 and r["account_limit"] == 10
        assert [c for c, _ in lam.calls].count("invoke") == 40
        assert all(kw["InvocationType"] == "Event" for c, kw in lam.calls if c == "invoke")
        cfg = next(kw for c, kw in lam.calls if c == "put_function_event_invoke_config")
        assert cfg["MaximumRetryAttempts"] == 0 and cfg["MaximumEventAgeInSeconds"] == 1800
        assert {o["type"] for o in drv.oob} == {"lambda", "iam_role", "log_group"}
        tags = next(kw for c, kw in lam.calls if c == "create_function")["Tags"]
        assert "eval_run" not in tags                         # not tagged as part of the app

    def test_hog_lists_cleanup_before_a_failure(self):
        iam = Rec({"create_role": {"Role": {"Arn": "arn"}}})
        lam = Rec({"create_function": lambda **kw: (_ for _ in ()).throw(RuntimeError("boom"))})
        drv = _with_clients(OrdersDriver({"api_url": "http://x"}, "us-east-1", {}, "p"), **{"lambda": lam, "iam": iam})
        with pytest.raises(RuntimeError):
            drv.act("hog_account_concurrency", {"function_name": "reports-export-{rand}"})
        assert len(drv.oob) == 3

    def test_cleanup_order_and_already_gone(self):
        class Gone(Exception):
            response = {"Error": {"Code": "ResourceNotFoundException"}}
        lam = Rec({"delete_function": lambda **kw: (_ for _ in ()).throw(Gone())})
        iam = Rec({"list_attached_role_policies": {"AttachedPolicies": [{"PolicyArn": "arn:p"}]},
                   "list_role_policies": {"PolicyNames": []}})
        logs = Rec()
        clients = {"lambda": lam, "iam": iam, "logs": logs}
        out = cleanup_out_of_band("us-east-1", [{"type": "iam_role", "name": "r"}, {"type": "lambda", "name": "f"},
                                                {"type": "log_group", "name": "/aws/lambda/f"}],
                                  clients=clients.__getitem__)
        assert out == ["lambda f: already gone", "log_group /aws/lambda/f: deleted", "iam_role r: deleted"]
        assert [c for c, _ in iam.calls] == ["list_attached_role_policies", "detach_role_policy",
                                             "list_role_policies", "delete_role"]

    def test_send_job_burst(self):
        sqs = Rec({"send_message_batch": lambda **kw: {"Successful": kw["Entries"]}})
        drv = _with_clients(WorkerDriver({"jobs_queue_url": "https://q/acct/jobs"}, "us-east-1", {}, "p"), sqs=sqs)
        r = drv.act("send_job_burst", {"count": 400, "size_min": 3, "size_max": 6, "id_prefix": "bf"})
        assert r["sent"] == 400 and len(sqs.calls) == 40
        bodies = [e["MessageBody"] for _, kw in sqs.calls for e in kw["Entries"]]
        assert all(b.startswith("bf") and 3 <= int(b.split()[1]) <= 6 for b in bodies)
        assert drv.sent == []                                 # the health sample is unaffected

    def test_start_extra_uploads(self):
        s3 = Rec()
        drv = _with_clients(PipelineDriver({"uploads_bucket": "b"}, "us-east-1", {}, "p"), s3=s3)
        drv.act("start_extra_uploads", {"files_per_min": 600, "records_min": 50, "records_max": 50,
                                        "extra_sku": "sku-6", "extra_sku_ratio": 0.5})
        import time
        t0 = time.time()
        while len(s3.calls) < 3 and time.time() - t0 < 5:
            time.sleep(0.05)
        drv.stop()
        assert len(s3.calls) >= 3 and drv.uploads == []
        recs = [r for _, kw in s3.calls for r in json.loads(kw["Body"])["records"]]
        assert any(r["sku"] == "sku-6" for r in recs) and all(kw["Key"].startswith("incoming/") for _, kw in s3.calls)

    def test_orders_new_checks(self, monkeypatch):
        sqs = Rec({"get_queue_attributes": {"Attributes": {}}})
        drv = _with_clients(OrdersDriver({"api_url": "http://x", "orders_queue_url": "q", "orders_dlq_url": "d"},
                                         "us-east-1", {}, "p"), sqs=sqs)
        monkeypatch.setattr(drv, "sample_status", lambda *a, **kw: {"PENDING": 20, "PROCESSED": 5,
                                                                    "PROCESSED_unnotified": 0, "other": 0,
                                                                    "sampled": 25})
        assert drv.check({"pending_min": 15})[0]
        assert not drv.check({"pending_min": 21})[0]
        drv.mark()
        for k, n in (("POST 202", 6), ("POST 500", 3), ("POST 0", 1), ("GET 200", 50)):
            for _ in range(n):
                drv.bump(k)
        ok, facts = drv.check({"post_non2xx_ratio_min": 0.4})
        assert ok and facts["post_non2xx_ratio"] == 0.4
        assert not drv.check({"post_non2xx_ratio_min": 0.5})[0]

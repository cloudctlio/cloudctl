"""The misses from the Dec 2 live complex-app run (s3, s4, s5), replayed offline.

* Earlier scenarios' errors read as current: the log survey sampled the
  OLDEST lines of each group in an hour-long window, and nothing told a line
  shape that had stopped from one still happening.
* Deploy-time calls ranked as the cause: with the last healthy point unknown
  or at the deploy, an AddPermission made while the api was being created
  (never set again) stayed a candidate.
* The fix step picked the wrong resource: a diagnosis that names several
  resources got its IaC fix on whichever matched best by name, not the one
  the deterministic checks found changed; and a hand-made drift whose IaC is
  already right got an edit instead of "re-apply".
* A newer-than-metrics lead said only "PutRule on X", not what it set.

All generic: times, line shapes, request parameter names and IaC addresses.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import diff_first_fixtures as fx  # noqa: E402
import harness_timeline as ht  # noqa: E402

from cloudctl.debug.diff_first import apply_to_report, run_diff_first  # noqa: E402
from cloudctl.debug.diff_first.changes import (  # noqa: E402
    _short_diff, mark_worked_after, set_active_window, value_changes,
)
from cloudctl.debug.diff_first.live import RecordedLive  # noqa: E402
from cloudctl.debug.diff_first.model import Change  # noqa: E402
from cloudctl.debug.diff_first.run import prompt_text  # noqa: E402
from cloudctl.debug.iac_fix import diff_first_targets, suggest_fix  # noqa: E402
from cloudctl.debug.log_recency import line_shapes, split_stopped, stopped_templates  # noqa: E402

BASE = datetime(2026, 12, 2, 20, 0, tzinfo=timezone.utc)


def _t(sec: float) -> str:
    return (BASE + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    monkeypatch.setenv("CLOUDCTL_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("CLOUDCTL_TF_SHOW", "0")
    yield
    set_active_window(None)


def _back_to_back_logs() -> list[dict]:
    """s1's AccessDenied in the worker (then the worker goes idle), s3's
    QueueDoesNotExist in the api (then the api serves fine again), and s4's
    worker timeouts happening now."""
    ev = []
    for i in range(0, 8 * 60, 5):
        ev.append({"time": _t(i), "event": f"[ERROR] AccessDenied s3:PutObject order {i}", "_group": "worker"})
    for i in range(10 * 60, 18 * 60, 3):
        ev.append({"time": _t(i), "event": f"[ERROR] QueueDoesNotExist on SendMessage req {i}", "_group": "api"})
    for i in range(18 * 60, 21 * 60, 2):
        ev.append({"time": _t(i), "event": f"END RequestId: {i:08x}-aaaa-bbbb-cccc-0123456789ab", "_group": "api"})
    for i in range(int(19.5 * 60), 21 * 60, 4):
        ev.append({"time": _t(i), "event": "Task timed out after 2.00 seconds", "_group": "worker"})
    return ev


# ── 1. log lines from an earlier, finished problem ───────────────────────────

def test_errors_that_stopped_are_told_apart_from_current_ones():
    cur, old, shapes = split_stopped(_back_to_back_logs())
    stopped = {t for t in stopped_templates(shapes)}
    assert any("AccessDenied" in t for t in stopped)        # worker went quiet after it
    assert any("QueueDoesNotExist" in t for t in stopped)   # api kept logging without it
    assert not any("timed out" in t for t in stopped)       # happening now
    assert all("timed out" in e["event"] or "END" in e["event"] for e in cur)
    assert {e["_group"] for e in old} == {"worker", "api"}


def test_a_rare_but_regular_line_is_not_called_stopped():
    # once every 10 minutes for an hour, last seen 6 minutes ago, while the
    # group logs every few seconds: rare, not stopped
    ev = [{"time": _t(i), "event": "cron sweep failed: lock held", "_group": "w"} for i in range(0, 3600, 600)]
    ev += [{"time": _t(i), "event": "heartbeat ok", "_group": "w"} for i in range(0, 3600 + 360, 5)]
    shapes = line_shapes(ev)
    assert not shapes[("w", "cron sweep failed: lock held")]["stopped"]


def test_lines_without_a_time_stay_current():
    cur, old, _ = split_stopped([{"event": "boom", "_group": "g"}])
    assert len(cur) == 1 and not old


def test_tail_logs_templates_say_when_a_shape_stopped():
    from cloudctl.mcp.tools.debug import _mine_log_templates
    rows = _mine_log_templates(_back_to_back_logs(), top=10)
    by = {r["template"]: r for r in rows}
    qd = next(r for t, r in by.items() if "QueueDoesNotExist" in t)
    to = next(r for t, r in by.items() if "timed out" in t)
    assert "stopped" in qd and qd["last_seen"] == _t(18 * 60 - 3)
    assert "stopped" not in to


def test_the_log_survey_shows_newest_lines_and_keeps_stopped_ones_apart(monkeypatch):
    """The survey sampled each group's first 20 lines, which in a back-to-back
    run are the previous scenario's. Now: newest current lines, and the
    stopped shapes in their own list, out of the failure map."""
    import cloudctl.ai.graph_agent as ga
    import cloudctl.debug.fetcher as fetcher_mod
    import cloudctl.mcp.tools.debug as dbg

    logs = _back_to_back_logs()
    by_group = {"/aws/lambda/worker": [e for e in logs if e["_group"] == "worker"],
                "/aws/lambda/api": [e for e in logs if e["_group"] == "api"]}

    class F:
        def __init__(self, _s):
            pass

        def recently_active_log_groups(self, minutes, limit):
            return list(by_group)

        def cloudwatch_logs(self, log_group, minutes):
            return [{"time": e["time"], "event": e["event"]} for e in by_group[log_group]]

        def tail_log_group(self, grp, lines=30):
            return []

    monkeypatch.setattr(dbg, "_make_session", lambda p, r: object())
    monkeypatch.setattr(fetcher_mod, "DebugFetcher", F)
    out = ga._log_survey(None, "us-east-1", 60)
    joined = "\n".join(out["events"])
    assert "timed out" in joined and "END RequestId" in joined
    assert "AccessDenied" not in joined and "QueueDoesNotExist" not in joined
    assert any("AccessDenied" in s for s in out["stopped"])
    assert any("QueueDoesNotExist" in s for s in out["stopped"])
    assert any("STOPPED" in t and "QueueDoesNotExist" in t for t in out["templates"])
    assert "AccessDenied" not in json.dumps(out["failure_map"])
    assert "QueueDoesNotExist" not in json.dumps(out["failure_map"])


# ── 2. deploy-time calls that built a resource that then worked ──────────────

def test_deploy_time_add_permission_is_ruled_out_once_the_api_did_work(tmp_path):
    for last in ("s4", "s5"):
        state, data = ht.build(last, inj_ago=2.5, busy_api=True)
        (tmp_path / "main.tf").write_text("# app\n")
        (tmp_path / "terraform.tfstate").write_text(json.dumps(state))
        d = run_diff_first(RecordedLive(data), iac_root=str(tmp_path), account=fx.ACCT,
                           region=fx.REGION).to_dict()
        set_active_window(None)
        perm = [c for c in d["changes"] if c["event_name"].startswith("AddPermission")]
        assert perm and perm[0]["status"] in ("worked_after", "before_window"), (last, perm)
        ex = d["explanation"]
        named = [c["summary"] for g in ("causes", "alternatives") for c in ex.get(g) or []]
        assert not any("AddPermission" in s for s in named), (last, named)


def _ch(t, name, key, actor="deployer", params=None, status="candidate"):
    c = Change(time=_t(t), event_name=name, event_source="lambda.amazonaws.com", actor=actor,
               params=params or {})
    c.resource_key, c.resource_name, c.status = key, key, status
    return c


def _series(work, errs):
    pts = [_t(60 * i) for i in range(len(work))]
    return {"in": [(datetime.fromisoformat(p.replace("Z", "+00:00")), v) for p, v in zip(pts, work)],
            "errors": [(datetime.fromisoformat(p.replace("Z", "+00:00")), v) for p, v in zip(pts, errs)]}


def test_worked_after_needs_the_creation_burst_the_same_caller_and_successful_work():
    key = "aws_lambda_function.api"
    create = _ch(0, "CreateFunction20150331", key)
    perm = _ch(20, "AddPermission20150331v2", key, params={"statementId": "x", "principal": "apigateway"})
    later = _ch(900, "AddPermission20150331v2", key, params={"statementId": "y"})       # not at creation
    other = _ch(30, "AddPermission20150331v2", key, actor="someone-else", params={"statementId": "z"})
    ok = {key: _series([0, 5, 5, 5] + [5] * 20, [0, 0, 0, 0] + [0] * 20)}
    mark_worked_after([create, perm, later, other], ok)
    assert create.status == perm.status == "worked_after"
    assert later.status == "candidate" and other.status == "candidate"

    # all work failed: nothing shows the resource as built worked
    perm2 = _ch(20, "AddPermission20150331v2", key, params={"statementId": "x"})
    bad = {key: _series([5] * 10, [5] * 10)}
    mark_worked_after([_ch(0, "CreateFunction20150331", key), perm2], bad)
    assert perm2.status == "candidate"

    # no metrics for the resource: left alone
    perm3 = _ch(20, "PutRolePolicy", "aws_iam_role.r", params={"policyName": "p"})
    mark_worked_after([_ch(0, "CreateRole", "aws_iam_role.r"), perm3], {})
    assert perm3.status == "candidate"


# ── 3. what a lead set, next to what it replaced ─────────────────────────────

def test_newer_than_metrics_leads_say_what_they_set(tmp_path):
    state, data = ht.build("s4", inj_ago=2.5)
    (tmp_path / "main.tf").write_text("# app\n")
    (tmp_path / "terraform.tfstate").write_text(json.dumps(state))
    d = run_diff_first(RecordedLive(data), iac_root=str(tmp_path), account=fx.ACCT,
                       region=fx.REGION).to_dict()
    text = prompt_text(d)
    assert "OrderCompleted (was OrderProcessed)" in text
    assert "timeout 2 (was 10)" in text


def test_short_diff_keeps_only_the_part_that_differs():
    a = '{"source":["app.orders"],"detail-type":["OrderCompleted"],"detail":{"x":[1]}}' * 2
    b = a.replace("OrderCompleted", "OrderProcessed")
    n, o = _short_diff(a, b, width=60)
    assert "OrderCompleted" in n and "OrderProcessed" in o and len(n) < len(a)


def test_value_changes_without_an_earlier_value_shows_the_new_one():
    c = _ch(10, "UpdateFunctionConfiguration", "aws_lambda_function.w", params={"functionName": "w", "timeout": 2})
    assert value_changes(c.params, c.resource_key, c.time, [c]) == "timeout 2"
    assert value_changes({"functionName": "w"}, c.resource_key, c.time, [c]) == ""


# ── 4. the IaC fix goes to the resource that changed ─────────────────────────

APP_TF = '''
resource "aws_iam_role" "worker" {
  name = "cctl-complexapp-worker-role"
}

resource "aws_lambda_function" "worker" {
  function_name = "cctl-complexapp-worker"
  role          = aws_iam_role.worker.arn
  timeout       = 10
}

resource "aws_lambda_event_source_mapping" "worker" {
  function_name    = aws_lambda_function.worker.arn
  event_source_arn = "arn:aws:sqs:us-east-1:111122223333:cctl-complexapp-orders"
  batch_size       = 1
}
'''

TFSTATE = {"version": 4, "resources": [
    {"mode": "managed", "type": "aws_iam_role", "name": "worker",
     "instances": [{"attributes": {"name": "cctl-complexapp-worker-role", "id": "cctl-complexapp-worker-role"}}]},
    {"mode": "managed", "type": "aws_lambda_function", "name": "worker",
     "instances": [{"attributes": {"function_name": "cctl-complexapp-worker", "id": "cctl-complexapp-worker"}}]},
    {"mode": "managed", "type": "aws_lambda_event_source_mapping", "name": "worker",
     "instances": [{"attributes": {"uuid": "3f2c1b9e-7a44-4b51-9a6e-0c1d2e3f4a5b",
                                   "id": "3f2c1b9e-7a44-4b51-9a6e-0c1d2e3f4a5b"}}]},
]}

ESM_FOUND = {"resource": "aws_lambda_event_source_mapping.worker",
             "names": ["3f2c1b9e-7a44-4b51-9a6e-0c1d2e3f4a5b", "event source mapping"],
             "kind": "drift", "route": "outside_iac", "fix_direction": "reapply_iac",
             "summary": "3f2c1b9e-... (aws_lambda_event_source_mapping.worker): live differs from declared on enabled"}


class _NoModel:
    def __getattr__(self, name):
        raise AssertionError("the model must not be asked for an edit")


def _app(tmp_path):
    (tmp_path / "main.tf").write_text(APP_TF)
    (tmp_path / "terraform.tfstate").write_text(json.dumps(TFSTATE))
    return str(tmp_path)


def test_hand_made_drift_with_correct_iac_gets_reapply_not_an_edit(tmp_path):
    """s5: the diagnosis names the worker role first (a stale claim) and the
    disabled event source mapping second. The mapping is what diff-first found
    drifted outside the IaC, and the IaC already says enabled."""
    diag = {"root_cause": "cctl-complexapp-worker-role was recreated at deploy. The worker's SQS "
                          "event source mapping 3f2c1b9e-7a44-4b51-9a6e-0c1d2e3f4a5b was disabled "
                          "outside Terraform, so nothing polls the queue.",
            "evidence": [], "resources_investigated": ["cctl-complexapp-worker-role"],
            "diff_first": {"found": [ESM_FOUND]}}
    assert [t["resource"] for t in diff_first_targets(diag)] == ["aws_lambda_event_source_mapping.worker"]
    fix = suggest_fix(diag, _app(tmp_path), client=_NoModel(), model_id="m")
    assert fix["resource"] == "aws_lambda_event_source_mapping.worker"
    assert fix["status"] == "no_edit" and fix.get("reapply") is True
    assert not fix.get("diff")
    assert any("terraform apply" in s for s in fix["remediation_steps"])


def test_a_finding_the_diagnosis_never_names_does_not_steer_the_fix(tmp_path):
    diag = {"root_cause": "cctl-complexapp-worker-role lost its S3 permission.",
            "evidence": [], "diff_first": {"found": [ESM_FOUND]}}
    assert diff_first_targets(diag) == []


def test_an_iac_deployed_change_the_diagnosis_names_is_where_the_edit_goes(tmp_path):
    found = {"resource": "aws_lambda_function.worker", "names": ["cctl-complexapp-worker"],
             "kind": "change", "route": "iac", "fix_direction": "edit_iac", "summary": "timeout"}
    diag = {"root_cause": "The cctl-complexapp-worker-role is fine; cctl-complexapp-worker times out "
                          "after 2 seconds.",
            "evidence": [], "diff_first": {"found": [found]}}

    class M:
        def converse(self, **kw):
            return {"output": {"message": {"content": [{"text": json.dumps({
                "summary": "raise the timeout", "remediation_steps": ["apply"],
                "edits": [{"file": "main.tf", "old": "timeout       = 10", "new": "timeout       = 30"}],
            })}]}}}

    fix = suggest_fix(diag, _app(tmp_path), client=M(), model_id="m")
    assert fix["resource"] == "aws_lambda_function.worker", fix


def test_apply_to_report_lists_what_each_finding_is_in_the_iac():
    d = {"explanation": {"causes": [], "newer_than_metrics": [], "unplaced_drift": [
        {"id": "C1", "summary": ESM_FOUND["summary"], "resource_key": ESM_FOUND["resource"],
         "match_names": ESM_FOUND["names"], "kind": "drift", "explains": [],
         "evidence": {"route": "outside_iac", "fix_direction": "reapply_iac"}}]}}
    out = apply_to_report({"root_cause": "the event source mapping is disabled"}, d)
    f = out["diff_first"]["found"][0]
    assert f["resource"] == ESM_FOUND["resource"] and f["fix_direction"] == "reapply_iac"
    assert f["kind"] == "drift"

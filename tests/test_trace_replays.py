"""Replays of three saved live runs, scored on facts the old agent saw.

Each replay holds what the old agent read in a real run (log lines, metrics,
CloudTrail changes, policies), transcribed from the saved run; a few values the
old run didn't keep are filled from the fault's IaC edit and labelled so in the
fixture's provenance. The IaC is the healthy app with the fault's edit applied."""
import json
import re
import shutil
from pathlib import Path

import pytest

from cloudctl.debug.trace.engine import run_trace
from cloudctl.debug.trace.flowmap import from_source
from cloudctl.debug.trace.report import to_result
from cloudctl.debug.trace.source import RecordedSource

FIX = Path(__file__).parent / "fixtures" / "trace"
EXPECT = {
    "o01": {"rc": [r"s3:PutObject", r"receipts"], "fix": [r"\+.*receipts/\*", r"-.*invoices/\*"]},
    "p03": {"rc": [r"timed out|timeout", r"enrich"], "fix": [r"\+\s*timeout\s*=\s*([7-9]|[1-9]\d+)\b",
                                                              r"-\s*timeout\s*=\s*3\b"]},
    "w02": {"rc": [r"egress", r"worker"], "fix": [r"\+\s*from_port\s*=\s*443", r"-\s*from_port\s*=\s*80\b"]},
}


def _run(tmp_path, name, mutate=None):
    data = json.loads((FIX / f"replay_{name}.json").read_text(encoding="utf-8"))
    if mutate:
        for m in mutate:
            m(data)
    f = data["fault"]
    app = tmp_path / f["app"]
    shutil.copytree(FIX / "apps" / f["app"], app)
    p = app / f["edit"]["file"]
    text = p.read_text(encoding="utf-8")
    assert f["edit"]["before"] in text
    p.write_text(text.replace(f["edit"]["before"], f["edit"]["after"]), encoding="utf-8")
    src = RecordedSource(data)
    fm = from_source(app)
    v = run_trace(src, flow_map=fm)
    return v, to_result(v, fm, src)


def _check(name, r, rc_rx=None):
    rc = r.get("root_cause") or ""
    for rx in rc_rx or EXPECT[name]["rc"]:
        assert re.search(rx, rc, re.I), f"{name}: root cause misses {rx}: {rc}"
    diff = (r.get("iac_fix") or {}).get("diff") or ""
    for rx in EXPECT[name]["fix"]:
        assert re.search(rx, diff, re.M), f"{name}: fix misses {rx}:\n{diff}"


@pytest.mark.parametrize("name", sorted(EXPECT))
def test_replay_finds_cause_and_fix_with_no_model(tmp_path, name):
    v, r = _run(tmp_path, name)
    assert v.status == "found" and v.confidence == "HIGH"
    assert r["_usage"]["model_calls"] == 0
    _check(name, r)


# ---- limited data -------------------------------------------------------------
STATE = ("backlog_now", "backlog_before", "dlq_now", "dlq_before", "running", "desired", "timeout_s")


def no_values(d):
    for c in d["changes"]:
        c.pop("after", None)
        c.pop("before", None)


def no_metrics(d):
    for o in d["observations"].values():
        o["metrics"] = {k: v for k, v in (o.get("metrics") or {}).items() if k in STATE}


def no_settings(d):
    d["policies"], d["config"] = {}, {}


def no_history(d):
    d["changes"] = []


def no_lines(d):
    for o in d["observations"].values():
        o["lines"] = []


VARIANTS = {"no change values": [no_values], "no CloudWatch metrics": [no_metrics],
            "no policy or config reads": [no_settings], "no values, policies or config": [no_values, no_settings],
            "no change history": [no_history], "logs and state only": [no_metrics, no_values, no_settings],
            "no log lines": [no_lines]}


@pytest.mark.parametrize("variant", sorted(VARIANTS))
@pytest.mark.parametrize("name", sorted(EXPECT))
def test_limited_data_still_finds_cause_and_fix(tmp_path, name, variant):
    v, r = _run(tmp_path, name, VARIANTS[variant])
    assert v.status == "found", f"{name}/{variant}: {v.status}"
    if name == "o01" and variant == "no log lines":
        # with no denial line the refused action isn't known: the cause is named by its kind, at low confidence
        _check(name, r, [r"permission", r"worker"])
        assert v.confidence == "LOW"
        assert "not in what the hop showed" in r["root_cause"]
    else:
        _check(name, r)


@pytest.mark.parametrize("name", sorted(EXPECT))
def test_no_change_history_lowers_confidence_and_says_why(tmp_path, name):
    v, r = _run(tmp_path, name, [no_history])
    assert v.confidence in ("MEDIUM", "LOW")
    assert any("no recorded change" in n for n in v.notes)


def test_estimated_timeout_says_it_is_an_estimate(tmp_path):
    v, r = _run(tmp_path, "p03", [no_values])
    assert r["iac_fix"]["how"] == "estimate"
    assert "estimate" in r["iac_fix"]["summary"]


def test_nothing_read_means_no_data_not_a_guess(tmp_path):
    def empty(d):
        d["observations"], d["changes"], d["policies"], d["config"] = {}, [], {}, {}
    v, r = _run(tmp_path, "o01", [empty])
    assert v.status == "no_data" and v.confidence == "NONE"
    assert not r.get("root_cause")
    assert r.get("missing_data")


def test_healthy_hops_mean_no_fault(tmp_path):
    def healthy(d):
        d["changes"] = []
        for o in d["observations"].values():
            o["lines"] = [{"time": "2026-12-03T17:40:00Z", "text": "INFO processed"}]
            o["metrics"] = {"errors_now": 0, "errors_before": 0, "in_now": 10, "in_before": 10,
                            "out_now": 10, "out_before": 10}
    v, r = _run(tmp_path, "w02", [healthy])
    assert v.status == "no_fault"
    assert "No fault" in r.get("root_cause", "")
    assert not (r.get("iac_fix") or {}).get("diff")


def test_a_change_that_cannot_reach_the_broken_hop_is_ruled_out(tmp_path):
    def unrelated_extra(d):
        d["changes"].append({"resource": "cctl-ev-w02-oghe-results", "setting": "BillingMode",
                             "after": "PROVISIONED", "event": "UpdateTable", "time": "2026-12-03T19:14:00Z",
                             "route": "manual", "source": "audit_log"})
    v, r = _run(tmp_path, "w02", [unrelated_extra])
    assert v.causes[0].kind == "network"
    _check("w02", r)

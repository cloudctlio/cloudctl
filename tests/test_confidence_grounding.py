"""Why cctl reported LOW/MEDIUM on causes it had right (o01, p03, w02 on
Dec 3), and the general fixes:

1. AWS times reached the model in the laptop's clock marked as UTC
   (cloudctl.timeutil).
2. The contest rule counted branches that refuted their own predictions as
   rivals that still stand (graph_agent._calibrate_confidence).
3. Grounding missed facts written in another time format or quoted
   (graph_agent._norm_times, _quoted_literals).
4. The engine's proof of the changed setting now settles a contest the
   investigation left open (cloudctl.debug.spg.confidence).
"""
from __future__ import annotations

import sys
import types
from datetime import datetime, timedelta, timezone

from cloudctl.ai.graph_agent import (
    _build_report_provenance,
    _calibrate_confidence,
    _norm_times,
    _observed_is_traceable,
)
from cloudctl.debug.spg import confidence as spgc
from cloudctl.timeutil import install_utc_timestamps, utc_z

CST = timezone(timedelta(hours=-6))


# ── 1. one clock ─────────────────────────────────────────────────────────────

def test_local_time_is_written_as_utc():
    # botocore hands back CloudTrail EventTime in the machine's zone.
    local = datetime(2026, 12, 3, 13, 14, 39, tzinfo=CST)
    assert utc_z(local) == "2026-12-03T19:14:39Z"
    # The old code: local.strftime("%Y-%m-%dT%H:%M:%SZ") == "2026-12-03T13:14:39Z"
    assert local.strftime("%Y-%m-%dT%H:%M:%SZ") == "2026-12-03T13:14:39Z"


def test_naive_is_utc_and_non_datetimes_pass_through():
    assert utc_z(datetime(2026, 12, 3, 19, 14, 39)) == "2026-12-03T19:14:39Z"
    assert utc_z("2026-12-03 19:14:39+00:00") == "2026-12-03 19:14:39+00:00"
    assert utc_z(None) == ""


def test_botocore_parser_is_switched_to_utc(monkeypatch):
    import cloudctl.timeutil as tu

    def parse_timestamp(v):           # what botocore does with epoch numbers
        return datetime.fromtimestamp(float(v), CST)

    parsers = types.ModuleType("botocore.parsers")
    parsers.DEFAULT_TIMESTAMP_PARSER = parse_timestamp
    utils = types.ModuleType("botocore.utils")
    utils.parse_timestamp = parse_timestamp
    bc = types.ModuleType("botocore")
    monkeypatch.setitem(sys.modules, "botocore", bc)
    monkeypatch.setitem(sys.modules, "botocore.parsers", parsers)
    monkeypatch.setitem(sys.modules, "botocore.utils", utils)
    monkeypatch.setattr(tu, "_installed", False)
    assert install_utc_timestamps() is True
    got = parsers.DEFAULT_TIMESTAMP_PARSER(1796325279)   # 2026-12-03T19:14:39Z
    assert got.utcoffset() == timedelta(0)
    assert utc_z(got) == "2026-12-03T19:14:39Z"


# ── 2. the contest rule ─────────────────────────────────────────────────────

def _br(service, n_conf, n_ref, n_ev, confirmed=False):
    preds = ([{"verdict": "CONFIRMED"}] * n_conf) + ([{"verdict": "REFUTED"}] * n_ref)
    return {"hypothesis": {"service": service}, "confirmed": confirmed,
            "conclusion": f"{service} conclusion", "evidence": [f"e{i}" for i in range(n_ev)],
            "predictions_tested": preds}


def test_rivals_that_refuted_themselves_do_not_contest():
    # w02 on Dec 3: the chosen ec2 branch had no confirmed prediction; the ecs
    # and iam branches refuted both of theirs.
    branches = [_br("ec2", 0, 0, 5), _br("ecs", 0, 2, 5), _br("iam", 0, 2, 15)]
    conf, note = _calibrate_confidence(branches, "HIGH", chosen_root_cause="ec2 security group")
    assert conf == "HIGH" and note is None


def test_two_untested_standing_branches_still_contest():
    # p03 on Dec 3: enrich and ssm both stood with no prediction either way.
    branches = [_br("lambda", 0, 0, 5), _br("s3", 1, 2, 6), _br("lambda", 0, 2, 7), _br("ssm", 0, 0, 7)]
    conf, note = _calibrate_confidence(branches, "HIGH")
    assert conf == "MEDIUM" and note.startswith("two hypotheses retain")


def test_refuted_winner_is_still_vetoed():
    branches = [_br("ec2", 0, 1, 5), _br("ecs", 0, 2, 5)]
    conf, note = _calibrate_confidence(branches, "HIGH", chosen_root_cause="ec2")
    assert conf == "LOW" and "refuted" in note


# ── 3. grounding ────────────────────────────────────────────────────────────

def test_times_match_across_formats():
    assert "2026-12-03t19:14:39z" in _norm_times('"time": "2026-12-03 19:14:39+00:00"')
    assert _norm_times("at 19:14:39Z") == "at 19:14:39z"
    # Another offset is another clock: left alone.
    assert "13:14:39-06:00" in _norm_times("2026-12-03T13:14:39-06:00")


def test_observed_time_traces_when_the_tool_wrote_another_format():
    corpus = '{"events": [{"time": "2026-12-03 19:14:39+00:00", "event": "ModifySecurityGroupRules"}]}'.lower()
    ok, _ = _observed_is_traceable("ModifySecurityGroupRules at 2026-12-03T19:14:39Z", corpus)
    assert ok


def test_quoted_text_counts_as_a_source():
    fetched = {"aws_read:ec2:describe_security_groups":
               {"SecurityGroups": [{"Description": "Worker tasks: no inbound, HTTPS out to AWS APIs"}]}}
    rep = {"root_cause": "x", "evidence": [
        "The group description is 'Worker tasks: no inbound, HTTPS out to AWS APIs', so the intent was TCP/443."]}
    prov, unsourced = _build_report_provenance(rep, fetched)
    assert unsourced == []
    assert prov and prov[0]["evidence_keys"] == ["aws_read:ec2:describe_security_groups"]


def test_fabricated_time_is_still_unsourced():
    fetched = {"search_cloudtrail": {"events": [{"time": "2026-12-03T19:14:39Z"}]}}
    rep = {"root_cause": "x", "evidence": ["PutRolePolicy at 2026-12-03T17:31:15Z by Terraform"]}
    _, unsourced = _build_report_provenance(rep, fetched)
    assert unsourced == ["PutRolePolicy at 2026-12-03T17:31:15Z by Terraform"]


# ── 4. the engine settles a contest ─────────────────────────────────────────

def _spg(address, setting, before, after):
    return {"deltas": [{"id": "d1", "address": address, "setting": setting,
                        "before": before, "after": after, "file": "x.tf", "line": 3}],
            "claims": [{"id": "c1", "delta_ids": ["d1"]}],
            "verdicts": [{"claim_id": "c1", "status": "verified", "checks": []}]}


P03_RC = ("Terraform's UpdateFunctionConfiguration reduced cctl-ev-p03-mz13-enrich timeout from 30s "
          "to 3s. With PER_RECORD_MS=100, only ~30 records fit in 3s.")


def test_proof_of_the_named_change_gives_back_the_contest_step():
    rep = {"root_cause": P03_RC, "confidence": "MEDIUM",
           "confidence_calibration": "two hypotheses retain substantial/verified support — unresolved",
           "confidence_calibration_steps": 1}
    rec = spgc.apply(rep, _spg("aws_lambda_function.enrich", "timeout", "30", "3"))
    assert rep["confidence"] == "HIGH" and rec["raised"] == 1
    assert "aws_lambda_function.enrich timeout: 30 -> 3" in rec["reason"]


def test_no_raise_for_other_reasons_to_doubt():
    for note in ("winning hypothesis has a refuted prediction of its own", ""):
        rep = {"root_cause": P03_RC, "confidence": "LOW", "confidence_calibration": note,
               "confidence_calibration_steps": 1}
        spgc.apply(rep, _spg("aws_lambda_function.enrich", "timeout", "30", "3"))
        assert rep["confidence"] == "LOW"


def test_no_agreement_when_the_root_cause_names_something_else():
    rep = {"root_cause": "The validate Lambda's memory was cut from 512 to 128 MB.", "confidence": "MEDIUM",
           "confidence_calibration": "two hypotheses retain substantial/verified support — unresolved",
           "confidence_calibration_steps": 1}
    assert spgc.apply(rep, _spg("aws_lambda_function.enrich", "timeout", "30", "3")) is None
    assert rep["confidence"] == "MEDIUM"


def test_agreement_on_the_three_recorded_faults():
    o01 = ("IAM inline policy on cctl-ev-o01-867v-worker-role grants s3:PutObject only on 'invoices/*' "
           "prefix instead of 'receipts/*'.")
    w02 = ("The worker security group sg-069b4eb336a37e7da has a single egress rule allowing TCP port 80 "
           "instead of TCP port 443.")
    assert spgc.agreeing_changes(o01, _spg("aws_iam_role_policy.worker", "policy.Statement.Resource",
                                           '"${aws_s3_bucket.receipts.arn}/receipts/*"',
                                           '"${aws_s3_bucket.receipts.arn}/invoices/*"'))
    assert spgc.agreeing_changes(w02, _spg("aws_vpc_security_group_egress_rule.worker_https",
                                           "from_port", "443", "80"))
    assert spgc.agreeing_changes(P03_RC, _spg("aws_lambda_function.enrich", "timeout", "30", "3"))

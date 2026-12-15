"""The Setting Provenance Graph picking cctl's fix: its iac_fix form, fixes
chained in one file, diff-first drift handed to it, and the eval-set harness
and scorer wired to it. Offline; no model, no AWS, no Terraform."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

EVALSET = Path(__file__).resolve().parent.parent / "e2e" / "evalset"
sys.path.insert(0, str(EVALSET))

import catalog  # noqa: E402
import score  # noqa: E402

from cloudctl.debug.diff_first import apply_to_report  # noqa: E402
from cloudctl.debug.spg import analyze  # noqa: E402
from cloudctl.debug.spg.as_fix import to_iac_fix  # noqa: E402

RULE = ('resource "aws_security_group" "w" {{\n  name = "w"\n}}\n\n'
        'resource "aws_vpc_security_group_egress_rule" "https" {{\n'
        '  security_group_id = aws_security_group.w.id\n  ip_protocol       = "tcp"\n'
        '  from_port         = {p}\n  to_port           = {p}\n}}\n\n'
        'resource "aws_lambda_function" "f" {{\n  function_name = "f"\n  timeout       = {t}\n}}\n')


def _pair(tmp_path, p_new=80, t_new=3):
    base, new = tmp_path / "base", tmp_path / "new"
    base.mkdir(parents=True)
    new.mkdir(parents=True)
    (base / "main.tf").write_text(RULE.format(p=443, t=30), encoding="utf-8")
    (new / "main.tf").write_text(RULE.format(p=p_new, t=t_new), encoding="utf-8")
    return base, new


def test_iac_fix_form_has_what_cctl_reads(tmp_path):
    base, new = _pair(tmp_path, t_new=30)
    r = analyze(new, "The egress rule allows port 80 instead of 443.", baseline=base)
    fix = to_iac_fix(r, new, check=False)
    assert fix["source"] == "spg" and fix["status"] == "suggested"
    assert fix["resource"] == "aws_vpc_security_group_egress_rule.https"
    assert fix["kind"] == "terraform" and fix["file"] == "main.tf" and fix["lines"]
    assert "-  from_port         = 80" in fix["diff"] and "+  to_port           = 443" in fix["diff"]
    assert fix["remediation_steps"] and "main.tf" in fix["remediation_steps"][0]
    assert not any("#" in s for s in fix["remediation_steps"])


def test_two_fixed_blocks_in_one_file_chain_and_combine(tmp_path):
    base, new = _pair(tmp_path)
    text = "The egress rule allows port 80 instead of 443, and the function timeout went from 30 to 3."
    r = analyze(new, text, baseline=base)
    assert {f.resource for f in r.fixes} == {"aws_vpc_security_group_egress_rule.https", "aws_lambda_function.f"}
    # each patch applies after the one before it
    subprocess.run(["git", "init", "-q"], cwd=new, check=True)
    for i, f in enumerate(r.fixes):
        pf = tmp_path / f"p{i}.diff"
        pf.write_text(f.patch, encoding="utf-8")
        subprocess.run(["git", "apply", str(pf)], cwd=new, check=True)
    assert (new / "main.tf").read_text(encoding="utf-8") == (base / "main.tf").read_text(encoding="utf-8")
    # and the iac_fix form carries one combined diff for the file
    _, new2 = _pair(tmp_path / "again")
    r2 = analyze(new2, text, baseline=tmp_path / "again" / "base")
    fix = to_iac_fix(r2, new2, check=False)
    assert fix["diff"].count("+++ b/main.tf") == 1
    assert "+  timeout       = 30" in fix["diff"] and "+  from_port         = 443" in fix["diff"]


def test_no_proven_fix_means_none(tmp_path):
    base, new = _pair(tmp_path)
    r = analyze(new, "Everything looks healthy.", baseline=base)
    assert to_iac_fix(r, new, check=False) is None


def test_diff_first_hands_drift_to_the_engine_without_monitors():
    rep = {"explanation": {"causes": []}, "symptoms": [], "changes": [],
           "drift": [{"resource_key": "aws_lambda_function.f", "resource_type": "AWS::Lambda::Function",
                      "resource_name": "f", "fields": [{"field": "Timeout", "expected": 30, "live": 3}],
                      "kind": "modified", "route": "manual", "changed_at": "2026-12-03T10:00:00Z"},
                     {"resource_key": "aws_cloudwatch_metric_alarm.a", "resource_type": "AWS::CloudWatch::Alarm",
                      "resource_name": "a", "fields": [{"field": "ActionsEnabled", "expected": True, "live": False}],
                      "observer": True}]}
    out = apply_to_report({"root_cause": "timeout", "confidence": "HIGH", "evidence": []}, rep)
    drift = out["diff_first"]["drift"]
    assert [x["resource_key"] for x in drift] == ["aws_lambda_function.f"]
    assert drift[0]["fields"] == [{"field": "Timeout", "expected": 30, "live": 3}]


def test_harness_gives_the_engine_the_previous_commit(tmp_path):
    """Hint-free default: the engine finds the IaC's previous version in git, as for a user."""
    import evalset  # noqa: PLC0415
    f = next(x for x in catalog.load() if x.id == "w02")
    env = evalset.engine_env(f, tmp_path, SimpleNamespace(engine="spg"))
    assert env == {"CLOUDCTL_SPG_BASELINE": "HEAD~1", "CLOUDCTL_SPG_COMPARE": "1"}


def test_copy_history_still_gives_the_untouched_app(tmp_path):
    """--history copy (old runs; a hint): the untouched app as the previous IaC."""
    import evalset  # noqa: PLC0415
    f = next(x for x in catalog.load() if x.id == "w02")
    env = evalset.engine_env(f, tmp_path, SimpleNamespace(engine="spg", history="copy"))
    base = Path(env["CLOUDCTL_SPG_BASELINE"])
    assert env["CLOUDCTL_SPG_COMPARE"] == "1" and (base / "network.tf").exists()
    assert "from_port         = 443" in (base / "network.tf").read_text(encoding="utf-8")
    assert evalset.engine_env(f, tmp_path / "x", SimpleNamespace(engine="today")) == {}


def test_scorer_scores_both_fix_pickers():
    f = next(x for x in catalog.load() if x.id == "w02")
    good = ("--- a/network.tf\n+++ b/network.tf\n@@ -1,2 +1,2 @@\n-  from_port         = 80\n-  to_port           = 80\n"
            "+  from_port         = 443\n+  to_port           = 443\n")
    res = {"root_cause": "The worker security group egress rule allows port 80 instead of 443 (HTTPS).",
           "confidence": "HIGH", "evidence": [], "remediation_steps": ["Edit network.tf, then terraform apply"],
           "iac_fix": {"source": "spg", "status": "suggested", "resource": "aws_vpc_security_group_egress_rule.worker_https",
                       "diff": good},
           "iac_fix_today": {"status": "no_edit", "resource": "aws_security_group.worker", "diff": ""}}
    r = score.score_one(f.data, res, {"wall_seconds": 200})
    assert r["iac_fix_ok"] and r["fix_source"] == "spg"
    assert r["today_fix"]["iac_fix_ok"] is False and r["today_fix"]["resource"] == "aws_security_group.worker"
    md = score.report_md([r], score.aggregate([r]))
    assert "two fix pickers" in md and "engine" in md

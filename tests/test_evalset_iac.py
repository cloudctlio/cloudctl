"""The eval set on four IaC tools: Terraform, CloudFormation, CDK (Python) and Pulumi (Python).

Each fault runs on one tool (catalog "iac"); its port gives that tool's edits and ground
truth. No AWS, no deploys, no model. The checks that build what a tool would deploy (CDK
synth, Pulumi mocks, cfn-lint) skip where those aren't installed; the evalset CI job
installs them.
"""
from __future__ import annotations

import importlib.util
import re
import shutil
import sys
from pathlib import Path

import pytest

EVALSET = Path(__file__).resolve().parents[1] / "e2e" / "evalset"
sys.path.insert(0, str(EVALSET))

import catalog  # noqa: E402
import score  # noqa: E402
from iac import backends  # noqa: E402

FAULTS = catalog.load()
RAW = {f.id: f.data for f in catalog.load(raw=True)}
PORTS = [f for f in FAULTS if f.iac != "terraform"]
HAVE_CDK = importlib.util.find_spec("aws_cdk") is not None and shutil.which("node") is not None
HAVE_PULUMI = importlib.util.find_spec("pulumi_aws") is not None
HAVE_CFN = importlib.util.find_spec("cfnlint") is not None


def _can_model(tool: str) -> bool:
    return {"cloudformation": HAVE_CFN, "cdk": HAVE_CDK and HAVE_CFN, "pulumi": HAVE_PULUMI}[tool]


class TestSpread:
    def test_every_tool_has_faults_in_more_than_one_app(self):
        by_tool: dict[str, set] = {}
        for f in FAULTS:
            assert f.iac in catalog.IAC_TOOLS, f.id
            by_tool.setdefault(f.iac, set()).add(f.app)
        assert set(by_tool) == set(catalog.IAC_TOOLS)
        for tool, apps in by_tool.items():
            assert len(apps) >= 2, tool
            assert sum(f.iac == tool for f in FAULTS) >= 6, tool

    def test_the_held_out_app_runs_on_every_tool(self):
        assert {f.iac for f in FAULTS if f.split == "holdout"} == set(catalog.IAC_TOOLS)

    def test_every_port_fault_names_its_own_resources(self):
        for f in PORTS:
            if not (f.gt.get("faults") or catalog.final_edits(f)):
                continue  # a healthy control needs no port
            assert f.raw and f.iac in (f.raw.get("ports") or {}), f.id
            for g in f.gt.get("faults", []):
                assert g["iac_resources"] and not any(r.startswith("aws_") for r in g["iac_resources"]), f.id
                assert all(t.startswith("aws_") for t in g["tf_resources"]), f.id


class TestResolve:
    def test_terraform_twin_keeps_terraform(self):
        for f in PORTS:
            twin = catalog.resolve(RAW[f.id], "terraform")
            assert twin["iac"] == "terraform" and "ports" not in twin
            for g in twin["ground_truth"].get("faults", []):
                assert all(r.startswith("aws_") for r in g["iac_resources"])
            for ph in twin.get("phases", []):
                for e in ph.get("edits", []):
                    assert e["file"].endswith(".tf"), (f.id, e["file"])

    def test_port_keeps_aws_actions_and_waits(self):
        for f in PORTS:
            twin = catalog.resolve(RAW[f.id], "terraform")
            assert [p.get("aws") for p in f.data["phases"]] == [p.get("aws") for p in twin["phases"]], f.id
            assert [p.get("then_wait_s") for p in f.data["phases"]] == [p.get("then_wait_s") for p in twin["phases"]]

    def test_a_tool_without_a_port_is_refused(self):
        tf_only = next(f for f in FAULTS if f.iac == "terraform" and catalog.final_edits(f))
        with pytest.raises(catalog.CatalogError):
            catalog.resolve(RAW[tf_only.id], "pulumi")

    def test_ports_check_clean(self):
        for f in FAULTS:
            assert catalog.check_ports(RAW[f.id]) == [], f.id


class TestCopies:
    @pytest.mark.parametrize("tool", catalog.IAC_TOOLS)
    @pytest.mark.parametrize("app", ["orders", "worker", "pipeline"])
    def test_copy_app(self, tmp_path, app, tool):
        root = catalog.copy_app(app, tmp_path / "x", tool)
        files = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
        if tool == "terraform":
            assert any(f.endswith(".tf") for f in files)
        if tool == "cloudformation":
            text = (root / "template.yaml").read_text(encoding="utf-8")
            assert "# @inline" not in text and not (root / "src").exists()
            assert len(text.encode()) < 51_200            # CloudFormation's template body limit
            for code in re.findall(r"ZipFile: \|\n((?:\s{10,}.*\n|\n)+)", text):
                assert len(code) < 4096                     # Lambda ZipFile limit
        else:
            assert (root / "src").is_dir()
        if tool == "cdk":
            assert (root / "cdk.json").exists()
        if tool == "pulumi":
            assert (root / "Pulumi.yaml").exists() and (root / "__main__.py").exists()

    def test_check_edits_on_each_fault_tool(self, tmp_path):
        for f in FAULTS:
            assert catalog.check_edits(f, tmp_path / f.id) == [], f.id


class TestScorer:
    @pytest.mark.parametrize("addr,key", [
        ("aws_lambda_function.worker", "aws_lambda_function.worker"),
        ("WorkerFunction", "workerfunction"),
        ("WorkerFunction (AWS::Lambda::Function)", "workerfunction"),
        ("WorkerFunction3B2D61A8", "workerfunction"),
        ("Stack/WorkerFunction/Resource", "workerfunction"),
        ("worker-fn (aws.lambda_.Function)", "worker-fn"),
        ("urn:pulumi:eval::cctl-ev-orders::aws:lambda/function:Function::worker-fn", "worker-fn"),
    ])
    def test_resource_key(self, addr, key):
        assert score.resource_key(addr) == key

    def test_native_resource_scores_for_a_port_fault(self):
        f = next(x for x in PORTS if x.gt.get("faults") and not x.gt.get("expect_no_iac_change"))
        g = f.gt["faults"][0]
        res = {"root_cause": f.gt["root_cause"], "confidence": "HIGH",
               "iac_fix": {"resource": f"{g['iac_resources'][0]} (x)", "diff": "", "status": "ok"}}
        row = score.score_one(RAW[f.id], res, {"iac": f.iac})
        assert row["iac"] == f.iac
        assert row["iac_resource_ok"] is True, row

    def test_old_runs_score_as_terraform(self):
        f = PORTS[0]
        row = score.score_one(RAW[f.id], {"root_cause": "x"}, {})
        assert row["iac"] == "terraform"

    def test_report_has_a_tool_table(self):
        rows = [score.score_one(RAW[f.id], {"root_cause": "x"}, {"iac": f.iac, "symptom_seen": True}) for f in FAULTS[:8]]
        agg = score.aggregate(rows)
        # the tool table covers the headline set: faults whose problem showed (controls are kept apart)
        assert set(agg["by_iac"]) == {f.iac for f in FAULTS[:8] if not f.gt.get("expect_no_fault")}
        assert "IaC tool" in score.report_md(rows, agg)


class TestBackends:
    def test_snake(self):
        assert backends.snake("ApiUrl") == "api_url"
        assert backends.snake("OrdersQueueUrl") == "orders_queue_url"

    def test_cfn_state_view(self):
        r = backends._cfn_to_tf({"ResourceType": "AWS::SQS::Queue", "LogicalResourceId": "JobsQueue",
                                 "PhysicalResourceId": "https://sqs.us-east-1.amazonaws.com/1/p-jobs"}, "us-east-1")
        assert r["type"] == "aws_sqs_queue" and r["instances"][0]["attributes"]["name"] == "p-jobs"
        rule = backends._cfn_to_tf({"ResourceType": "AWS::Events::Rule", "LogicalResourceId": "R",
                                    "PhysicalResourceId": "p-bus|p-rule"}, "us-east-1")
        assert rule["instances"][0]["attributes"]["name"] == "p-rule"

    def test_pulumi_state_view(self):
        r = backends.pulumi_to_tf({"type": "aws:lambda/function:Function", "custom": True,
                                   "urn": "urn:pulumi:eval::x::aws:lambda/function:Function::worker-fn",
                                   "outputs": {"name": "p-worker", "memorySize": 256}})
        assert r["type"] == "aws_lambda_function" and r["name"] == "worker-fn"
        assert r["instances"][0]["attributes"]["function_name"] == "p-worker"
        assert r["instances"][0]["attributes"]["memory_size"] == 256

    def test_cfn_outputs_match_terraform_outputs(self):
        """The drivers read outputs by their Terraform names; the CFN and CDK ports' outputs,
        snake_cased, must give the same names."""
        for app in ("orders", "worker", "pipeline"):
            tf = set(re.findall(r'^output\s+"([\w-]+)"', (catalog.APPS / app / "outputs.tf").read_text(encoding="utf-8"),
                                re.M))
            cfn = (EVALSET / "ports" / "cloudformation" / app / "template.yaml").read_text(encoding="utf-8")
            outs = cfn.split("\nOutputs:", 1)[1]
            got = {backends.snake(k) for k in re.findall(r"^  ([A-Za-z0-9]+):", outs, re.M)}
            assert tf <= got, (app, tf - got)


@pytest.mark.parametrize("f", PORTS, ids=[f.id for f in PORTS])
def test_fault_lands_on_its_own_tools_resources(f):
    """Build what the tool would deploy for the healthy app and the injected one: the edits
    change the resources the ground truth names (nothing, for a control or drift)."""
    if not _can_model(f.iac):
        pytest.skip(f"{f.iac} tooling not installed")
    import evalset  # noqa: PLC0415
    assert evalset.port_check(f)["problems"] == []


@pytest.mark.parametrize("app", ["orders", "worker", "pipeline"])
def test_ports_deploy_the_same_names(tmp_path, app):
    tools = [t for t in ("cloudformation", "cdk", "pulumi") if _can_model(t)]
    if len(tools) < 2:
        pytest.skip("needs two ports' tooling")
    import evalset  # noqa: PLC0415
    assert evalset.name_parity(app, tools, tmp_path) == []


def test_select_by_tool(monkeypatch):
    import argparse  # noqa: PLC0415

    import evalset  # noqa: PLC0415
    a = argparse.Namespace(app=None, split=None, ids=None, iac="terraform")
    fs = evalset.select(a)
    assert len(fs) == len(FAULTS) and {f.iac for f in fs} == {"terraform"}
    a.iac = "pulumi"
    fs = evalset.select(a)
    assert fs and {f.iac for f in fs} == {"pulumi"} and len(fs) < len(FAULTS)


def test_pulumi_backend_url_windows_has_no_doubled_drive():
    # Pulumi strips "file://" and runs filepath.Abs on the rest, so on Windows the URL must be
    # file://C:/... (not file:///C:/..., which Pulumi turns into C:/C:/...).
    url = backends.pulumi_backend_url(Path(r"C:\Users\haris\cloudctl-e2e\runs\o03\iac\.pulumi-state"), windows=True)
    assert url == "file://C:/Users/haris/cloudctl-e2e/runs/o03/iac/.pulumi-state"
    assert "C:/C:" not in url and not url.startswith("file:///")


def test_pulumi_backend_url_posix_is_standard_file_uri(tmp_path):
    state = tmp_path / ".pulumi-state"
    state.mkdir()
    url = backends.pulumi_backend_url(state, windows=False)
    assert url == state.resolve().as_uri() and url.startswith("file:///")


def test_pulumi_env_uses_backend_url(tmp_path):
    p = backends.Pulumi(tmp_path, "orders", "cctl-ev-x", "us-east-1")
    assert p.env()["PULUMI_BACKEND_URL"] == backends.pulumi_backend_url(tmp_path / ".pulumi-state")

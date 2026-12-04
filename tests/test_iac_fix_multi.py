"""cctl's IaC fix step on CloudFormation, Pulumi and CDK name patterns (cloudctl/debug/iac_fix.py).

Small inline apps; no AWS, no model. The checks that need cfn-lint or the Pulumi SDK skip
when those aren't installed.
"""
from __future__ import annotations

import importlib.util
import json
import shutil
from pathlib import Path

import pytest

from cloudctl.debug import iac_fix

CFN_YAML = """\
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Prefix:
    Type: String
  WorkerTimeout:
    Type: Number
    Default: 10
Resources:
  OrdersQueue:
    Type: AWS::SQS::Queue
    Properties:
      QueueName: !Sub ${Prefix}-orders
  WorkerRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: !Sub ${Prefix}-worker-role
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: {Service: lambda.amazonaws.com}
            Action: sts:AssumeRole
  WorkerPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: !Sub ${Prefix}-worker-policy
      Roles: [!Ref WorkerRole]
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: [sqs:ReceiveMessage]
            Resource: !GetAtt OrdersQueue.Arn
  WorkerFunction:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: !Sub ${Prefix}-worker
      Role: !GetAtt WorkerRole.Arn
      Runtime: python3.12
      Handler: index.handler
      Timeout: !Ref WorkerTimeout
      Code:
        ZipFile: |
          def handler(event, context):
              return {"ok": True}
Outputs:
  Queue:
    Value: !Ref OrdersQueue
"""

PULUMI_MAIN = """\
import json
import pulumi
import pulumi_aws as aws

cfg = pulumi.Config()
prefix = cfg.require("prefix")

queue = aws.sqs.Queue("orders-queue", name=f"{prefix}-orders")
role = aws.iam.Role("worker-role", name=f"{prefix}-worker-role",
    assume_role_policy=json.dumps({"Version": "2012-10-17", "Statement": []}))
policy = aws.iam.RolePolicy("worker-policy", role=role.id, name=f"{prefix}-worker-policy",
    policy=json.dumps({"Version": "2012-10-17", "Statement": []}))
fn = aws.lambda_.Function("worker-fn", name=f"{prefix}-worker", role=role.arn,
    runtime="python3.12", handler="index.handler", timeout=10,
    code=pulumi.AssetArchive({"index.py": pulumi.StringAsset("def handler(e, c):\\n    return 1\\n")}))
pulumi.export("queue", queue.url)
"""

PULUMI_YAML = """\
name: demo
runtime:
  name: python
config:
  prefix:
    type: string
"""

CDK_STACK = """\
from aws_cdk import Stack, Duration, aws_lambda as lambda_, aws_sqs as sqs, aws_iam as iam


class Demo(Stack):
    def __init__(self, scope, cid, prefix, **kw):
        super().__init__(scope, cid, **kw)
        queue = sqs.Queue(self, "OrdersQueue", queue_name=f"{prefix}-orders")
        role = iam.Role(self, "WorkerRole", role_name=f"{prefix}-worker-role",
                        assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"))
        queue.grant_consume_messages(role)
        fn = lambda_.Function(self, "WorkerFunction", function_name=f"{prefix}-worker",
                              role=role, runtime=lambda_.Runtime.PYTHON_3_12,
                              handler="index.handler", timeout=Duration.seconds(10),
                              code=lambda_.Code.from_inline("def handler(e, c):\\n    return 1\\n"))
"""


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


@pytest.fixture
def cfn(tmp_path):
    return _write(tmp_path / "cfn", {"template.yaml": CFN_YAML})


@pytest.fixture
def pul(tmp_path):
    return _write(tmp_path / "pul", {"__main__.py": PULUMI_MAIN, "Pulumi.yaml": PULUMI_YAML})


@pytest.fixture
def cdk(tmp_path):
    return _write(tmp_path / "cdk", {"cdk.json": json.dumps({"app": "python3 app.py"}), "demo_stack.py": CDK_STACK})


class TestDetect:
    def test_kinds(self, cfn, pul, cdk):
        assert iac_fix.detect_kinds(cfn) == ["cloudformation"]
        assert iac_fix.detect_kinds(pul) == ["pulumi"]
        assert iac_fix.detect_kinds(cdk) == ["cdk"]

    def test_json_template_and_non_templates(self, tmp_path):
        _write(tmp_path, {"package.json": '{"name": "x"}', "settings.yaml": "Resources: 3\n"})
        assert iac_fix.detect_kinds(tmp_path) == []
        doc = {"Resources": {"Q": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": "jobs"}}}}
        (tmp_path / "stack.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")
        assert iac_fix.detect_kinds(tmp_path) == ["cloudformation"]
        hits, _ = iac_fix.locate(tmp_path, ["jobs"])
        assert [h.address for h in hits] == ["Q (AWS::SQS::Queue)"]
        assert hits[0].text.startswith('"Q"')


class TestCloudFormation:
    def test_sub_pattern_finds_the_function(self, cfn):
        hits, kinds = iac_fix.locate(cfn, ["cctl-ev-x1-worker"])
        assert kinds == ["cloudformation"]
        assert [h.address for h in hits] == ["WorkerFunction (AWS::Lambda::Function)"]
        h = hits[0]
        assert h.file == "template.yaml" and "FunctionName: !Sub ${Prefix}-worker" in h.text
        assert "ZipFile" in h.text and "Outputs" not in h.text
        assert "${Prefix}-worker" in h.how
        # the parameters it reads; not the IAM role it uses (another service)
        assert {r["address"] for r in h.related} == {"Parameters.WorkerTimeout", "Parameters.Prefix"}

    def test_related_iam_blocks(self, cfn):
        hits, _ = iac_fix.locate(cfn, ["cctl-ev-x1-worker-role"])
        assert [h.address for h in hits] == ["WorkerRole (AWS::IAM::Role)"]
        assert "WorkerPolicy (AWS::IAM::Policy)" in [r["address"] for r in hits[0].related]

    def test_no_partial_name_matches(self, cfn):
        # "-worker" must not match the role or policy patterns, and vice versa
        hits, _ = iac_fix.locate(cfn, ["cctl-ev-x1-worker-policy"])
        assert [h.address for h in hits] == ["WorkerPolicy (AWS::IAM::Policy)"]
        assert iac_fix.locate(cfn, ["something-else"])[0] == []

    def test_deployed_stack_maps_physical_ids(self, cfn, monkeypatch):
        monkeypatch.setattr(iac_fix, "_cfn_physical_map", lambda: {"q-abc123": "OrdersQueue"})
        hits, _ = iac_fix.locate(cfn, ["q-abc123"])
        assert [h.address for h in hits] == ["OrdersQueue (AWS::SQS::Queue)"]
        assert "deployed stack" in hits[0].how

    def test_physical_map_is_off_without_a_stack(self, monkeypatch):
        monkeypatch.delenv("CLOUDCTL_CFN_STACK", raising=False)
        assert iac_fix._cfn_physical_map() == {}

    def test_check_without_cfn_lint(self, cfn, monkeypatch):
        monkeypatch.setenv("CLOUDCTL_CFN_LINT_BIN", "")
        monkeypatch.setattr(iac_fix.shutil, "which", lambda *_: None)
        r = iac_fix._check(cfn, "cloudformation", {"template.yaml": (CFN_YAML, CFN_YAML)})
        assert r["status"] == "not_run" and "cfn-lint" in r["detail"]

    @pytest.mark.skipif(not shutil.which("cfn-lint"), reason="cfn-lint not installed")
    def test_check_with_cfn_lint(self, cfn):
        good = CFN_YAML.replace("Runtime: python3.12", "Runtime: python3.13")
        bad = CFN_YAML.replace("Runtime: python3.12", "Runtime: python9.9")
        assert iac_fix._check(cfn, "cloudformation", {"template.yaml": (CFN_YAML, good)})["status"] == "passed"
        assert iac_fix._check(cfn, "cloudformation", {"template.yaml": (CFN_YAML, bad)})["status"] == "failed"


class TestPulumi:
    def test_fstring_name_finds_the_function(self, pul):
        hits, kinds = iac_fix.locate(pul, ["cctl-ev-x1-worker"])
        assert kinds == ["pulumi"]
        assert [h.address for h in hits] == ["worker-fn (aws.lambda_.Function)"]
        assert hits[0].kind == "pulumi" and hits[0].text.startswith("fn = aws.lambda_.Function(")

    def test_resource_name_and_related(self, pul):
        hits, _ = iac_fix.locate(pul, ["worker-role"])
        assert [h.address for h in hits] == ["worker-role (aws.iam.Role)"]
        rel = hits[0].related
        assert any("aws.iam.RolePolicy" in r["address"] for r in rel)
        assert not any("lambda_" in r["address"] for r in rel)   # another service

    def test_state_maps_physical_ids(self, pul):
        st = {"checkpoint": {"latest": {"resources": [
            {"urn": "urn:pulumi:eval::demo::aws:sqs/queue:Queue::orders-queue", "custom": True,
             "id": "https://sqs.us-east-1.amazonaws.com/1/q-77", "outputs": {"name": "q-77"}}]}}}
        sf = pul / ".pulumi-state" / ".pulumi" / "stacks" / "demo" / "eval.json"
        sf.parent.mkdir(parents=True)
        sf.write_text(json.dumps(st), encoding="utf-8")
        hits, _ = iac_fix.locate(pul, ["q-77"])
        assert [h.address for h in hits] == ["orders-queue (aws.sqs.Queue)"]
        assert "state" in hits[0].how

    def test_placeholders_for_required_config(self, pul):
        assert iac_fix._pulumi_placeholders(pul) == ["prefix=cctl-check"]

    def test_check_syntax_error_without_sdk(self, pul, monkeypatch):
        monkeypatch.setattr(iac_fix, "_python_with_pulumi", lambda: None)
        monkeypatch.delenv("CLOUDCTL_PULUMI_PYTHON", raising=False)
        bad = PULUMI_MAIN.replace("timeout=10", "timeout=(")
        assert iac_fix._check(pul, "pulumi", {"__main__.py": (PULUMI_MAIN, bad)})["status"] == "failed"
        r = iac_fix._check(pul, "pulumi", {"__main__.py": (PULUMI_MAIN, PULUMI_MAIN)})
        assert r["status"] == "not_run" and "syntax" in r["detail"]

    @pytest.mark.skipif(importlib.util.find_spec("pulumi_aws") is None, reason="pulumi_aws not installed")
    def test_check_under_mocks(self, pul):
        good = PULUMI_MAIN.replace("timeout=10", "timeout=30")
        bad = PULUMI_MAIN.replace("timeout=10", "timeout=no_such_name")
        assert iac_fix._check(pul, "pulumi", {"__main__.py": (PULUMI_MAIN, good)})["status"] == "passed"
        assert iac_fix._check(pul, "pulumi", {"__main__.py": (PULUMI_MAIN, bad)})["status"] == "failed"


class TestCdkPatterns:
    def test_fstring_keyword_finds_the_construct(self, cdk):
        hits, _ = iac_fix.locate(cdk, ["cctl-ev-x1-orders"])
        assert [h.address for h in hits] == ["OrdersQueue (sqs.Queue)"]
        assert "queue_name=f'{prefix}-orders'" in hits[0].how

    def test_grant_statements_come_with_the_role(self, cdk):
        hits, _ = iac_fix.locate(cdk, ["cctl-ev-x1-worker-role"])
        assert [h.address for h in hits] == ["WorkerRole (iam.Role)"]
        assert any("grant_consume_messages" in r["text"] for r in hits[0].related)


class TestShared:
    def test_patterns_need_enough_literal_text(self):
        assert iac_fix._pattern([(False, "p"), (True, "-")]) is None
        assert iac_fix._pattern([(True, "orders")]) is None          # no placeholder: exact match is used
        assert iac_fix._pattern(iac_fix._sub_parts("${Prefix}-jobs")).match("a-b-jobs")

    def test_type_words(self):
        assert iac_fix._type_words("TaskDef (AWS::ECS::TaskDefinition)") == ["ecs", "task", "definition"]
        assert iac_fix._type_words("w (aws.ecs.TaskDefinition)") == ["ecs", "task", "definition"]
        assert iac_fix._type_words("T (dynamodb.Table)") == ["dynamodb", "table"]
        assert iac_fix._type_words("aws_lambda_function.api") == ["lambda", "function"]

    def test_type_breaks_a_name_tie(self, tmp_path):
        main = PULUMI_MAIN + ('svc = aws.ecs.Service("worker-service", name=f"{prefix}-worker")\n')
        _write(tmp_path, {"__main__.py": main, "Pulumi.yaml": PULUMI_YAML})
        diag = {"root_cause": "The Lambda function cctl-ev-x1-worker times out."}
        hits, _ = iac_fix.locate(tmp_path, ["cctl-ev-x1-worker"], diag)
        assert [h.address for h in hits] == ["worker-fn (aws.lambda_.Function)"]

    def test_no_iac_detail_names_every_tool(self, tmp_path):
        r = iac_fix.suggest_fix({"root_cause": "x"}, str(tmp_path), client=object(), model_id="m")
        assert r["status"] == "no_iac" and "CloudFormation" in r["detail"] and "Pulumi" in r["detail"]

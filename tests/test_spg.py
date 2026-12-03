"""Setting Provenance Graph: adapters for every IaC tool, change history for
every cloud, the claim ledger, the fix compiler and the engine end to end.
All offline: fixtures only, no cloud account, no IaC binary."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from spg_fixtures import proj  # noqa: E402

from cloudctl.debug.spg import adapters as ad  # noqa: E402
from cloudctl.debug.spg import analyze, history, live, refgraph  # noqa: E402
from cloudctl.debug.spg.adapters.aws import CloudFormationAdapter  # noqa: E402
from cloudctl.debug.spg.adapters.azure import BicepAdapter  # noqa: E402
from cloudctl.debug.spg.adapters.gcp import DeploymentManagerAdapter  # noqa: E402
from cloudctl.debug.spg.adapters.k8s import KubernetesResourceAdapter  # noqa: E402
from cloudctl.debug.spg.adapters.pulumi import PulumiAdapter  # noqa: E402
from cloudctl.debug.spg.adapters.terraform import parse_state  # noqa: E402
from cloudctl.debug.spg.ledger import link_text, propose_claims  # noqa: E402
from cloudctl.debug.spg.model import IAC_CHANGE, OUT_OF_BAND, VERIFIED, Delta  # noqa: E402
from cloudctl.debug.spg.signatures import SignatureModel, setting_kind  # noqa: E402
from cloudctl.debug.spg.source_diff import diff_sources  # noqa: E402


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


EXPECT_TOOL = {"cloudformation": "cloudformation", "sam": "sam", "cdk": "cdk", "pulumi": "pulumi",
               "pulumi-yaml": "pulumi", "bicep": "bicep", "arm": "arm", "deployment-manager": "deployment-manager",
               "config-connector": "kubernetes-cloud-resources", "aso": "kubernetes-cloud-resources",
               "ack": "kubernetes-cloud-resources", "terraform-gcp": "terraform", "opentofu": "opentofu"}
EXPECT_ADDR = {"config-connector": "SQLInstance/orders-db", "aso": "Redis/orders-cache", "ack": "Function/orders-api"}
EXPECT_SETTING = {"arm": "sku.capacity", "config-connector": "settings.tier", "aso": "sku.capacity"}


@pytest.mark.parametrize("name", sorted(EXPECT_TOOL))
def test_every_tool_finds_the_changed_setting(tmp_path, name):
    before, after, addr, setting = proj()[name]
    b, a = _write(tmp_path / "b", before), _write(tmp_path / "a", after)
    assert EXPECT_TOOL[name] in [x.tool for x in ad.detect(a)]
    deltas, notes, _ = diff_sources(a, b)
    assert len(deltas) == 1, (deltas, notes)
    d = deltas[0]
    assert d.address == EXPECT_ADDR.get(name, addr)
    assert d.setting == EXPECT_SETTING.get(name, setting)
    assert d.introduced_by == IAC_CHANGE and d.tool == EXPECT_TOOL[name]
    assert d.before != d.after


def test_unchanged_tree_has_no_changes(tmp_path):
    before, _, _, _ = proj()["cloudformation"]
    assert diff_sources(_write(tmp_path / "a", before), _write(tmp_path / "b", before))[0] == []


def test_realigned_lines_are_not_changes(tmp_path):
    tf = 'resource "aws_sqs_queue" "q" {\n  name = "a"\n  delay_seconds = 0\n}\n'
    tf2 = tf.replace("  name = \"a\"", "  name          = \"a\"")
    assert diff_sources(_write(tmp_path / "a", {"m.tf": tf2}), _write(tmp_path / "b", {"m.tf": tf}))[0] == []


def test_variable_default_lists_its_readers(tmp_path):
    v = 'variable "conc" {\n  default = -1\n}\n'
    r = 'resource "aws_lambda_function" "w" {\n  reserved_concurrent_executions = var.conc\n}\n'
    b = _write(tmp_path / "b", {"v.tf": v, "r.tf": r})
    a = _write(tmp_path / "a", {"v.tf": v.replace("-1", "1"), "r.tf": r})
    (d,) = diff_sources(a, b)[0]
    assert d.address == "var.conc" and d.resources == ["aws_lambda_function.w"]


def test_removed_block_is_one_change(tmp_path):
    tf = ('resource "aws_iam_role_policy" "p" {\n  policy = jsonencode({\n    Statement = [\n      {\n'
          '        Sid    = "A"\n        Action = ["s3:GetObject"]\n      },\n      {\n        Sid    = "B"\n'
          '        Action = ["sns:Publish"]\n      },\n    ]\n  })\n}\n')
    gone = tf.replace('      {\n        Sid    = "B"\n        Action = ["sns:Publish"]\n      },\n', "")
    ds = diff_sources(_write(tmp_path / "a", {"p.tf": gone}), _write(tmp_path / "b", {"p.tf": tf}))[0]
    assert len(ds) == 1 and ds[0].after is None and "sns:Publish" in ds[0].before


# ── state: which live resource each declaration owns ──────────────────────────

def test_terraform_state_v4_and_show_json():
    v4 = {"version": 4, "resources": [{"mode": "managed", "type": "aws_sqs_queue", "name": "q",
                                        "instances": [{"attributes": {"arn": "arn:aws:sqs:us-east-1:1:q", "id": "u"}}]}]}
    (r,) = parse_state(v4)
    assert r.address == "aws_sqs_queue.q" and r.cloud == "aws" and "arn:aws:sqs:us-east-1:1:q" in r.ids
    show = {"values": {"root_module": {"resources": [{"address": "google_storage_bucket.b", "mode": "managed",
                                                       "type": "google_storage_bucket", "name": "b",
                                                       "values": {"self_link": "https://x/b", "name": "b"}}]}}}
    (g,) = parse_state(show, "opentofu")
    assert g.cloud == "gcp" and g.tool == "opentofu"


@pytest.mark.parametrize("adapter,payload,addr,cloud", [
    (CloudFormationAdapter(), {"StackResources": [{"LogicalResourceId": "Api", "PhysicalResourceId": "fn-1",
                                                   "ResourceType": "AWS::Lambda::Function"}]}, "Api", "aws"),
    (PulumiAdapter(), {"deployment": {"resources": [{"urn": "urn:pulumi:dev::o::aws:sqs/queue:Queue::orders",
                                                     "type": "aws:sqs/queue:Queue", "id": "q-1"}]}}, "orders", "aws"),
    (PulumiAdapter(), {"deployment": {"resources": [{"urn": "urn:pulumi:dev::o::azure-native:storage:StorageAccount::sa",
                                                     "type": "azure-native:storage:StorageAccount", "id": "/subs/x/sa"}]}}, "sa", "azure"),
    (BicepAdapter(), {"value": [{"properties": {"targetResource": {"id": "/subscriptions/s/rg/x/providers/Microsoft.Storage/storageAccounts/ordersstore",
                                                                    "resourceType": "Microsoft.Storage/storageAccounts"}}}]}, "ordersstore", "azure"),
    (DeploymentManagerAdapter(), [{"name": "orders-vm", "type": "compute.v1.instance", "url": "https://x/orders-vm"}], "orders-vm", "gcp"),
    (KubernetesResourceAdapter(), {"items": [{"apiVersion": "sql.cnrm.cloud.google.com/v1beta1", "kind": "SQLInstance",
                                              "metadata": {"name": "orders-db"}, "status": {"selfLink": "https://x/db"}}]},
     "SQLInstance/orders-db", "gcp"),
])
def test_state_parsers(tmp_path, adapter, payload, addr, cloud):
    p = tmp_path / "state.json"
    p.write_text(json.dumps(payload))
    (r,) = adapter.state(tmp_path, [p])
    assert r.address == addr and r.cloud == cloud and r.ids


# ── live drift and change history, every cloud ────────────────────────────────

def test_drift_from_declared_and_live():
    ds = live.drift_deltas({"aws_lambda_function.n": {"environment": {"variables": {"TABLE": "orders"}}, "timeout": 10}},
                           {"aws_lambda_function.n": {"environment": {"variables": {"TABLE": "x"}}, "timeout": "10",
                                                      "memory": 128}})
    assert [(d.setting, d.after, d.introduced_by) for d in ds] == [("environment.variables.TABLE", "x", OUT_OF_BAND)]
    assert live.drift_deltas({"aws_route.r": {"cidr": "0.0.0.0/0"}}, {"aws_route.r": None})[0].setting == "(resource)"


def test_drift_from_diff_first_skips_monitors():
    items = [{"resource_key": "k", "fields": [{"field": "Enabled", "expected": True, "live": False}],
              "changed_by": "alice", "route": "manual"},
             {"resource_key": "alarm", "fields": [{"field": "Threshold", "expected": 1, "live": 9}], "observer": True}]
    (d,) = live.from_diff_first(items)
    assert d.setting == "Enabled" and d.actor == "alice" and d.introduced_by == OUT_OF_BAND


@pytest.mark.parametrize("ua,tool", [
    ("APN/1.0 HashiCorp/1.0 Terraform/1.10.5 (+https://www.terraform.io) terraform-provider-aws/5.80", "terraform"),
    ("OpenTofu/1.8.0 terraform-provider-aws/5.80", "opentofu"),
    ("aws-sdk-js/2 cloudformation.amazonaws.com", "cloudformation"),
    ("pulumi-resource-aws/6.0 Pulumi/3.140", "pulumi"),
    ("aws-cli/2.17 Python/3.12", "cli"),
    ("Mozilla/5.0 (Windows NT 10.0)", "console"),
    ("google-cloud-sdk gcloud/495", "cli"),
    ("cnrm-controller-manager/1.120", "config-connector"),
])
def test_classify_agent(ua, tool):
    assert history.classify_agent(ua) == tool


def test_history_normalizers():
    aws = history.from_aws([{"eventTime": "2026-12-03T10:00:00Z", "eventName": "UpdateFunctionConfiguration",
                             "userIdentity": {"arn": "arn:aws:iam::1:user/alice"}, "userAgent": "aws-cli/2",
                             "resources": [{"ARN": "arn:aws:lambda:us-east-1:1:function:n"}]}])
    assert aws[0].agent == "cli" and not aws[0].by_iac
    az = history.from_azure([
        {"operationName": {"value": "Microsoft.Resources/deployments/write"}, "correlationId": "c1",
         "eventTimestamp": "t", "resourceId": "/d", "caller": "ci"},
        {"operationName": {"value": "Microsoft.Storage/storageAccounts/write"}, "correlationId": "c1",
         "eventTimestamp": "t", "resourceId": "/sa", "caller": "ci"},
        {"operationName": {"value": "Microsoft.Storage/storageAccounts/write"}, "correlationId": "c2",
         "eventTimestamp": "t", "resourceId": "/sa", "caller": "bob", "claims": {"appid": "c44b4083-3bb0-49c1-b47d-974e53cbdf3c"},
         "httpRequest": {"clientRequestId": "Azure Portal"}}])
    assert [e.agent for e in az if e.resource == "/sa"] == ["azure-deployment", "console"]
    gcp = history.from_gcp([{"timestamp": "t", "protoPayload": {
        "methodName": "cloudsql.instances.update", "resourceName": "projects/p/instances/orders-db",
        "authenticationInfo": {"principalEmail": "bob@x.com"},
        "requestMetadata": {"callerSuppliedUserAgent": "google-cloud-sdk gcloud/495"}}}])
    assert gcp[0].agent == "cli" and gcp[0].resource.endswith("orders-db")
    d = Delta("SQLInstance/orders-db", "settings.tier", "a", "b", OUT_OF_BAND)
    history.attach([d], gcp, lambda a: [refgraph.short_name(a)])
    assert d.when == "t" and "bob@x.com" in d.actor


# ── ledger, kernel, fix compiler ─────────────────────────────────────────────

def _orders(tmp_path):
    lam = ('resource "aws_sqs_queue" "orders" {\n  name = "orders"\n}\n'
           'resource "aws_lambda_function" "api" {\n  timeout = 10\n  environment {\n    variables = {\n'
           '      QUEUE_URL = aws_sqs_queue.orders.url\n    }\n  }\n}\n')
    bad = lam.replace("      QUEUE_URL = aws_sqs_queue.orders.url\n",
                      '      QUEUE_URL      = "https://sqs/orders-v2"\n      CACHE_ENDPOINT = "redis://127.0.0.1:6379"\n')
    return _write(tmp_path / "b", {"main.tf": lam}), _write(tmp_path / "a", {"main.tf": bad})


def test_linker_names_the_change_and_sets_aside_what_the_diagnosis_calls_harmless(tmp_path):
    b, a = _orders(tmp_path)
    deltas = diff_sources(a, b)[0]
    text = ("The api Lambda's QUEUE_URL now points at orders-v2, which doesn't exist. "
            "The redis 127.0.0.1:6379 cache errors are harmless.")
    claims, harmless = propose_claims(text, deltas)
    assert [c.statement.split(":")[0] for c in claims] == ["aws_lambda_function.api environment.variables.QUEUE_URL"]
    assert [d.setting for d in harmless] == ["environment.variables.CACHE_ENDPOINT"]
    assert link_text(text, deltas)[0][1] > 3


def test_engine_reverts_only_the_blamed_setting(tmp_path):
    b, a = _orders(tmp_path)
    r = analyze(a, "QUEUE_URL points at orders-v2, a queue that doesn't exist. Cache errors are harmless.",
                "POST /orders returns 500", baseline=b)
    (fx,) = r.fixes
    assert fx.direction == "revert_change" and fx.resource == "aws_lambda_function.api"
    assert "+      QUEUE_URL = aws_sqs_queue.orders.url" in fx.patch
    assert "CACHE_ENDPOINT" not in "".join(x for x in fx.patch.splitlines() if x.startswith(("+", "-")) and not x.startswith(("+++", "---")))


def test_engine_reapplies_drift_and_leaves_source_alone(tmp_path):
    b, a = _orders(tmp_path)
    drift = [Delta("aws_sqs_queue.orders", "(resource)", "exists", None, OUT_OF_BAND, source="live drift")]
    r = analyze(b, "The orders queue was deleted outside Terraform.", "orders stay pending", baseline=b, drift=drift)
    (fx,) = r.fixes
    assert fx.direction == "reapply_iac" and fx.patch == "" and any("apply" in c for c in fx.commands)
    assert fx.owner and fx.owner.file == "main.tf"


def test_timing_refutes_a_change_after_the_symptom(tmp_path):
    b, _ = _orders(tmp_path)
    late = Delta("aws_lambda_function.api", "timeout", 10, 1, OUT_OF_BAND, when="2026-12-03T10:30:00Z")
    r = analyze(b, "The api timeout was lowered to 1.", "errors", baseline=b, drift=[late], onset="2026-12-03T10:00:00Z")
    assert r.verdicts and r.verdicts[0].status != VERIFIED and not r.fixes


def test_healthy_system_gets_no_fix(tmp_path):
    b, _ = _orders(tmp_path)
    r = analyze(b, "No fault found.", "all good", baseline=b)
    assert not r.claims and not r.fixes


def test_reference_graph_hops(tmp_path):
    b, _ = _orders(tmp_path)
    adapters = ad.detect(b)
    from cloudctl.debug.spg.source_diff import read_tree
    g = refgraph.edges(refgraph.declarations(adapters, read_tree(b, adapters)))
    assert refgraph.hops(g, ["aws_lambda_function.api"], "aws_sqs_queue.orders") == 1


# ── signatures ───────────────────────────────────────────────────────────────

def test_setting_kind():
    assert setting_kind("policy.Statement.Action") == "permission"
    assert setting_kind("timeout") == "timeout"
    assert setting_kind("default_route_settings.throttling_rate_limit") == "throttling"
    assert setting_kind("from_port") == "network"


def test_signature_model_learns_and_round_trips(tmp_path):
    m = SignatureModel()
    for _ in range(3):
        m.observe("permission", "AccessDenied: not authorized to perform dynamodb:PutItem")
        m.observe("timeout", "Task timed out after 3.00 seconds")
    assert m.agrees("User is not authorized to perform sqs:SendMessage (AccessDenied)", "permission") is True
    assert m.agrees("User is not authorized to perform sqs:SendMessage (AccessDenied)", "timeout") is False
    assert m.agrees("completely unrelated words", "permission") is None
    m.save(tmp_path / "s.json")
    assert SignatureModel.load(tmp_path / "s.json").to_dict() == m.to_dict()


def test_cdk_context_and_pulumi_config_are_params_with_readers(tmp_path):
    cdk_b = {"cdk.json": '{\n  "app": "python3 app.py",\n  "context": {\n    "conc": -1\n  }\n}\n',
             "stack.py": 'conc = self.node.try_get_context("conc")\nfn = lambda_.Function(self, "Worker",\n'
                         '    reserved_concurrent_executions=conc,\n)\n'}
    cdk_a = {**cdk_b, "cdk.json": cdk_b["cdk.json"].replace("-1", "1")}
    (d,) = diff_sources(_write(tmp_path / "ca", cdk_a), _write(tmp_path / "cb", cdk_b))[0]
    assert d.address == "context.conc" and d.resources == ["Worker"]
    pb = {"Pulumi.yaml": "name: o\nruntime: python\nconfig:\n  conc:\n    type: integer\n    default: -1\n",
          "__main__.py": 'conc = cfg.get_int("conc")\nfn = aws.lambda_.Function("worker",\n'
                         '    reserved_concurrent_executions=conc,\n)\n'}
    pa = {**pb, "Pulumi.yaml": pb["Pulumi.yaml"].replace("-1", "1")}
    (d,) = diff_sources(_write(tmp_path / "pa", pa), _write(tmp_path / "pb", pb))[0]
    assert d.address == "config.conc" and d.resources == ["worker"]


def test_parity_same_fix_in_terraform_cdk_and_pulumi():
    sys.path.insert(0, str(Path(__file__).parents[1] / "e2e" / "evalset"))
    import spg_parity
    res = spg_parity.run()
    assert res["same"] == res["n"] and all(v == res["n"] for v in res["right"].values())


def test_offline_bench_holds():
    sys.path.insert(0, str(Path(__file__).parents[1] / "e2e" / "evalset"))
    import spg_bench
    s = spg_bench.run(None, None)["summary"]["all"]
    assert s["controls_clean_spg"] == s["controls"]
    assert s["spg_pass"] >= 25 and s["spg_target"] >= 26


# ---------------------------------------------------------------- pre-deploy

from cloudctl.debug.spg import predeploy  # noqa: E402

_APP_TF = {
    "main.tf": '''
resource "aws_apigatewayv2_api" "web" {
  name = "web"
}

resource "aws_apigatewayv2_integration" "web" {
  api_id           = aws_apigatewayv2_api.web.id
  integration_uri  = aws_lambda_function.api.invoke_arn
}

resource "aws_lambda_function" "api" {
  function_name = "api"
  role          = aws_iam_role.api.arn
  memory_size   = 256
  environment {
    variables = {
      QUEUE_URL = aws_sqs_queue.jobs.url
    }
  }
}

resource "aws_sqs_queue" "jobs" {
  name = "jobs"
}

resource "aws_iam_role" "api" {
  name = "api"
}

resource "aws_iam_role_policy" "api" {
  role   = aws_iam_role.api.id
  policy = jsonencode({ Statement = [{ Action = ["sqs:SendMessage"], Resource = aws_sqs_queue.jobs.arn }] })
}
'''}


def _tf_app(tmp_path: Path, edits: dict[str, str] | None = None) -> tuple[Path, Path]:
    base = _write(tmp_path / "base", dict(_APP_TF))
    files = dict(_APP_TF)
    for old, new in (edits or {}).items():
        files["main.tf"] = files["main.tf"].replace(old, new)
    return base, _write(tmp_path / "new", files)


def test_predeploy_repoint_is_high_with_path(tmp_path):
    base, new = _tf_app(tmp_path, {"QUEUE_URL = aws_sqs_queue.jobs.url": 'QUEUE_URL = "https://example/jobs-v2"'})
    ws = predeploy.check(new, baseline=base)
    assert ws and ws[0].risk == predeploy.HIGH
    assert ws[0].address == "aws_lambda_function.api"
    assert ws[0].path[0].startswith("aws_apigatewayv2") and ws[0].path[-1] == "aws_lambda_function.api"


def test_predeploy_harmless_change_is_quiet(tmp_path):
    base, new = _tf_app(tmp_path, {"memory_size   = 256": "memory_size   = 512"})
    ws = predeploy.check(new, baseline=base)
    assert all(w.risk == predeploy.LOW for w in ws)


def test_predeploy_permission_swap_reaches_policy_through_role(tmp_path):
    base, new = _tf_app(tmp_path, {'["sqs:SendMessage"]': '["sqs:GetQueueUrl"]'})
    ws = predeploy.check(new, baseline=base)
    w = ws[0]
    assert w.risk == predeploy.HIGH and w.address == "aws_iam_role_policy.api"
    assert w.path[-2:] == ["aws_iam_role.api", "aws_iam_role_policy.api"]


def test_predeploy_terraform_plan_reader(tmp_path):
    base, new = _tf_app(tmp_path)
    plan = {"format_version": "1.2", "resource_changes": [
        {"address": "aws_sqs_queue.jobs", "mode": "managed", "type": "aws_sqs_queue", "name": "jobs",
         "change": {"actions": ["delete", "create"], "before": {"name": "jobs"}, "after": {"name": "jobs2"},
                    "after_unknown": {"arn": True, "url": True}}},
        {"address": "aws_lambda_function.api", "mode": "managed", "type": "aws_lambda_function", "name": "api",
         "change": {"actions": ["update"], "before": {"memory_size": 256, "last_modified": "x"},
                    "after": {"memory_size": 128}, "after_unknown": {"last_modified": True}}},
        {"address": "data.aws_caller_identity.me", "mode": "data", "change": {"actions": ["read"]}}]}
    p = tmp_path / "plan.json"
    p.write_text(json.dumps(plan), encoding="utf-8")
    ds = predeploy.read_plan(p)
    assert {(d.address, d.setting) for d in ds} >= {("aws_sqs_queue.jobs", "(resource)"), ("aws_sqs_queue.jobs", "name"),
                                                    ("aws_lambda_function.api", "memory_size")}
    ws = predeploy.check(new, plan=p)
    by = {(w.address, w.setting): w for w in ws}
    assert by[("aws_sqs_queue.jobs", "(resource)")].action == "replace"
    assert by[("aws_lambda_function.api", "memory_size")].risk == predeploy.HIGH   # 256 -> 128 on the request path
    assert ("aws_lambda_function.api", "last_modified") not in by                  # provider-computed


def test_predeploy_change_set_and_templates():
    cs = {"ChangeSetName": "x", "Changes": [
        {"Type": "Resource", "ResourceChange": {"Action": "Modify", "LogicalResourceId": "WorkerFn",
                                                "ResourceType": "AWS::Lambda::Function", "Replacement": "False",
                                                "Details": [{"Target": {"Attribute": "Properties", "Name": "ReservedConcurrentExecutions"}}]}},
        {"Type": "Resource", "ResourceChange": {"Action": "Remove", "LogicalResourceId": "Route"}}]}
    ds = predeploy.from_change_set(cs)
    assert ("WorkerFn", "reserved_concurrent_executions") in {(d.address, d.setting) for d in ds}
    assert ("Route", "(resource)") in {(d.address, d.setting) for d in ds}
    old = {"Resources": {"Fn": {"Type": "AWS::Lambda::Function", "Properties": {"Timeout": 30, "Tags": [{"Key": "a", "Value": "b"}]}}}}
    new = {"Resources": {"Fn": {"Type": "AWS::Lambda::Function", "Properties": {"Timeout": 3, "Tags": [{"Key": "a", "Value": "c"}]}}}}
    ds = predeploy.from_templates(old, new)
    assert ("Fn", "Timeout", 30, 3) in {(d.address, d.setting, d.before, d.after) for d in ds}


def test_predeploy_pulumi_preview_and_what_if():
    pv = {"steps": [
        {"op": "update", "urn": "urn:pulumi:dev::app::aws:lambda/function:Function::worker",
         "oldState": {"inputs": {"timeout": 30, "environment": {"variables": {"Q": "a"}}}},
         "newState": {"inputs": {"timeout": 30, "environment": {"variables": {"Q": "b"}}}}},
        {"op": "delete", "urn": "urn:pulumi:dev::app::aws:ec2/route:Route::internet"},
        {"op": "same", "urn": "urn:pulumi:dev::app::aws:s3/bucket:Bucket::b"}]}
    got = {(d.address, d.setting, d.after) for d in predeploy.from_pulumi_preview(pv)}
    assert ("worker", "environment.variables.Q", "b") in got and ("internet", "(resource)", None) in got
    wi = {"status": "Succeeded", "changes": [
        {"resourceId": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Web/sites/api", "changeType": "Modify",
         "delta": [{"path": "properties.siteConfig", "propertyChangeType": "Modify", "children": [
             {"path": "minTlsVersion", "propertyChangeType": "Modify", "before": "1.2", "after": "1.0"}]}]},
        {"resourceId": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/routeTables/rt", "changeType": "Delete"},
        {"resourceId": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Web/sites/x", "changeType": "NoChange"}]}
    got = {(d.address, d.setting) for d in predeploy.from_what_if(wi)}
    assert got == {("api", "site_config.min_tls_version"), ("rt", "(resource)")}


def test_predeploy_bench_threshold():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "e2e" / "evalset"))
    import spg_predeploy
    s = spg_predeploy.run(None)["summary"]
    assert s["caught_high"] >= 25 and s["harmless_high"] == 0


def test_two_settings_of_one_block_get_one_patch(tmp_path):
    """from_port and to_port both changed: one fix whose patch applies whole."""
    rule = ('resource "aws_security_group" "w" {{\n  name = "w"\n}}\n\n'
            'resource "aws_vpc_security_group_egress_rule" "https" {{\n'
            '  security_group_id = aws_security_group.w.id\n  ip_protocol       = "tcp"\n'
            '  from_port         = {p}\n  to_port           = {p}\n}}\n')
    base, new = tmp_path / "base", tmp_path / "new"
    base.mkdir(), new.mkdir()
    (base / "main.tf").write_text(rule.format(p=443), encoding="utf-8")
    (new / "main.tf").write_text(rule.format(p=80), encoding="utf-8")
    r = analyze(new, diagnosis_text="The egress rule allows port 80 instead of 443.", baseline=base)
    assert len(r.fixes) == 1
    fx = r.fixes[0]
    assert fx.resource == "aws_vpc_security_group_egress_rule.https"
    assert fx.patch.count("-  from_port         = 80") == 1 and fx.patch.count("+  to_port           = 443") == 1
    import subprocess  # noqa: PLC0415
    subprocess.run(["git", "init", "-q"], cwd=new, check=True)
    (tmp_path / "fix.diff").write_text(fx.patch, encoding="utf-8")
    subprocess.run(["git", "apply", str(tmp_path / "fix.diff")], cwd=new, check=True)
    assert (new / "main.tf").read_text(encoding="utf-8") == rule.format(p=443)

"""The live-vs-IaC check compares every setting the IaC declares, for any
resource type, and doesn't call what the cloud fills in or renames a change.

The miss that started this: an ECS service scaled to 0 tasks by hand (evalset
w05) was never compared, because Cloud Control names an ECS service by two
parts (``ServiceArn|Cluster``) and the read was given only the ARN. The fix is
general (the type's own primary identifier), so these tests use a fake Cloud
Control that enforces compound identifiers the way the real one does, and the
same scale-to-0 in Terraform, Pulumi, CloudFormation and CDK shapes."""

from __future__ import annotations

import json
import sys
import types

import pytest

from cloudctl.debug.diff_first import identity
from cloudctl.debug.diff_first.drift import compute_drift
from cloudctl.debug.diff_first.iac import (
    CloudFormationAdapter,
    ExpectedState,
    PulumiAdapter,
    TerraformAdapter,
)
from cloudctl.debug.diff_first.live import NOT_FOUND, RecordedLive
from cloudctl.debug.diff_first.model import Resource
from cloudctl.debug.diff_first.normalize import compare_configs, diff_configs

ACCT = "123456789012"
CLUSTER_ARN = f"arn:aws:ecs:us-east-1:{ACCT}:cluster/ev-worker"
SERVICE_ARN = f"arn:aws:ecs:us-east-1:{ACCT}:service/ev-worker/ev-worker"
TASKDEF_ARN = f"arn:aws:ecs:us-east-1:{ACCT}:task-definition/ev-worker:3"

# What Cloud Control GetResource returns for the service after `desiredCount=0`.
LIVE_SERVICE = {
    "ServiceArn": SERVICE_ARN, "ServiceName": "ev-worker", "Cluster": CLUSTER_ARN,
    "DesiredCount": 0, "LaunchType": "FARGATE", "TaskDefinition": TASKDEF_ARN,
    "PlatformVersion": "LATEST", "SchedulingStrategy": "REPLICA", "EnableECSManagedTags": False,
    "PropagateTags": "NONE", "AvailabilityZoneRebalancing": "ENABLED",
    "DeploymentConfiguration": {"MaximumPercent": 200, "MinimumHealthyPercent": 100,
                                "DeploymentCircuitBreaker": {"Enable": False, "Rollback": False}},
    "NetworkConfiguration": {"AwsvpcConfiguration": {"AssignPublicIp": "ENABLED",
                                                     "SecurityGroups": ["sg-0abc"],
                                                     "Subnets": ["subnet-1", "subnet-2"]}},
}


# ── a fake AWS that names resources the way Cloud Control does ───────────────

class _ClientError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


@pytest.fixture
def fake_botocore(monkeypatch, tmp_path):
    exc = types.ModuleType("botocore.exceptions")
    exc.ClientError = _ClientError
    cfg = types.ModuleType("botocore.config")
    cfg.Config = lambda **kw: kw
    pkg = types.ModuleType("botocore")
    monkeypatch.setitem(sys.modules, "botocore", pkg)
    monkeypatch.setitem(sys.modules, "botocore.exceptions", exc)
    monkeypatch.setitem(sys.modules, "botocore.config", cfg)
    monkeypatch.setenv("CLOUDCTL_HOME", str(tmp_path))
    identity._mem.clear()
    yield
    identity._mem.clear()


class FakeCloud:
    """GetResource accepts only the full primary identifier, as Cloud Control does:
    an ECS service by ``ServiceArn|Cluster``. DescribeType is denied (offline), so
    the shipped fallback has to carry the identifier."""

    def __init__(self, live: dict[tuple[str, str], dict], schemas: dict | None = None):
        self.live, self.schemas, self.calls = live, schemas or {}, []

    def client(self, svc, **kw):
        return self

    def get_resource(self, TypeName, Identifier):
        self.calls.append((TypeName, Identifier))
        if (TypeName, Identifier) in self.live:
            return {"ResourceDescription": {"Properties": json.dumps(self.live[(TypeName, Identifier)])}}
        if TypeName == "AWS::ECS::Service" and "|" not in Identifier:
            raise _ClientError("InvalidRequestException")
        raise _ClientError("ResourceNotFoundException")

    def describe_type(self, Type, TypeName):
        if TypeName in self.schemas:
            return {"Schema": json.dumps(self.schemas[TypeName])}
        raise _ClientError("AccessDeniedException")


def _aws(cloud: FakeCloud):
    from cloudctl.debug.diff_first.live import AwsLive
    return AwsLive(cloud, "us-east-1")


def _tf_service(desired=1) -> Resource:
    state = {"version": 4, "resources": [{
        "mode": "managed", "type": "aws_ecs_service", "name": "worker",
        "instances": [{"attributes": {
            "id": SERVICE_ARN, "name": "ev-worker", "cluster": CLUSTER_ARN, "desired_count": desired,
            "launch_type": "FARGATE", "task_definition": TASKDEF_ARN, "platform_version": "LATEST",
            "scheduling_strategy": "REPLICA", "enable_ecs_managed_tags": False, "propagate_tags": "NONE",
            "deployment_maximum_percent": 200, "deployment_minimum_healthy_percent": 100,
            "network_configuration": [{"assign_public_ip": True, "security_groups": ["sg-0abc"],
                                       "subnets": ["subnet-2", "subnet-1"]}],
            "load_balancer": [], "service_registries": [], "capacity_provider_strategy": [],
            "health_check_grace_period_seconds": 0, "iam_role": "", "triggers": {},
            "wait_for_steady_state": False, "force_new_deployment": None, "tags_all": {},
        }}]}]}
    return TerraformAdapter.parse_state(state)[0]


def _drift_fields(items, key):
    hit = [d for d in items if d.resource_key == key]
    return {f["field"]: (f["expected"], f["live"]) for d in hit for f in d.fields}


# ── the miss itself, in every IaC shape ──────────────────────────────────────

def test_terraform_ecs_service_scaled_to_zero_is_drift(fake_botocore):
    r = _tf_service()
    cloud = FakeCloud({("AWS::ECS::Service", f"{SERVICE_ARN}|{CLUSTER_ARN}"): LIVE_SERVICE})
    items, stats, _ = compute_drift(ExpectedState("terraform", resources={r.key: r}), _aws(cloud))
    assert stats["unreadable"] == 0 and stats["unreadable_keys"] == []
    assert _drift_fields(items, "aws_ecs_service.worker") == {"desiredcount": (1.0, 0.0)}
    # the bare ARN was tried and refused; the schema's compound id was used
    assert ("AWS::ECS::Service", f"{SERVICE_ARN}|{CLUSTER_ARN}") in cloud.calls


def test_before_the_fix_the_service_was_unreadable(fake_botocore):
    """The old identifier (the IaC's own id) is what failed: kept as a record of
    why w05 showed "No change found"."""
    from cloudctl.debug.diff_first.live import _cc_identifier
    assert _cc_identifier(_tf_service()) == SERVICE_ARN
    with pytest.raises(_ClientError):
        FakeCloud({}).get_resource(TypeName="AWS::ECS::Service", Identifier=SERVICE_ARN)


def test_pulumi_ecs_service_scaled_to_zero_is_drift(fake_botocore):
    export = {"deployment": {"resources": [{
        "urn": "urn:pulumi:dev::worker::aws:ecs/service:Service::worker", "type": "aws:ecs/service:Service",
        "id": SERVICE_ARN,
        "outputs": {"name": "ev-worker", "cluster": CLUSTER_ARN, "desiredCount": 2, "launchType": "FARGATE",
                    "taskDefinition": TASKDEF_ARN, "networkConfiguration": {
                        "assignPublicIp": True, "securityGroups": ["sg-0abc"], "subnets": ["subnet-1", "subnet-2"]}},
    }]}}
    r = PulumiAdapter.parse_export(export)[0]
    cloud = FakeCloud({("AWS::ECS::Service", f"{SERVICE_ARN}|{CLUSTER_ARN}"): LIVE_SERVICE})
    items, stats, _ = compute_drift(ExpectedState("pulumi", resources={r.key: r}), _aws(cloud))
    assert stats["unreadable"] == 0
    assert _drift_fields(items, r.key) == {"desiredcount": (2.0, 0.0)}


CFN_TEMPLATE = {
    "Parameters": {"WorkerCount": {"Type": "Number", "Default": 1}},
    "Resources": {
        "Cluster": {"Type": "AWS::ECS::Cluster", "Properties": {"ClusterName": "ev-worker"}},
        "WorkerService": {"Type": "AWS::ECS::Service", "Properties": {
            "ServiceName": "ev-worker", "Cluster": {"Ref": "Cluster"}, "DesiredCount": {"Ref": "WorkerCount"},
            "LaunchType": "FARGATE", "TaskDefinition": {"Ref": "TaskDef"}}},
    },
}


class _StackLive(RecordedLive):
    """Recorded stack data plus the fake Cloud Control for reads."""

    def __init__(self, data, aws):
        super().__init__(data)
        self.aws = aws

    def read(self, resource):
        return self.aws.read(resource)


@pytest.mark.parametrize("cdk", [False, True])
def test_cloudformation_and_cdk_scaled_to_zero_is_drift(fake_botocore, tmp_path, cdk):
    """A template setting given as a parameter compares with the deployed
    parameter value; the compound id gets its Cluster from the stack."""
    root = tmp_path / "app"
    if cdk:
        out = root / "cdk.out"
        out.mkdir(parents=True)
        (root / "cdk.json").write_text("{}")
        tpl = json.loads(json.dumps(CFN_TEMPLATE))
        tpl["Resources"]["WorkerService"]["Properties"]["DesiredCount"] = 1   # CDK synthesises the number
        (out / "ev-worker.template.json").write_text(json.dumps(tpl))
        (out / "manifest.json").write_text(json.dumps({"artifacts": {"ev-worker": {
            "type": "aws:cloudformation:stack",
            "properties": {"templateFile": "ev-worker.template.json", "stackName": "ev-worker"}}}}))
    else:
        root.mkdir()
        (root / "ev-worker.json").write_text(json.dumps(CFN_TEMPLATE))
    stacks = {"ev-worker": {
        "resources": [{"LogicalResourceId": "Cluster", "PhysicalResourceId": "ev-worker"},
                      {"LogicalResourceId": "WorkerService", "PhysicalResourceId": SERVICE_ARN}],
        "drifts": [], "parameters": {"WorkerCount": "1"}}}
    cloud = FakeCloud({("AWS::ECS::Service", f"{SERVICE_ARN}|ev-worker"): {**LIVE_SERVICE, "Cluster": "ev-worker"},
                       ("AWS::ECS::Cluster", "ev-worker"): {"ClusterName": "ev-worker"}})
    live = _StackLive({"stacks": stacks}, _aws(cloud))
    st = CloudFormationAdapter().load(root, live)
    assert st.resources, st.unavailable
    items, stats, _ = compute_drift(st, live)
    svc = next(k for k in st.resources if k.endswith("/WorkerService"))
    assert svc not in stats["unreadable_keys"]
    assert _drift_fields(items, svc) == {"desiredcount": (1.0, 0.0)}


def test_cloudformation_without_parameter_values_says_so(fake_botocore, tmp_path):
    root = tmp_path / "app"
    root.mkdir()
    (root / "ev-worker.json").write_text(json.dumps(CFN_TEMPLATE))

    class NoParams(RecordedLive):
        def stack_parameters(self, stack):
            raise RuntimeError("denied")
    st = CloudFormationAdapter().load(root, NoParams({"stacks": {"ev-worker": {"resources": []}}}))
    assert any("parameter values unavailable" in n for n in st.notes)


# ── no new false alarms from what the cloud fills in or renames ──────────────

def test_unchanged_service_is_not_drift(fake_botocore):
    """Same service, nothing changed: TF state's computed attributes, the API's
    defaults, the extra NetworkConfiguration.AwsvpcConfiguration level, true vs
    ENABLED, subnet order and the API-only keys must all stay quiet."""
    live = {**LIVE_SERVICE, "DesiredCount": 1}
    fields, cov = compare_configs(_tf_service().config, live)
    assert fields == []
    assert cov["compared"] >= 8
    # the network settings were paired across the wrapper level, not skipped
    assert "networkconfiguration.assignpublicip" not in cov["not_compared"]
    assert "networkconfiguration.subnets" not in cov["not_compared"]


def test_hand_changed_network_setting_is_found_through_the_wrapper_level():
    exp = {"network_configuration": [{"assign_public_ip": True, "subnets": ["subnet-1"]}]}
    live = {"NetworkConfiguration": {"AwsvpcConfiguration": {"AssignPublicIp": "DISABLED", "Subnets": ["subnet-1"]}}}
    assert diff_configs(exp, live) == [
        {"field": "networkconfiguration.assignpublicip", "expected": True, "live": "DISABLED"}]


def test_unit_word_spellings_pair_up():
    exp = {"visibility_timeout_seconds": 30, "message_retention_seconds": 345600}
    assert diff_configs(exp, {"VisibilityTimeout": 30, "MessageRetentionPeriod": 345600}) == []
    assert diff_configs(exp, {"VisibilityTimeout": 0, "MessageRetentionPeriod": 345600}) == [
        {"field": "visibilitytimeoutseconds", "expected": 30.0, "live": 0.0}]


def test_ambiguous_spellings_stay_unpaired():
    """Two live keys could be the same setting: nothing is guessed."""
    fields, cov = compare_configs({"timeout_seconds": 3}, {"Timeout": 30, "TimeoutPeriod": 30})
    assert fields == [] and cov["not_compared"] == ["timeoutseconds"]


def test_removed_environment_variable_is_drift():
    exp = {"environment": [{"variables": {"TABLE_NAME": "orders", "QUEUE_URL": "q"}}]}
    live = {"Environment": {"Variables": {"QUEUE_URL": "q"}}}
    assert diff_configs(exp, live) == [{"field": "environment.variables.tablename", "expected": "orders",
                                        "live": None}]


def test_api_leaving_out_a_default_is_not_a_removal():
    """A switch or number the API omits is a default, not a hand removal; and a
    block where the API reports keys the IaC doesn't declare isn't the same map."""
    exp = {"vpc_config": [{"ipv6_allowed_for_dual_stack": False, "subnet_ids": ["s"]}],
           "criteria": [{"aggregation": "Total", "metric_name": "Http5xx"}]}
    live = {"VpcConfig": {"SubnetIds": ["s"]},
            "criteria": {"metricName": "Http5xx", "odataType": "SingleResourceMultipleMetricCriteria"}}
    assert diff_configs(exp, live) == []


def test_coverage_lists_declared_settings_with_no_live_counterpart():
    _, cov = compare_configs({"memory_size": 128, "reserved_concurrent_executions": 5, "role": "r"},
                             {"MemorySize": 128, "Role": "r"})
    assert cov["compared"] == 2 and cov["not_compared"] == ["reservedconcurrentexecutions"]


# ── identifiers ──────────────────────────────────────────────────────────────

def test_registry_schema_is_used_and_cached(fake_botocore, tmp_path):
    cloud = FakeCloud({}, schemas={"AWS::Foo::Bar": {"primaryIdentifier": ["/properties/ParentId",
                                                                           "/properties/BarName"]}})
    props = identity.primary_id("AWS::Foo::Bar", lambda t: cloud.describe_type(Type="RESOURCE", TypeName=t)["Schema"])
    assert props == ("ParentId", "BarName")
    identity._mem.clear()
    assert identity.primary_id("AWS::Foo::Bar") == ("ParentId", "BarName")      # from the disk cache
    r = Resource("x", "AWS::Foo::Bar", name="b1", physical_id="p-1", config={"parent_id": "par-9"})
    assert identity.identifier_candidates(r, props)[0] == ("par-9|b1", True)


def test_api_route_and_role_policy_get_compound_ids(fake_botocore):
    route = Resource("aws_apigatewayv2_route.get", "AWS::ApiGatewayV2::Route", physical_id="rt-1",
                     config={"api_id": "api-7", "route_key": "GET /order/{id}"})
    assert identity.identifier_candidates(route, identity.primary_id(route.type))[0] == ("api-7|rt-1", True)
    pol = Resource("aws_iam_role_policy.p", "AWS::IAM::RolePolicy", physical_id="role-a:pol-a",
                   config={"name": "pol-a", "role": "role-a"})
    assert identity.identifier_candidates(pol, identity.primary_id(pol.type))[0] == ("pol-a|role-a", True)


def test_only_a_full_identifier_can_say_deleted(fake_botocore):
    """A guessed identifier that comes back NotFound must not make a live
    resource look deleted."""
    r = Resource("aws_ecs_service.worker", "AWS::ECS::Service", physical_id=SERVICE_ARN, config={})
    assert _aws(FakeCloud({})).read(r) is None                 # no Cluster: can't build the id -> unread
    r.config = {"cluster": CLUSTER_ARN}
    assert _aws(FakeCloud({})).read(r) is NOT_FOUND            # full id says it's gone


def test_unreadable_resources_are_listed(fake_botocore):
    r = Resource("aws_ecs_service.worker", "AWS::ECS::Service", physical_id=SERVICE_ARN, config={})
    _, stats, _ = compute_drift(ExpectedState("terraform", resources={r.key: r}), _aws(FakeCloud({})))
    assert stats["unreadable_keys"] == ["aws_ecs_service.worker"]


def test_combined_does_not_claim_live_matches_when_some_was_unread():
    from cloudctl.debug.combined.engine import Verdict
    from cloudctl.debug.combined.report import to_result
    v = Verdict("no_changes", "LOW", unread=["aws_ecs_service.worker"],
                missing=["live config of 1 resource(s) couldn't be read (aws_ecs_service.worker), so hand "
                         "changes to them aren't in view"])
    res = to_result(v, {})
    assert "couldn't be read" in res["root_cause"]
    assert "the live config matches the IaC" not in res["root_cause"]
    assert res["missing_data"][0].startswith("live config of 1 resource(s)")

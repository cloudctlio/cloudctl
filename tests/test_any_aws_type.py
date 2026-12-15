"""Every AWS resource the IaC declares is read live, whatever its type, and the
fix text says what the IaC really sets.

What started this: in the w05 live run, 12 of the app's 24 resources (the VPC,
subnets, routes, internet gateway, security group and its rule, SSM parameter,
ECS cluster) were never read, because only 35 Terraform types had a known AWS
type name. The type is now worked out from AWS's own list of resource types,
and each guess is confirmed by reading the resource by its own id. Separately,
the fix for a hand-scaled service said "the IaC doesn't set desiredcount" when
the Terraform has ``desired_count = var.worker_count``."""

from __future__ import annotations

import copy
import json
import sys
import types
from types import SimpleNamespace

import pytest

from cloudctl.debug.diff_first import aws_types, identity
from cloudctl.debug.diff_first.aws_types import candidate_types, terraform_name, words
from cloudctl.debug.diff_first.drift import compute_drift
from cloudctl.debug.diff_first.iac import ExpectedState, TerraformAdapter
from cloudctl.debug.diff_first.live import RecordedLive
from cloudctl.debug.diff_first.normalize import compare_configs
from cloudctl.debug.diff_first.recording import RecordingLive
from cloudctl.debug.spg.fixgen import compile_fix, declares
from cloudctl.debug.spg.model import OUT_OF_BAND, Delta

ACCT = "111122223333"
TAGS_TF = {"cctl-eval": "w05"}
TAGS_CC = [{"Key": "cctl-eval", "Value": "w05"}]
CLUSTER_ARN = f"arn:aws:ecs:us-east-1:{ACCT}:cluster/cctl-ev-w05"

# A slice of the AWS type registry, with the look-alikes that must NOT be picked.
REGISTRY = """AWS::EC2::VPC AWS::EC2::VPCEndpoint AWS::EC2::VPCGatewayAttachment AWS::EC2::VPCCidrBlock
AWS::EC2::Subnet AWS::EC2::SubnetCidrBlock AWS::EC2::SubnetRouteTableAssociation
AWS::EC2::SubnetNetworkAclAssociation AWS::EC2::GatewayRouteTableAssociation AWS::EC2::RouteTable
AWS::EC2::Route AWS::EC2::LocalGatewayRoute AWS::EC2::TransitGatewayRoute
AWS::EC2::TransitGatewayRouteTableAssociation AWS::EC2::InternetGateway AWS::EC2::EgressOnlyInternetGateway
AWS::EC2::SecurityGroup AWS::EC2::SecurityGroupIngress AWS::EC2::SecurityGroupEgress
AWS::EC2::SecurityGroupVpcAssociation AWS::EC2::Instance AWS::EC2::EIP AWS::EC2::NatGateway
AWS::ECS::Cluster AWS::ECS::ClusterCapacityProviderAssociations AWS::ECS::Service AWS::ECS::TaskDefinition
AWS::SSM::Parameter AWS::SSM::Document AWS::ApiGatewayV2::Route AWS::RDS::DBInstance AWS::RDS::DBCluster
AWS::EKS::Cluster AWS::EKS::Nodegroup AWS::SQS::Queue""".split()  # noqa: SIM905 - a pasted list reads better

# Terraform state attributes (AWS provider 5.x) and what Cloud Control returns,
# for the 12 resources w05 couldn't read: (tf type, physical id, attrs, CC type, CC id, CC properties)
W05 = {
    "aws_vpc.main": ("aws_vpc", "vpc-0a1", {
        "arn": f"arn:aws:ec2:us-east-1:{ACCT}:vpc/vpc-0a1", "assign_generated_ipv6_cidr_block": False,
        "cidr_block": "10.42.0.0/16", "default_network_acl_id": "acl-1", "default_route_table_id": "rtb-main",
        "default_security_group_id": "sg-def", "enable_dns_hostnames": True, "enable_dns_support": True,
        "id": "vpc-0a1", "instance_tenancy": "default", "ipv6_cidr_block": "", "ipv6_netmask_length": 0,
        "main_route_table_id": "rtb-main", "owner_id": ACCT, "tags": TAGS_TF, "tags_all": TAGS_TF},
        "AWS::EC2::VPC", "vpc-0a1",
        {"CidrBlock": "10.42.0.0/16", "CidrBlockAssociations": ["vpc-cidr-assoc-1"], "DefaultNetworkAcl": "acl-1",
         "DefaultSecurityGroup": "sg-def", "EnableDnsHostnames": True, "EnableDnsSupport": True,
         "InstanceTenancy": "default", "Ipv6CidrBlocks": [], "Tags": TAGS_CC, "VpcId": "vpc-0a1"}),
    "aws_subnet.public[0]": ("aws_subnet", "subnet-0", {
        "arn": f"arn:aws:ec2:us-east-1:{ACCT}:subnet/subnet-0", "assign_ipv6_address_on_creation": False,
        "availability_zone": "us-east-1a", "availability_zone_id": "use1-az1", "cidr_block": "10.42.0.0/24",
        "enable_dns64": False, "id": "subnet-0", "ipv6_cidr_block": "", "ipv6_native": False,
        "map_public_ip_on_launch": True, "owner_id": ACCT, "private_dns_hostname_type_on_launch": "ip-name",
        "tags": TAGS_TF, "tags_all": TAGS_TF, "vpc_id": "vpc-0a1"},
        "AWS::EC2::Subnet", "subnet-0",
        {"AssignIpv6AddressOnCreation": False, "AvailabilityZone": "us-east-1a", "AvailabilityZoneId": "use1-az1",
         "CidrBlock": "10.42.0.0/24", "EnableDns64": False, "Ipv6Native": False, "MapPublicIpOnLaunch": True,
         "PrivateDnsNameOptionsOnLaunch": {"HostnameType": "ip-name"}, "SubnetId": "subnet-0",
         "Tags": TAGS_CC, "VpcId": "vpc-0a1", "Ipv6CidrBlocks": []}),
    "aws_route_table.public": ("aws_route_table", "rtb-pub", {
        "id": "rtb-pub", "owner_id": ACCT, "propagating_vgws": [],
        "route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1", "nat_gateway_id": ""}],
        "tags": TAGS_TF, "tags_all": TAGS_TF, "vpc_id": "vpc-0a1"},
        "AWS::EC2::RouteTable", "rtb-pub", {"RouteTableId": "rtb-pub", "Tags": TAGS_CC, "VpcId": "vpc-0a1"}),
    "aws_route.internet": ("aws_route", "r-rtb-pub1080289494", {
        "destination_cidr_block": "0.0.0.0/0", "gateway_id": "igw-1", "id": "r-rtb-pub1080289494",
        "local_gateway_id": "", "nat_gateway_id": "", "origin": "CreateRoute", "route_table_id": "rtb-pub",
        "state": "active", "transit_gateway_id": "", "timeouts": None},
        "AWS::EC2::Route", "rtb-pub|0.0.0.0/0",
        {"RouteTableId": "rtb-pub", "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1", "CidrBlock": "0.0.0.0/0"}),
    "aws_internet_gateway.main": ("aws_internet_gateway", "igw-1", {
        "arn": f"arn:aws:ec2:us-east-1:{ACCT}:internet-gateway/igw-1", "id": "igw-1", "owner_id": ACCT,
        "tags": TAGS_TF, "tags_all": TAGS_TF, "vpc_id": "vpc-0a1"},
        "AWS::EC2::InternetGateway", "igw-1", {"InternetGatewayId": "igw-1", "Tags": TAGS_CC}),
    "aws_route_table_association.public[0]": ("aws_route_table_association", "rtbassoc-0", {
        "gateway_id": "", "id": "rtbassoc-0", "route_table_id": "rtb-pub", "subnet_id": "subnet-0"},
        "AWS::EC2::SubnetRouteTableAssociation", "rtbassoc-0",
        {"Id": "rtbassoc-0", "RouteTableId": "rtb-pub", "SubnetId": "subnet-0"}),
    "aws_security_group.worker": ("aws_security_group", "sg-w", {
        "arn": f"arn:aws:ec2:us-east-1:{ACCT}:security-group/sg-w", "description": "worker tasks", "egress": [],
        "id": "sg-w", "ingress": [], "name": "cctl-ev-w05-worker", "name_prefix": "", "owner_id": ACCT,
        "revoke_rules_on_delete": False, "tags": TAGS_TF, "tags_all": TAGS_TF, "vpc_id": "vpc-0a1"},
        "AWS::EC2::SecurityGroup", "sg-w",
        {"GroupDescription": "worker tasks", "GroupName": "cctl-ev-w05-worker", "GroupId": "sg-w", "Id": "sg-w",
         "SecurityGroupEgress": [{"CidrIp": "0.0.0.0/0", "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443}],
         "Tags": TAGS_CC, "VpcId": "vpc-0a1"}),
    "aws_vpc_security_group_egress_rule.worker_https": ("aws_vpc_security_group_egress_rule", "sgr-1", {
        "cidr_ipv4": "0.0.0.0/0", "cidr_ipv6": None, "description": "https out", "from_port": 443, "id": "sgr-1",
        "ip_protocol": "tcp", "security_group_id": "sg-w", "security_group_rule_id": "sgr-1", "to_port": 443},
        "AWS::EC2::SecurityGroupEgress", "sgr-1",
        {"Id": "sgr-1", "GroupId": "sg-w", "IpProtocol": "tcp", "CidrIp": "0.0.0.0/0", "FromPort": 443,
         "ToPort": 443, "Description": "https out"}),
    "aws_ssm_parameter.config": ("aws_ssm_parameter", "/cctl-ev-w05/config", {
        "data_type": "text", "description": "", "id": "/cctl-ev-w05/config", "name": "/cctl-ev-w05/config",
        "tier": "Standard", "type": "String", "value": "{\"batch_size\": 10}", "version": 1, "tags": TAGS_TF},
        "AWS::SSM::Parameter", "/cctl-ev-w05/config",
        {"Name": "/cctl-ev-w05/config", "Type": "String", "Value": "{\"batch_size\": 10}", "DataType": "text",
         "Tier": "Standard"}),
    "aws_ecs_cluster.main": ("aws_ecs_cluster", CLUSTER_ARN, {
        "arn": CLUSTER_ARN, "configuration": [], "id": CLUSTER_ARN, "name": "cctl-ev-w05",
        "setting": [{"name": "containerInsights", "value": "disabled"}], "tags": TAGS_TF},
        "AWS::ECS::Cluster", "cctl-ev-w05",
        {"ClusterName": "cctl-ev-w05", "Arn": CLUSTER_ARN,
         "ClusterSettings": [{"Name": "containerInsights", "Value": "disabled"}], "Tags": TAGS_CC}),
}

# Primary identifiers as the registry publishes them.
SCHEMAS = {
    "AWS::EC2::Route": ["RouteTableId", "CidrBlock"], "AWS::EC2::InternetGateway": ["InternetGatewayId"],
    "AWS::EC2::SubnetRouteTableAssociation": ["Id"], "AWS::EC2::SecurityGroupEgress": ["Id"],
    "AWS::SSM::Parameter": ["Name"], "AWS::EC2::VPC": ["VpcId"], "AWS::EC2::Subnet": ["SubnetId"],
    "AWS::EC2::RouteTable": ["RouteTableId"], "AWS::EC2::SecurityGroup": ["Id"], "AWS::ECS::Cluster": ["ClusterName"],
    "AWS::EC2::GatewayRouteTableAssociation": ["GatewayId"], "AWS::EC2::SubnetCidrBlock": ["Id"],
    "AWS::EC2::VPCCidrBlock": ["Id", "VpcId"],
}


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
    monkeypatch.setitem(sys.modules, "botocore", types.ModuleType("botocore"))
    monkeypatch.setitem(sys.modules, "botocore.exceptions", exc)
    monkeypatch.setitem(sys.modules, "botocore.config", cfg)
    monkeypatch.setenv("CLOUDCTL_HOME", str(tmp_path))
    identity._mem.clear()
    aws_types._mem.clear()
    yield
    identity._mem.clear()
    aws_types._mem.clear()


class FakeCloud:
    """Cloud Control by (type, primary id), the registry's type list and schemas."""

    def __init__(self, live: dict, registry=REGISTRY):
        self.live, self.registry = live, registry
        self.calls: list = []
        self.list_calls = 0

    def client(self, svc, **kw):
        return self

    def get_resource(self, TypeName, Identifier):
        self.calls.append((TypeName, Identifier))
        if (TypeName, Identifier) in self.live:
            return {"ResourceDescription": {"Properties": json.dumps(self.live[(TypeName, Identifier)])}}
        raise _ClientError("ResourceNotFoundException")

    def describe_type(self, Type, TypeName):
        if TypeName in SCHEMAS:
            return {"Schema": json.dumps({"primaryIdentifier": [f"/properties/{p}" for p in SCHEMAS[TypeName]]})}
        raise _ClientError("TypeNotFoundException")

    def list_types(self, **kw):
        self.list_calls += 1
        page = int(kw.get("NextToken") or 0)
        chunk = self.registry[page * 20:(page + 1) * 20]
        out = {"TypeSummaries": [{"TypeName": t} for t in chunk]}
        if (page + 1) * 20 < len(self.registry):
            out["NextToken"] = str(page + 1)
        return out


def _aws(cloud):
    from cloudctl.debug.diff_first.live import AwsLive
    return AwsLive(cloud, "us-east-1")


def _state(pairs=W05) -> ExpectedState:
    state = {"version": 4, "resources": []}
    for key, (tf_type, _pid, attrs, *_rest) in pairs.items():
        base = key.split("[")[0]
        name = base.split(".", 1)[1]
        idx = int(key.split("[")[1].rstrip("]")) if "[" in key else None
        state["resources"].append({"mode": "managed", "type": tf_type, "name": name,
                                   "instances": [{"index_key": idx, "attributes": attrs}]})
    res = {r.key: r for r in TerraformAdapter.parse_state(state)}
    return ExpectedState("terraform", resources=res)


def _live(pairs=W05, change=None):
    live = {(cc_type, cc_id): copy.deepcopy(props) for (_t, _p, _a, cc_type, cc_id, props) in pairs.values()}
    for (k, field), v in (change or {}).items():
        _t, _p, _a, cc_type, cc_id, _props = pairs[k]
        live[(cc_type, cc_id)][field] = v
    return live


def _fields(items, key):
    return {f["field"]: (f["expected"], f["live"]) for d in items if d.resource_key == key for f in d.fields}


# ── the 12 resources w05 couldn't read ───────────────────────────────────────

def test_these_types_had_no_known_aws_name():
    exp = _state()
    assert not any(r.type.startswith("AWS::") for r in exp.resources.values())


def test_every_w05_resource_is_read_and_unchanged_ones_are_quiet(fake_botocore):
    exp = _state()
    items, stats, _ = compute_drift(exp, _aws(FakeCloud(_live())))
    assert stats["unreadable_keys"] == []
    assert stats["compared"] == len(W05)
    assert items == []
    for key, (*_x, cc_type, _cc_id, _props) in W05.items():
        assert exp.resources[key].type == cc_type          # the rest of the checks see the AWS type
        assert stats["types_resolved"][key] == cc_type


@pytest.mark.parametrize("key,field,value,expect", [
    ("aws_route.internet", "GatewayId", "igw-other", ("gatewayid", "igw-1", "igw-other")),
    ("aws_ssm_parameter.config", "Value", "{\"batch_size\": 0}", ("value.batchsize", 10.0, 0.0)),
    ("aws_vpc_security_group_egress_rule.worker_https", "ToPort", 80, ("toport", 443.0, 80.0)),
    ("aws_subnet.public[0]", "MapPublicIpOnLaunch", False, ("mappubliciponlaunch", True, False)),
    ("aws_route_table_association.public[0]", "RouteTableId", "rtb-x", ("routetableid", "rtb-pub", "rtb-x")),
    ("aws_vpc.main", "EnableDnsSupport", False, ("enablednssupport", True, False)),
    ("aws_security_group.worker", "GroupDescription", "changed", ("description", "worker tasks", "changed")),
])
def test_a_hand_change_to_a_newly_read_type_is_drift(fake_botocore, key, field, value, expect):
    items, _, _ = compute_drift(_state(), _aws(FakeCloud(_live(change={(key, field): value}))))
    f, want, got = expect
    assert _fields(items, key) == {f: (want, got)}


def test_ecs_cluster_setting_changed_by_hand_is_drift(fake_botocore):
    live = _live()
    live[("AWS::ECS::Cluster", "cctl-ev-w05")]["ClusterSettings"][0]["Value"] = "enabled"
    items, _, _ = compute_drift(_state(), _aws(FakeCloud(live)))
    assert _fields(items, "aws_ecs_cluster.main") == {"setting.containerinsights": ("disabled", "enabled")}


def test_a_guess_that_finds_nothing_never_says_deleted(fake_botocore):
    """The route table is gone from the account: every guessed type misses. That
    is "couldn't read", not "deleted by hand", since the type was only a guess."""
    live = _live()
    del live[("AWS::EC2::RouteTable", "rtb-pub")]
    items, stats, _ = compute_drift(_state(), _aws(FakeCloud(live)))
    assert "aws_route_table.public" in stats["unreadable_keys"]
    assert not [d for d in items if d.kind == "deleted"]


def test_the_registry_is_read_once_and_cached_on_disk(fake_botocore):
    cloud = FakeCloud(_live())
    compute_drift(_state(), _aws(cloud))
    assert cloud.list_calls == 2                  # two pages, once
    aws_types._mem.clear()
    cloud2 = FakeCloud(_live())
    compute_drift(_state(), _aws(cloud2))
    assert cloud2.list_calls == 0                 # served from the disk cache


def test_no_registry_access_leaves_them_unread_and_listed(fake_botocore):
    class Denied(FakeCloud):
        def list_types(self, **kw):
            raise _ClientError("AccessDeniedException")
    items, stats, _ = compute_drift(_state(), _aws(Denied(_live())))
    assert sorted(stats["unreadable_keys"]) == sorted(W05) and items == []


def test_a_recording_replays_the_resolved_types(fake_botocore, tmp_path):
    rec = RecordingLive(_aws(FakeCloud(_live())), str(tmp_path / "rec.json"))
    compute_drift(_state(), rec)
    assert rec.save() is None
    data = json.loads((tmp_path / "rec.json").read_text())
    assert data["types"]["aws_route.internet"] == "AWS::EC2::Route"
    exp = _state()
    items, stats, _ = compute_drift(exp, RecordedLive(data))
    assert stats["unreadable_keys"] == [] and items == []
    assert exp.resources["aws_vpc.main"].type == "AWS::EC2::VPC"


# ── how a type is worked out ─────────────────────────────────────────────────

@pytest.mark.parametrize("tf,config,first", [
    ("aws_ecs_cluster", {"name": "c"}, "AWS::ECS::Cluster"),
    ("aws_vpc", {"cidr_block": "10.0.0.0/16"}, "AWS::EC2::VPC"),
    ("aws_internet_gateway", {"vpc_id": "v"}, "AWS::EC2::InternetGateway"),
    ("aws_route", {"route_table_id": "r", "gateway_id": "igw", "local_gateway_id": ""}, "AWS::EC2::Route"),
    ("aws_route_table_association", {"subnet_id": "s", "gateway_id": ""}, "AWS::EC2::SubnetRouteTableAssociation"),
    ("aws_vpc_security_group_egress_rule", {"security_group_id": "sg"}, "AWS::EC2::SecurityGroupEgress"),
    ("aws_ssm_parameter", {"name": "/x"}, "AWS::SSM::Parameter"),
    ("aws_db_instance", {"identifier": "d"}, "AWS::RDS::DBInstance"),
    ("aws_eks_node_group", {"cluster_name": "c"}, "AWS::EKS::Nodegroup"),
    ("aws:ec2/vpc:Vpc", {}, "AWS::EC2::VPC"),                  # Pulumi
])
def test_type_guesses_put_the_right_type_first(tf, config, first):
    got = candidate_types(tf, config, REGISTRY)
    assert got and got[0] == first and len(got) <= 3


def test_a_type_word_not_in_the_name_or_settings_rules_a_type_out():
    """GatewayRouteTableAssociation needs a gateway the association doesn't set."""
    got = candidate_types("aws_route_table_association", {"subnet_id": "s", "gateway_id": ""}, REGISTRY)
    assert "AWS::EC2::GatewayRouteTableAssociation" not in got
    got = candidate_types("aws_route_table_association", {"gateway_id": "igw-1", "subnet_id": ""}, REGISTRY)
    assert got[0] == "AWS::EC2::GatewayRouteTableAssociation"


def test_non_aws_and_unknown_types_get_no_guess():
    assert candidate_types("azurerm_storage_account", {}, REGISTRY) == []
    assert candidate_types("aws_nothing_like_it", {}, REGISTRY) == []
    assert terraform_name("google_compute_instance") == ""


def test_words_split_acronyms_and_plurals():
    assert words("VPCEndpoint") == ["vpc", "endpoint"]
    assert words("SubnetRouteTableAssociation") == ["subnet", "route", "table", "association"]
    assert words("security_group_rules") == ["security", "group", "rule"]


def test_type_word_pairing_stays_unpaired_when_ambiguous():
    e = {"setting": [{"name": "a", "value": "1"}]}
    lv = {"ClusterSettings": [{"Name": "a", "Value": "1"}], "ClusterSetting": [{"Name": "a", "Value": "2"}]}
    fields, cov = compare_configs(e, lv, own_type="AWS::ECS::Cluster")
    assert fields == [] and cov["compared"] == 0


# ── the fix text: what the IaC really sets ───────────────────────────────────

ECS_TF = '''resource "aws_ecs_service" "worker" {
  name            = "${local.name}-worker"
  cluster         = aws_ecs_cluster.main.id
  desired_count   = var.worker_count
  network_configuration {
    subnets = aws_subnet.public[*].id
  }
}
'''


@pytest.mark.parametrize("body,setting,want", [
    (ECS_TF, "desiredcount", True),                              # the w05 case: var counts as set
    (ECS_TF, "networkconfiguration.assignpublicip", True),        # its block is set
    (ECS_TF, "enableexecutecommand", False),
    ("Properties:\n  DesiredCount: 2\n", "desiredcount", True),   # CloudFormation YAML
    ("ecs.FargateService(self, 'S', desired_count=2)", "desiredcount", True),   # CDK Python
    ("new aws.ecs.Service('s', { desiredCount: 2 })", "desiredcount", True),     # Pulumi TS
    ("if a == b: pass", "a", False),
])
def test_declares_matches_any_spelling(body, setting, want):
    assert declares(body, setting) is want


class _Adapter:
    tool = "terraform"

    def __init__(self, found=True):
        self.found = found

    def locate(self, files, resource):
        return ("ecs.tf", 1, ECS_TF.count("\n")) if self.found else None

    def reapply(self, resource):
        return [f"terraform apply -target={resource}"]


def _hand_scale():
    return Delta("aws_ecs_service.worker", "desiredcount", 4, 0, OUT_OF_BAND, source="live drift")


def test_hand_scaled_service_fix_no_longer_says_the_iac_doesnt_set_it():
    fx = compile_fix(SimpleNamespace(id="c1"), _hand_scale(), _Adapter(), {}, {"ecs.tf": ECS_TF})
    assert fx.direction == "reapply_iac" and fx.alternative == ""
    assert "desiredcount back to 4" in fx.summary


def test_unset_setting_still_gets_the_warning():
    d = Delta("aws_ecs_service.worker", "enableexecutecommand", False, True, OUT_OF_BAND, source="live drift")
    fx = compile_fix(SimpleNamespace(id="c1"), d, _Adapter(), {}, {"ecs.tf": ECS_TF})
    assert "doesn't set enableexecutecommand" in fx.alternative


def test_declaration_not_found_is_not_called_unset():
    fx = compile_fix(SimpleNamespace(id="c1"), _hand_scale(), _Adapter(found=False), {}, {"ecs.tf": ECS_TF})
    assert "doesn't set" not in fx.alternative and "couldn't find" in fx.alternative

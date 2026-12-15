"""How to name a resource to the cloud's generic read API, for any type.

AWS Cloud Control reads every supported type with one call, ``GetResource``,
but each type has its own *primary identifier*, sometimes compound: an ECS
service is ``ServiceArn|Cluster``, an API Gateway route ``ApiId|RouteId``, a
role policy ``PolicyName|RoleName``. Passing the IaC's own id (Terraform keeps
just the service ARN) fails, and the resource silently drops out of the
live-vs-IaC comparison: a service scaled to zero by hand was never compared.

So the identifier is built from the type's published schema, not from a
per-type list here. The schema's ``primaryIdentifier`` names the properties;
each one is filled from what the IaC already knows about the resource (its
config under either spelling, its ARN, physical id or name). The schema comes
from the CloudFormation registry (read-only ``DescribeType``), cached in memory
and on disk; ``KNOWN_PRIMARY_IDS`` is only the offline fallback for when that
call is denied or there is no network.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cloudctl.debug.diff_first.normalize import _is_intrinsic, norm_key

# Offline fallback, copied from the published CloudFormation resource schemas
# (primaryIdentifier). Used only when DescribeType can't be called.
KNOWN_PRIMARY_IDS: dict[str, tuple[str, ...]] = {
    "AWS::ECS::Service": ("ServiceArn", "Cluster"),
    "AWS::ECS::TaskDefinition": ("TaskDefinitionArn",),
    "AWS::ECS::Cluster": ("ClusterName",),
    "AWS::ApiGatewayV2::Api": ("ApiId",),
    "AWS::ApiGatewayV2::Route": ("ApiId", "RouteId"),
    "AWS::ApiGatewayV2::Integration": ("ApiId", "IntegrationId"),
    "AWS::ApiGatewayV2::Stage": ("ApiId", "StageName"),
    "AWS::Lambda::Function": ("FunctionName",),
    "AWS::Lambda::EventSourceMapping": ("Id",),
    "AWS::Lambda::Permission": ("FunctionName", "Id"),
    "AWS::IAM::Role": ("RoleName",),
    "AWS::IAM::RolePolicy": ("PolicyName", "RoleName"),
    "AWS::SQS::Queue": ("QueueUrl",),
    "AWS::SNS::Topic": ("TopicArn",),
    "AWS::DynamoDB::Table": ("TableName",),
    "AWS::S3::Bucket": ("BucketName",),
    "AWS::Events::Rule": ("Arn",),
    "AWS::Events::EventBus": ("Name",),
    "AWS::StepFunctions::StateMachine": ("Arn",),
    "AWS::EC2::SecurityGroup": ("Id",),
    "AWS::EC2::SecurityGroupIngress": ("Id",),
    "AWS::EC2::SecurityGroupEgress": ("Id",),
    "AWS::EC2::VPC": ("VpcId",),
    "AWS::EC2::Subnet": ("SubnetId",),
    "AWS::EC2::RouteTable": ("RouteTableId",),
    "AWS::EC2::Route": ("RouteTableId", "CidrBlock"),
    "AWS::EC2::InternetGateway": ("InternetGatewayId",),
    "AWS::EC2::SubnetRouteTableAssociation": ("Id",),
    "AWS::SSM::Parameter": ("Name",),
    "AWS::Logs::LogGroup": ("LogGroupName",),
    "AWS::Logs::MetricFilter": ("LogGroupName", "FilterName"),
    "AWS::Logs::SubscriptionFilter": ("FilterName", "LogGroupName"),
    "AWS::CloudWatch::Alarm": ("AlarmName",),
    "AWS::CloudWatch::Dashboard": ("DashboardName",),
    "AWS::ElasticLoadBalancingV2::LoadBalancer": ("LoadBalancerArn",),
    "AWS::ElasticLoadBalancingV2::TargetGroup": ("TargetGroupArn",),
    "AWS::ElasticLoadBalancingV2::Listener": ("ListenerArn",),
    "AWS::ECR::Repository": ("RepositoryName",),
    "AWS::Pipes::Pipe": ("Name",),
}

_mem: dict[str, tuple[str, ...] | None] = {}


def _cache_path() -> Path:
    base = Path(os.environ.get("CLOUDCTL_HOME") or Path.home() / ".cloudctl")
    return base / "cc-primary-ids.json"


def _disk() -> dict:
    try:
        return json.loads(_cache_path().read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def _save_disk(type_name: str, props: tuple[str, ...]) -> None:
    try:
        data = _disk()
        data[type_name] = list(props)
        p = _cache_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")
    except Exception:  # noqa: BLE001, S110 - a cache that can't be written only costs a lookup next run
        pass


def schema_primary_id(schema: Any) -> tuple[str, ...]:
    """``{"primaryIdentifier": ["/properties/ServiceArn", "/properties/Cluster"]}``
    -> ("ServiceArn", "Cluster")."""
    if isinstance(schema, str):
        try:
            schema = json.loads(schema)
        except ValueError:
            return ()
    ids = (schema or {}).get("primaryIdentifier") or []
    return tuple(str(p).rsplit("/", 1)[-1] for p in ids if str(p).startswith("/properties/"))


def primary_id(type_name: str, describe: Callable[[str], Any] | None = None) -> tuple[str, ...]:
    """The type's primary-identifier properties: memory, then disk cache, then the
    registry via ``describe(type) -> schema``, then the offline fallback. Empty
    when nothing knows the type."""
    if type_name in _mem:
        return _mem[type_name] or ()
    got: tuple[str, ...] = tuple(_disk().get(type_name) or ())
    if not got and describe is not None:
        try:
            got = schema_primary_id(describe(type_name))
        except Exception:  # noqa: BLE001
            got = ()
        if got:
            _save_disk(type_name, got)
    if not got:
        got = KNOWN_PRIMARY_IDS.get(type_name, ())
    _mem[type_name] = got or None
    return got


def _config_value(config: dict, prop: str) -> Any:
    want = norm_key(prop)
    for k, v in (config or {}).items():
        if norm_key(k) == want:
            return v
    return None


def _scalar(v: Any) -> str:
    if isinstance(v, (list, tuple)) and len(v) == 1:
        v = v[0]
    if v is None or isinstance(v, (dict, list, tuple, bool)) or _is_intrinsic(v):
        return ""
    return str(v).strip()


def prop_value(r: Any, prop: str) -> str:
    """Fill one identifier property from what the IaC knows. The config under the
    property's own name first (``Cluster`` / ``cluster``, ``ApiId`` / ``api_id``),
    with CloudFormation references already resolved by the loader into
    ``r.refs``; then by the property's kind: ...Arn from the ARN,
    ...Url / ...Id from the physical id, ...Name from the name."""
    cfg = r.config or {}
    refs = getattr(r, "refs", None) or {}
    v = _scalar(refs.get(prop)) or _scalar(_config_value(cfg, prop))
    if v:
        return v
    n = norm_key(prop)
    # The same reference under the shorter name IaC tools use for it:
    # RoleName -> role, ClusterArn -> cluster, ApiId -> api.
    stem = re.sub(r"(name|id|arn|url)$", "", n)
    if stem and stem != n:
        v = _scalar(refs.get(stem)) or _scalar(_config_value(cfg, stem))
        if v and not (n.endswith("arn") and not v.startswith("arn:")):
            return v
    # A property of several words that a tool spells with a qualifier in front:
    # CidrBlock -> destination_cidr_block, GroupId -> security_group_id.
    if len(re.findall(r"[A-Z][a-z0-9]*", prop)) >= 2 and not n.endswith(("arn", "url")):
        hits = [_scalar(v) for k, v in cfg.items() if norm_key(k).endswith(n) and norm_key(k) != n]
        hits = [h for h in hits if h]
        if len(set(hits)) == 1:
            return hits[0]
    phys = str(r.physical_id or "")
    if n.endswith("arn"):
        return r.arn or _scalar(_config_value(cfg, "arn")) or (phys if phys.startswith("arn:") else "")
    if n.endswith("url"):
        return phys if phys.startswith("https://") else _scalar(_config_value(cfg, "url"))
    if n.endswith("id"):
        return phys or _scalar(_config_value(cfg, "id"))
    if n.endswith("name"):
        return r.name or _scalar(_config_value(cfg, "name")) or (phys if phys and not phys.startswith("arn:") else "")
    return ""


def identifier_candidates(r: Any, props: tuple[str, ...], legacy: str = "") -> list[tuple[str, bool]]:
    """Identifiers to try, best first, each with whether it was built from the
    type's full primary identifier (only those may conclude "deleted")."""
    out: list[tuple[str, bool]] = []
    seen: set[str] = set()

    def add(ident: str, complete: bool) -> None:
        if ident and ident not in seen:
            seen.add(ident)
            out.append((ident, complete))

    if props:
        vals = [prop_value(r, p) for p in props]
        if all(vals):
            add("|".join(vals), True)
    add(legacy, not props)       # unknown type: today's behaviour, unchanged
    if not props or len(props) == 1:
        for v in (r.physical_id, r.name, r.arn):
            add(str(v or ""), False)
    return out

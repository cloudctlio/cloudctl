"""Which AWS resource type an IaC resource is, for any Terraform or Pulumi type.

The live read (Cloud Control ``GetResource``) needs the CloudFormation type name.
A hand-kept Terraform-to-CloudFormation list covered 35 types, so every other
resource (a VPC, a route, an ECS cluster, an SSM parameter...) was never read
and a hand change to it was invisible: 12 of the 24 resources in one test app.

So the type is worked out from AWS's own list of resource types (the
CloudFormation registry, read-only ``ListTypes``, cached on disk), not from a
list kept here:

* ``aws_ecs_cluster``  -> service ``ecs``, words ``cluster`` -> ``AWS::ECS::Cluster``
* ``aws_vpc``          -> no ``vpc`` service; Terraform leaves EC2's own types
                          unprefixed, so EC2 is tried -> ``AWS::EC2::VPC``
* ``aws_route_table_association`` -> ``AWS::EC2::SubnetRouteTableAssociation``:
  every word of the AWS name must be in the Terraform name or among the
  resource's own set settings (``subnet_id``), so ``GatewayRouteTableAssociation``
  (no gateway set) is not a candidate.

The result is a short ranked list of guesses. The reader tries them in order
and keeps the first that actually reads the resource by its own id, so the
cloud settles any doubt; a guess that finds nothing never counts as "deleted".
"""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Callable, Iterable
from pathlib import Path

from cloudctl.debug.diff_first.normalize import norm_key, pulumi_to_tf

_CACHE_DAYS = 30
_mem: dict[str, list[str]] = {}


def _cache_path() -> Path:
    base = Path(os.environ.get("CLOUDCTL_HOME") or Path.home() / ".cloudctl")
    return base / "cfn-resource-types.json"


def registry_types(list_types: Callable[[], Iterable[str]] | None) -> list[str]:
    """Every public AWS resource type name: memory, then the disk cache (30 days),
    then ``list_types()``. Empty when none of them can say."""
    if "all" in _mem:
        return _mem["all"]
    names: list[str] = []
    p = _cache_path()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if time.time() - float(data.get("at", 0)) < _CACHE_DAYS * 86400:
            names = [str(x) for x in data.get("types") or []]
    except Exception:  # noqa: BLE001
        names = []
    if not names and list_types is not None:
        try:
            names = sorted({str(t) for t in list_types() if str(t).startswith("AWS::")})
        except Exception:  # noqa: BLE001
            names = []
        if names:
            try:
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(json.dumps({"at": time.time(), "types": names}), encoding="utf-8")
            except Exception:  # noqa: BLE001, S110 - an unwritable cache only costs a lookup next run
                pass
    if names:
        _mem["all"] = names
    return names


def words(name: str) -> list[str]:
    """``SubnetRouteTableAssociation`` -> subnet route table association;
    ``VPCEndpoint`` -> vpc endpoint; ``route_table`` -> route table."""
    if "_" in name or name.islower():
        parts = [w for w in re.split(r"[_\-\s]+", name) if w]
    else:
        parts = re.findall(r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|\d+", name)
    return [_singular(w.lower()) for w in parts]


def _singular(w: str) -> str:
    if len(w) > 3 and w.endswith("ies"):
        return w[:-3] + "y"
    if len(w) > 3 and w.endswith("s") and not w.endswith(("ss", "us", "is")):
        return w[:-1]
    return w


def terraform_name(source_type: str) -> str:
    """The Terraform-style name for an AWS IaC type: ``aws_vpc`` as is, Pulumi's
    ``aws:ec2/vpc:Vpc`` as ``aws_ec2_vpc``. Empty for anything else."""
    s = source_type or ""
    if s.startswith("aws:"):
        return pulumi_to_tf(s)
    return s if s.startswith("aws_") else ""


def _set_words(config: dict | None) -> set[str]:
    """Words of the settings this resource actually sets (a key with an empty
    value says nothing about what the resource is)."""
    out: set[str] = set()
    for k, v in (config or {}).items():
        if v in (None, "", [], {}, False):
            continue
        out.update(words(str(k)))
    return out


def candidate_types(source_type: str, config: dict | None,
                    registry: Iterable[str], limit: int = 3) -> list[str]:
    """Ranked AWS type guesses for an AWS Terraform/Pulumi type, best first."""
    tf = terraform_name(source_type)
    if not tf:
        return []
    toks = words(tf[len("aws_"):])
    if not toks:
        return []
    by_service: dict[str, list[tuple[str, list[str]]]] = {}
    for t in registry:
        parts = t.split("::")
        if len(parts) != 3:
            continue
        by_service.setdefault(norm_key(parts[1]), []).append((t, words(parts[2])))
    have = _set_words(config)
    scored: list[tuple[tuple, str]] = []
    splits: list[tuple[str, list[str], int]] = []
    for i in range(1, len(toks)):
        svc = "".join(toks[:i])
        if svc in by_service:
            splits.append((svc, toks[i:], 0))
    if "ec2" in by_service:           # Terraform's unprefixed EC2/VPC types
        splits.append(("ec2", toks, 1))
    for svc, rest, penalty in splits:
        want = set(rest)
        joined = "".join(rest)
        for t, tw in by_service[svc]:
            if norm_key(t.split("::")[2]) == joined:     # NodeGroup vs Nodegroup
                scored.append(((False, penalty, 0, -len(want), 0, t), t))
                continue
            tset = set(tw)
            overlap = want & tset
            if not overlap:
                continue
            unexplained = tset - want - have
            if unexplained:
                continue
            missing = want - tset
            inexact = bool(missing) or bool(tset - want)
            scored.append(((inexact, penalty, len(missing), -len(overlap), len(tset - want), t), t))
    whole = "".join(toks)             # the whole name is one type's name in another
    for svc_types in by_service.values():   # service (db_instance -> RDS::DBInstance)
        for t, _tw in svc_types:
            if norm_key(t.split("::")[2]) == whole:
                scored.append(((False, 2, 0, 0, 0, t), t))
    out: list[str] = []
    for _, t in sorted(scored):
        if t not in out:
            out.append(t)
        if len(out) >= limit:
            break
    return out

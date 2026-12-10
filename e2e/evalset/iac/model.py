"""What an app's IaC would deploy, read offline, in one shape for every tool:

    {native id: {"type": <resource type>, "props": {...}}}

  Terraform       not here (evalset uses `terraform plan` in the emulator)
  CloudFormation  the template's Resources, keyed by logical id
  CDK             the synthesized template, keyed by logical id without CDK's hash suffix
  Pulumi          the resources the program registers under Pulumi's mocks, keyed by name

changed() compares two models (healthy vs injected). The evalset uses it to check, for a
tool the emulator can't deploy, that a fault's edits land on the resources its ground
truth names and on nothing it doesn't expect.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import backends

# The same mock account and region the Pulumi mocks use.
_PSEUDO = {"AWS::AccountId": "123456789012", "AWS::Region": "us-east-1", "AWS::Partition": "aws",
           "AWS::URLSuffix": "amazonaws.com"}
_CDK_HASH = re.compile(r"(?<=[A-Za-z])[0-9A-F]{8}$")


def _cfn_resources(template: Path) -> dict:
    text = template.read_text(encoding="utf-8")
    if template.suffix == ".json":
        doc = json.loads(text)
    else:
        from cfnlint.decode import cfn_yaml  # noqa: PLC0415
        doc = cfn_yaml.loads(text)
    return doc.get("Resources") or {}


def _plain(v):
    """cfn-lint's YAML nodes -> plain JSON values (for comparing). A Fn::Sub with nothing
    left to substitute becomes its string."""
    v = json.loads(json.dumps(v, default=str))

    def walk(x):
        if isinstance(x, dict):
            if list(x) == ["Fn::Sub"] and isinstance(x["Fn::Sub"], str):
                s = x["Fn::Sub"]
                for k, val in _PSEUDO.items():
                    s = s.replace("${" + k + "}", val)
                return s if "${" not in s else {"Fn::Sub": s}
            if list(x) == ["Fn::Join"] and isinstance(x["Fn::Join"], list) and len(x["Fn::Join"]) == 2:
                sep, parts = x["Fn::Join"][0], [walk(y) for y in x["Fn::Join"][1]]
                parts = [_PSEUDO.get(y["Ref"], y) if isinstance(y, dict) and list(y) == ["Ref"] else y for y in parts]
                if isinstance(sep, str) and all(isinstance(y, str) for y in parts):
                    return sep.join(parts)
            return {k: walk(y) for k, y in x.items()}
        if isinstance(x, list):
            return [walk(y) for y in x]
        return x
    return walk(v)


def model(root: Path, tool: str, prefix: str = "cctl-ev-model-0000") -> dict:
    root = Path(root)
    if tool == "cloudformation":
        tpl = root / "template.yaml"
        sub = tpl.with_name(".model-template.yaml")
        sub.write_text(tpl.read_text(encoding="utf-8").replace("${Prefix}", prefix), encoding="utf-8")
        try:
            res = _cfn_resources(sub)
        finally:
            sub.unlink()
        return {k: {"type": v.get("Type"), "props": _plain(v.get("Properties") or {})} for k, v in res.items()}
    if tool == "cdk":
        res = _cfn_resources(backends.cdk_synth(root, prefix=prefix))
        out = {}
        for k, v in res.items():
            if v.get("Type") == "AWS::CDK::Metadata":
                continue
            out[_CDK_HASH.sub("", k)] = {"type": v.get("Type"), "props": _plain(v.get("Properties") or {})}
        return out
    if tool == "pulumi":
        got = backends.pulumi_mock(root, {"prefix": prefix})
        # Assets carry absolute paths; two copies of one app must model the same.
        here = str(root.resolve())
        return {r["name"]: {"type": r["type"], "props": json.loads(json.dumps(_plain(r["inputs"])).replace(here, "<app>"))}
                for r in got["resources"] if not r["type"].startswith("pulumi:")}
    raise ValueError(f"no offline model for {tool}")


def changed(healthy: dict, injected: dict) -> dict[str, str]:
    """{native id: "changed" | "added" | "removed"}."""
    out = {}
    for k in healthy.keys() | injected.keys():
        if k not in injected:
            out[k] = "removed"
        elif k not in healthy:
            out[k] = "added"
        elif json.dumps(healthy[k], sort_keys=True) != json.dumps(injected[k], sort_keys=True):
            out[k] = "changed"
    return out


_NAME_PROPS = ("FunctionName", "TableName", "QueueName", "TopicName", "BucketName", "StateMachineName", "Name",
               "RoleName", "PolicyName", "GroupName", "LogGroupName", "ClusterName", "ServiceName", "AlarmName", "Family",
               "name", "functionName", "bucket", "family", "alarmName", "roleName", "policyName")


def deployed_names(m: dict, prefix: str) -> set[tuple[str, str]]:
    """(service, name) for every resource that names itself after the prefix. The ports must
    deploy the same names as Terraform, because faults, drivers and the scorer use them."""
    out = set()
    for v in m.values():
        for pol in v["props"].get("Policies") or []:  # inline policies of an AWS::IAM::Role
            n = pol.get("PolicyName") if isinstance(pol, dict) else None
            if isinstance(n, str) and prefix in n:
                out.add(("iam", n))
        svc = _service(v["type"])
        for p in _NAME_PROPS:
            n = v["props"].get(p)
            if isinstance(n, str) and prefix in n:
                out.add((svc, n))
    return out


def _service(t: str) -> str:
    if t.startswith("AWS::"):
        return t.split("::")[1].lower()
    m = re.match(r"^aws:([a-z0-9]+)/", t)
    return m.group(1) if m else t

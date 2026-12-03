"""AWS-native IaC: CloudFormation, SAM and CDK.

CloudFormation and SAM templates (YAML or JSON) map a change to its logical
ID. CDK maps source changes to construct IDs, and cdk.out maps construct paths
(aws:cdk:path) to logical IDs. Live IDs come from DescribeStackResources rows
(or a resource's aws:cloudformation:logical-id tag)."""

from __future__ import annotations

import re
from pathlib import Path

from cloudctl.debug.spg.adapters import code
from cloudctl.debug.spg.adapters.base import Adapter, OwnedResource, SourceOwner, read_json
from cloudctl.debug.spg.textpaths import json_paths, yaml_paths

TEMPLATE_SUFFIXES = (".yaml", ".yml", ".json", ".template")


def is_cfn(text: str) -> bool:
    head = text[:6000]
    if "AWSTemplateFormatVersion" in head or "AWS::Serverless" in head:
        return True
    return bool(re.search(r'^\s*"?Resources"?\s*:', head, re.M)) and bool(re.search(r"AWS::\w+::\w+", head))


def _paths(rel: str, text: str) -> dict[int, list[str]]:
    return json_paths(text) if rel.endswith(".json") or text.lstrip().startswith("{") else yaml_paths(text)


class CloudFormationAdapter(Adapter):
    tool = "cloudformation"
    clouds = ("aws",)

    def detect(self, root: Path) -> bool:
        return any(self.handles(p.name, _safe(p)) for p in root.glob("*") if p.suffix in TEMPLATE_SUFFIXES)

    def handles(self, rel: str, text: str) -> bool:
        return rel.endswith(TEMPLATE_SUFFIXES) and is_cfn(text) and "cdk.out" not in rel

    def owner_at(self, rel: str, text: str, line: int) -> SourceOwner | None:
        p = _paths(rel, text).get(line) or []
        if len(p) >= 2 and p[0] == "Resources":
            rest = [x for x in p[2:] if x != "Properties"]
            rtype = _type_of(text, p[1])
            return SourceOwner(p[1], ".".join(rest), line, line, rtype=rtype)
        if len(p) >= 2 and p[0] == "Parameters":
            return SourceOwner(f"param.{p[1]}", ".".join(p[2:]), line, line, kind="param")
        if len(p) >= 2 and p[0] == "Globals":      # SAM globals apply to every function of that kind
            return SourceOwner(f"globals.{p[1]}", ".".join(p[2:]), line, line, kind="param")
        return None

    def readers(self, files: dict[str, str], address: str) -> list[str]:
        if address.startswith("globals."):
            kind = address.split(".", 1)[1]
            want = {"Function": "AWS::Serverless::Function", "Api": "AWS::Serverless::Api"}.get(kind, "")
            return [lid for text in files.values() if is_cfn(text) for lid, t in _resources(text) if t == want]
        if not address.startswith("param."):
            return []
        name = address.split(".", 1)[1]
        pat = re.compile(rf"(!Ref\s+{name}\b|\"Ref\"\s*:\s*\"{name}\"|\$\{{{name}\}})")
        out = []
        for rel, text in files.items():
            if not self.handles(rel, text):
                continue
            paths = _paths(rel, text)
            for n, line in enumerate(text.split("\n"), start=1):
                if pat.search(line):
                    p = paths.get(n) or []
                    if len(p) >= 2 and p[0] == "Resources" and p[1] not in out:
                        out.append(p[1])
        return out

    def locate(self, files: dict[str, str], address: str):
        for rel, text in files.items():
            if self.handles(rel, text):
                for n, p in _paths(rel, text).items():
                    if p == ["Resources", address]:
                        return rel, n, n
        return None

    def state(self, root: Path, extra: list[Path] | None = None) -> list[OwnedResource]:
        out = []
        for p in extra or []:
            data = read_json(p)
            rows = (data or {}).get("StackResources") if isinstance(data, dict) else data
            for r in rows or []:
                if isinstance(r, dict) and r.get("LogicalResourceId"):
                    out.append(OwnedResource(r["LogicalResourceId"], self.tool, "aws", r.get("ResourceType", ""),
                                             [x for x in [r.get("PhysicalResourceId")] if x]))
        return out

    def reapply(self, address: str) -> list[str]:
        return ["aws cloudformation detect-stack-drift --stack-name <stack>",
                f"aws cloudformation update-stack ... (or redeploy the stack) to put {address} back"]


class SAMAdapter(CloudFormationAdapter):
    tool = "sam"

    def handles(self, rel: str, text: str) -> bool:
        return super().handles(rel, text) and "AWS::Serverless" in text

    def reapply(self, address: str) -> list[str]:
        return [f"sam deploy   # redeploys the stack and puts {address} back"]


class CDKAdapter(Adapter):
    tool = "cdk"
    clouds = ("aws",)

    def detect(self, root: Path) -> bool:
        return (root / "cdk.json").exists()

    def handles(self, rel: str, text: str) -> bool:  # noqa: ARG002
        if rel in ("cdk.json", "cdk.context.json"):
            return True
        return rel.endswith(code.CODE_SUFFIXES) and not rel.startswith("cdk.out/")

    def owner_at(self, rel: str, text: str, line: int) -> SourceOwner | None:
        if rel in ("cdk.json", "cdk.context.json"):
            # context values the app reads with try_get_context(...)
            p = json_paths(text).get(line) or []
            if rel == "cdk.json" and len(p) >= 2 and p[0] == "context":
                return SourceOwner(f"context.{p[1]}", ".".join(p[2:]), line, line, kind="param")
            if rel == "cdk.context.json" and p:
                return SourceOwner(f"context.{p[0]}", ".".join(p[1:]), line, line, kind="param")
            return None
        return code.owner_at(text, line)

    def readers(self, files: dict[str, str], address: str) -> list[str]:
        name = address.split(".", 1)[1] if address.startswith("context.") else address
        return code.readers(files, name)

    def construct_paths(self, root: Path) -> dict[str, str]:
        """aws:cdk:path -> logical id, from the synthesized templates."""
        out = {}
        for p in (root / "cdk.out").glob("*.template.json"):
            data = read_json(p) or {}
            for lid, r in (data.get("Resources") or {}).items():
                path = ((r or {}).get("Metadata") or {}).get("aws:cdk:path")
                if path:
                    out[path] = lid
        return out

    def state(self, root: Path, extra: list[Path] | None = None) -> list[OwnedResource]:
        by_logical = {}
        for r in CloudFormationAdapter().state(root, extra):
            by_logical[r.address] = r
        out = []
        for path, lid in self.construct_paths(root).items():
            parts = path.split("/")
            # Stack/Orders/Resource -> construct id "Orders"
            cid = parts[-2] if parts[-1] in ("Resource", "Default") and len(parts) >= 2 else parts[-1]
            live = by_logical.get(lid)
            out.append(OwnedResource(cid, self.tool, "aws", live.rtype if live else "",
                                     (live.ids if live else []) + [lid, path]))
        return out

    def reapply(self, address: str) -> list[str]:
        return ["cdk diff   # shows what the deploy will put back",
                f"cdk deploy <stack>   # puts {address} back to what the code declares"]


def _resources(text: str) -> list[tuple[str, str]]:
    out = []
    for lid in re.findall(r"^  ([A-Za-z][\w]*):\s*$", text, re.M):
        out.append((lid, _type_of(text, lid)))
    for lid, t in re.findall(r'"([A-Za-z][\w]*)"\s*:\s*\{\s*"Type"\s*:\s*"([^"]+)"', text):
        out.append((lid, t))
    return out


def _type_of(text: str, lid: str) -> str:
    m = re.search(rf"^\s*{re.escape(lid)}:\s*\n\s*Type:\s*['\"]?([\w:]+)", text, re.M)
    if m:
        return m.group(1)
    m = re.search(rf'"{re.escape(lid)}"\s*:\s*\{{\s*"Type"\s*:\s*"([^"]+)"', text)
    return m.group(1) if m else ""


def _safe(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")[:8000]
    except OSError:
        return ""

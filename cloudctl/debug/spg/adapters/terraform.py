"""Terraform and OpenTofu, on any provider (AWS, Azure, GCP, Kubernetes...).

Source: .tf, .tofu and .tf.json (JSON syntax). GCP Infrastructure Manager runs
Terraform, so it is this adapter too. State: a v4 state file
(terraform.tfstate, ``state pull`` output) or ``show -json`` output; module
source directories come from .terraform/modules/modules.json."""

from __future__ import annotations

import json
import re
from pathlib import Path

from cloudctl.debug.spg import hcl
from cloudctl.debug.spg.adapters.base import Adapter, OwnedResource, SourceOwner, read_json
from cloudctl.debug.spg.textpaths import json_paths

# Attributes that carry a resource's live identity, per provider.
_ID_ATTRS = ("arn", "id", "self_link", "name", "function_name", "bucket", "url", "qualified_arn",
             "resource_id", "service_name", "cluster_name", "fqdn", "uri")


def _cloud(rtype: str) -> str:
    if rtype.startswith("aws_"):
        return "aws"
    if rtype.startswith(("azurerm_", "azuread_", "azapi_")):
        return "azure"
    if rtype.startswith(("google_",)):
        return "gcp"
    return "any"


class TerraformAdapter(Adapter):
    tool = "terraform"

    def __init__(self, tool: str = "terraform") -> None:
        self.tool = tool

    def detect(self, root: Path) -> bool:
        tofu = any(root.rglob("*.tofu"))
        if self.tool == "opentofu":
            return tofu
        return not tofu and (any(root.rglob("*.tf")) or any(root.rglob("*.tf.json")))

    def handles(self, rel: str, text: str) -> bool:  # noqa: ARG002
        return rel.endswith((".tf", ".tofu", ".tf.json"))

    def owner_at(self, rel: str, text: str, line: int) -> SourceOwner | None:
        if rel.endswith(".tf.json"):
            return _json_owner(text, line)
        for b in hcl.blocks(text):
            if b["start"] <= line <= b["end"]:
                setting = hcl.line_paths(b).get(line, "")
                if b["type"] == "locals":
                    name = setting.split(".")[0] if setting else "?"
                    return SourceOwner(f"local.{name}", setting.split(".", 1)[1] if "." in setting else "",
                                       b["start"], b["end"], kind="local")
                kind = {"variable": "param", "module": "module"}.get(b["type"], "resource")
                return SourceOwner(b["address"], setting, b["start"], b["end"], kind=kind, rtype=b["a"])
        return None

    def readers(self, files: dict[str, str], address: str) -> list[str]:
        blocks = []
        for rel, text in files.items():
            if rel.endswith((".tf", ".tofu")):
                for b in hcl.blocks(text):
                    b["file"] = rel
                    blocks.append(b)
        return hcl.readers(address, blocks)

    def locate(self, files: dict[str, str], address: str):
        for rel, text in files.items():
            if rel.endswith((".tf", ".tofu")):
                for b in hcl.blocks(text):
                    if b["address"] == address:
                        return rel, b["start"], b["end"]
        return super().locate(files, address)

    def state(self, root: Path, extra: list[Path] | None = None) -> list[OwnedResource]:
        out: list[OwnedResource] = []
        cands = list(extra or []) + list(root.glob("*.tfstate")) + list(root.glob("terraform.tfstate.d/*/*.tfstate"))
        for p in cands:
            data = read_json(p)
            if isinstance(data, dict):
                out += parse_state(data, self.tool)
        return out

    def module_dirs(self, root: Path) -> dict[str, str]:
        """module key -> directory relative to root, from modules.json."""
        data = read_json(root / ".terraform" / "modules" / "modules.json") or {}
        return {m.get("Key", ""): m.get("Dir", "") for m in data.get("Modules", []) if m.get("Key")}

    def reapply(self, address: str) -> list[str]:
        exe = "tofu" if self.tool == "opentofu" else "terraform"
        return [f"{exe} plan -target='{address}'   # shows the drift being put back",
                f"{exe} apply -target='{address}'"]


def parse_state(data: dict, tool: str = "terraform") -> list[OwnedResource]:
    out: list[OwnedResource] = []
    if "values" in data:            # show -json
        def walk(mod: dict):
            for r in mod.get("resources", []) or []:
                if r.get("mode", "managed") != "managed":
                    continue
                out.append(OwnedResource(address=r.get("address", ""), tool=tool, cloud=_cloud(r.get("type", "")),
                                         rtype=r.get("type", ""), ids=_ids(r.get("values") or {})))
            for child in mod.get("child_modules", []) or []:
                walk(child)
        walk((data.get("values") or {}).get("root_module") or {})
        return out
    for r in data.get("resources", []) or []:
        if r.get("mode", "managed") != "managed":
            continue
        base = f"{r['module']}." if r.get("module") else ""
        addr = f"{base}{r.get('type')}.{r.get('name')}"
        for inst in r.get("instances", []) or []:
            key = inst.get("index_key")
            a = addr if key is None else f"{addr}[{json.dumps(key)}]"
            out.append(OwnedResource(address=a, tool=tool, cloud=_cloud(r.get("type", "")), rtype=r.get("type", ""),
                                     ids=_ids(inst.get("attributes") or {})))
    return out


def _ids(attrs: dict) -> list[str]:
    ids = []
    for k in _ID_ATTRS:
        v = attrs.get(k)
        if isinstance(v, str) and v and v not in ids:
            ids.append(v)
    return ids


_JSON_RES = re.compile(r"^(resource|data|variable|module|locals)$")


def _json_owner(text: str, line: int) -> SourceOwner | None:
    """Terraform JSON syntax (and CDKTF's cdk.tf.json): resource.TYPE.NAME.<path>."""
    paths = json_paths(text)
    p = paths.get(line) or []
    if not p:
        return None
    if p[0] == "resource" and len(p) >= 3:
        return SourceOwner(f"{p[1]}.{p[2]}", ".".join(x for x in p[3:] if not x.startswith("[")),
                           line, line, rtype=p[1])
    if p[0] == "variable" and len(p) >= 2:
        return SourceOwner(f"var.{p[1]}", ".".join(p[2:]), line, line, kind="param")
    if p[0] == "module" and len(p) >= 2:
        return SourceOwner(f"module.{p[1]}", ".".join(p[2:]), line, line, kind="module")
    return None

"""Pulumi on any cloud: programs in TS/JS/Python/Go/C#/Java, or Pulumi YAML.
State is ``pulumi stack export`` JSON, keyed by URN."""

from __future__ import annotations

from pathlib import Path

from cloudctl.debug.spg.adapters import code
from cloudctl.debug.spg.adapters.base import Adapter, OwnedResource, SourceOwner, read_json
from cloudctl.debug.spg.textpaths import yaml_paths


def _cloud(t: str) -> str:
    t = t.split(":")[0]
    return {"aws": "aws", "azure": "azure", "azure-native": "azure", "azuread": "azure",
            "gcp": "gcp", "google-native": "gcp"}.get(t, "any")


class PulumiAdapter(Adapter):
    tool = "pulumi"

    def detect(self, root: Path) -> bool:
        return (root / "Pulumi.yaml").exists() or (root / "Pulumi.yml").exists()

    def handles(self, rel: str, text: str) -> bool:
        if rel.endswith(code.CODE_SUFFIXES):
            return True
        base = rel.split("/")[-1]
        if base in ("Pulumi.yaml", "Pulumi.yml"):
            return True
        if base.startswith("Pulumi.") and base.endswith((".yaml", ".yml")):
            return "config:" in text          # a stack's config: Pulumi.<stack>.yaml
        return base == "Main.yaml" and "resources:" in text

    def owner_at(self, rel: str, text: str, line: int) -> SourceOwner | None:
        if rel.endswith(code.CODE_SUFFIXES):
            return code.owner_at(text, line)
        p = yaml_paths(text).get(line) or []
        if len(p) >= 2 and p[0] == "resources":
            rest = [x for x in p[2:] if x != "properties"]
            return SourceOwner(p[1], ".".join(rest), line, line)
        if len(p) >= 2 and p[0] == "config":
            key = p[1].split(":")[-1]          # stack config keys are namespaced: orders:prefix
            return SourceOwner(f"config.{key}", ".".join(p[2:]), line, line, kind="param")
        return None

    def readers(self, files: dict[str, str], address: str) -> list[str]:
        name = address.split(".", 1)[1] if address.startswith("config.") else address
        out = code.readers(files, name)
        for rel, text in files.items():
            if rel.endswith((".yaml", ".yml")) and "${" + name + "}" in text:
                for n, line in enumerate(text.split("\n"), start=1):
                    if "${" + name + "}" in line:
                        p = yaml_paths(text).get(n) or []
                        if len(p) >= 2 and p[0] == "resources" and p[1] not in out:
                            out.append(p[1])
        return out

    def state(self, root: Path, extra: list[Path] | None = None) -> list[OwnedResource]:
        out = []
        for p in extra or []:
            data = read_json(p) or {}
            dep = data.get("deployment", data) if isinstance(data, dict) else {}
            for r in dep.get("resources", []) or []:
                urn = r.get("urn", "")
                rtype = r.get("type", "")
                if not urn or rtype.startswith("pulumi:"):
                    continue
                name = urn.split("::")[-1]
                outs = r.get("outputs") or {}
                ids = [x for x in [r.get("id"), outs.get("arn"), outs.get("selfLink"), outs.get("id"), urn]
                       if isinstance(x, str) and x]
                out.append(OwnedResource(name, self.tool, _cloud(rtype), rtype, ids))
        return out

    def reapply(self, address: str) -> list[str]:
        return ["pulumi refresh --preview-only   # shows the drift",
                f"pulumi up --target <urn of {address}>   # puts it back to what the program declares"]


class CDKTFAdapter(PulumiAdapter):
    """CDK for Terraform: construct code, synthesized to cdktf.out/stacks/*/cdk.tf.json.
    State is Terraform's; this maps construct paths to Terraform addresses."""
    tool = "cdktf"

    def detect(self, root: Path) -> bool:
        return (root / "cdktf.json").exists()

    def handles(self, rel: str, text: str) -> bool:  # noqa: ARG002
        return rel.endswith(code.CODE_SUFFIXES) and not rel.startswith("cdktf.out/")

    def owner_at(self, rel: str, text: str, line: int) -> SourceOwner | None:
        return code.owner_at(text, line)

    def construct_addresses(self, root: Path) -> dict[str, str]:
        """construct id -> Terraform address, from the synthesized JSON."""
        out = {}
        for p in (root / "cdktf.out" / "stacks").glob("*/cdk.tf.json"):
            data = read_json(p) or {}
            for rtype, items in (data.get("resource") or {}).items():
                for name, body in (items or {}).items():
                    path = ((body or {}).get("//") or {}).get("metadata", {}).get("path", "")
                    cid = path.split("/")[-1] if path else name
                    out[cid] = f"{rtype}.{name}"
        return out

    def state(self, root: Path, extra: list[Path] | None = None) -> list[OwnedResource]:
        from cloudctl.debug.spg.adapters.terraform import parse_state  # noqa: PLC0415
        tf = {}
        for p in extra or []:
            data = read_json(p)
            if isinstance(data, dict):
                for r in parse_state(data, "cdktf"):
                    tf[r.address] = r
        out = []
        for cid, addr in self.construct_addresses(root).items():
            live = tf.get(addr)
            out.append(OwnedResource(cid, self.tool, live.cloud if live else "any",
                                     live.rtype if live else addr.split(".")[0],
                                     (live.ids if live else []) + [addr]))
        return out

    def reapply(self, address: str) -> list[str]:
        return ["cdktf diff", f"cdktf deploy   # puts {address} back to what the code declares"]

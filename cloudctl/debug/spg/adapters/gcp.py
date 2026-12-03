"""GCP-native IaC: Deployment Manager configs (YAML). Infrastructure Manager
runs Terraform (TerraformAdapter); Config Connector is a Kubernetes resource
(KubernetesResourceAdapter)."""

from __future__ import annotations

import re
from pathlib import Path

from cloudctl.debug.spg.adapters.base import Adapter, OwnedResource, SourceOwner, read_json
from cloudctl.debug.spg.textpaths import yaml_paths

_DM_TYPE = re.compile(r"^\s*-?\s*type:\s*['\"]?([\w\-./]+\.v\d\w*\.\w+|gcp-types/[\w\-./:]+|[\w\-./]+\.(?:jinja|py))", re.M)


class DeploymentManagerAdapter(Adapter):
    tool = "deployment-manager"
    clouds = ("gcp",)

    def detect(self, root: Path) -> bool:
        return any(self.handles(p.name, _safe(p)) for p in root.rglob("*.y*ml"))

    def handles(self, rel: str, text: str) -> bool:
        return rel.endswith((".yaml", ".yml")) and re.search(r"^resources:\s*$", text, re.M) is not None \
            and _DM_TYPE.search(text) is not None and "AWSTemplateFormatVersion" not in text

    def owner_at(self, rel: str, text: str, line: int) -> SourceOwner | None:
        p = yaml_paths(text).get(line) or []
        if len(p) >= 2 and p[0] == "resources" and p[1].startswith("["):
            name = p[1][1:-1]
            rest = [x for x in p[2:] if x not in ("properties",)]
            return SourceOwner(name, ".".join(rest), line, line)
        return None

    def state(self, root: Path, extra: list[Path] | None = None) -> list[OwnedResource]:
        """``gcloud deployment-manager resources list --format=json`` output."""
        out = []
        for p in extra or []:
            rows = read_json(p) or []
            for r in rows if isinstance(rows, list) else []:
                if r.get("name"):
                    ids = [x for x in [r.get("url"), r.get("id"), r.get("name")] if x]
                    out.append(OwnedResource(r["name"], self.tool, "gcp", r.get("type", ""), ids))
        return out

    def reapply(self, address: str) -> list[str]:
        return [f"gcloud deployment-manager deployments update <deployment> --config <config.yaml> --preview   # puts {address} back",
                "gcloud deployment-manager deployments update <deployment>"]


def _safe(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")[:8000]
    except OSError:
        return ""

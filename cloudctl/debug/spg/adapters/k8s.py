"""Cloud resources declared as Kubernetes objects, on all three clouds:
GCP Config Connector (*.cnrm.cloud.google.com), Azure Service Operator
(*.azure.com) and AWS Controllers for Kubernetes (*.services.k8s.aws).
Also Crossplane managed resources. Address is Kind/name; settings live under spec."""

from __future__ import annotations

import re
from pathlib import Path

from cloudctl.debug.spg.adapters.base import Adapter, OwnedResource, SourceOwner, read_json
from cloudctl.debug.spg.textpaths import yaml_paths

GROUPS = {
    "cnrm.cloud.google.com": ("config-connector", "gcp"),
    "azure.com": ("azure-service-operator", "azure"),
    "services.k8s.aws": ("aws-controllers-k8s", "aws"),
    "upbound.io": ("crossplane", "any"),
    "crossplane.io": ("crossplane", "any"),
}
_API = re.compile(r"^apiVersion:\s*([\w.\-]+)/", re.M)


def _group(api_group: str) -> tuple[str, str] | None:
    for suffix, val in GROUPS.items():
        if api_group == suffix or api_group.endswith("." + suffix):
            return val
    return None


class KubernetesResourceAdapter(Adapter):
    tool = "kubernetes-cloud-resources"

    def detect(self, root: Path) -> bool:
        return any(self.handles(p.name, _safe(p)) for p in root.rglob("*.y*ml"))

    def handles(self, rel: str, text: str) -> bool:
        return rel.endswith((".yaml", ".yml")) and any(_group(g) for g in _API.findall(text))

    def _docs(self, text: str) -> list[tuple[int, int, str, str, str]]:
        """(start, end, kind, name, apiVersion group) per YAML document."""
        lines = text.split("\n")
        starts = [0] + [i + 1 for i, line in enumerate(lines) if line.strip() == "---"]
        out = []
        for k, s in enumerate(starts):
            e = (starts[k + 1] - 2) if k + 1 < len(starts) else len(lines) - 1
            body = "\n".join(lines[s:e + 1])
            api = _API.search(body)
            kind = re.search(r"^kind:\s*(\w+)", body, re.M)
            name = re.search(r"^metadata:\s*\n(?:\s+.*\n)*?\s+name:\s*['\"]?([\w.\-]+)", body + "\n", re.M)
            if api and kind and name:
                out.append((s + 1, e + 1, kind.group(1), name.group(1), api.group(1)))
        return out

    def owner_at(self, rel: str, text: str, line: int) -> SourceOwner | None:
        paths = yaml_paths(text)
        for s, e, kind, name, api in self._docs(text):
            if s <= line <= e:
                p = paths.get(line) or []
                rest = p[1:] if p and p[0] == "spec" else p
                return SourceOwner(f"{kind}/{name}", ".".join(rest), s, e, rtype=f"{api}/{kind}")
        return None

    def state(self, root: Path, extra: list[Path] | None = None) -> list[OwnedResource]:
        """``kubectl get <kinds> -o json`` output: status/annotations carry the cloud ID."""
        out = []
        for p in extra or []:
            data = read_json(p) or {}
            for obj in data.get("items", []) if isinstance(data, dict) else []:
                api = (obj.get("apiVersion") or "").split("/")[0]
                g = _group(api)
                if not g:
                    continue
                meta = obj.get("metadata") or {}
                status = obj.get("status") or {}
                ann = meta.get("annotations") or {}
                ids = [x for x in [status.get("externalRef"), status.get("selfLink"), status.get("id"),
                                   (status.get("ackResourceMetadata") or {}).get("arn"),
                                   (status.get("atProvider") or {}).get("arn"),
                                   ann.get("crossplane.io/external-name"), meta.get("name")]
                       if isinstance(x, str) and x]
                out.append(OwnedResource(f"{obj.get('kind')}/{meta.get('name')}", g[0], g[1], obj.get("kind", ""), ids))
        return out

    def reapply(self, address: str) -> list[str]:
        return [f"kubectl apply -f <manifest>   # the controller puts {address} back to its spec",
                f"kubectl describe {address}   # check the controller's reconcile status"]


def _safe(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")[:6000]
    except OSError:
        return ""

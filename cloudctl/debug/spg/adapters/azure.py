"""Azure-native IaC: Bicep and ARM templates.

Live IDs come from deployment operations (targetResource.id per operation)
or a resource ID that ends in the declared name."""

from __future__ import annotations

import re
from pathlib import Path

from cloudctl.debug.spg.adapters.base import Adapter, OwnedResource, SourceOwner, block_end, brace_paths, read_json
from cloudctl.debug.spg.textpaths import json_paths

_BICEP_DECL = re.compile(r"^\s*(?:@\w+\([^)]*\)\s*)*(resource|module|param|var|output)\s+([A-Za-z_]\w*)\s*(?:'([^']+)')?")
_BICEP_KEY = re.compile(r"^\s*'?([A-Za-z_$][\w$-]*)'?\s*:(?!:)")


class BicepAdapter(Adapter):
    tool = "bicep"
    clouds = ("azure",)

    def detect(self, root: Path) -> bool:
        return any(root.rglob("*.bicep"))

    def handles(self, rel: str, text: str) -> bool:  # noqa: ARG002
        return rel.endswith((".bicep", ".bicepparam"))

    def _decls(self, text: str) -> list[tuple[str, str, str, int, int]]:
        lines = text.split("\n")
        out = []
        for i, raw in enumerate(lines):
            m = _BICEP_DECL.match(raw)
            if not m:
                continue
            kind, name, rtype = m.group(1), m.group(2), m.group(3) or ""
            end = block_end(lines, i) if "{" in raw else i
            out.append((kind, name, rtype, i + 1, end + 1))
        return out

    def owner_at(self, rel: str, text: str, line: int) -> SourceOwner | None:
        if rel.endswith(".bicepparam"):
            m = re.match(r"^\s*param\s+(\w+)", text.split("\n")[line - 1]) if line <= text.count("\n") + 1 else None
            return SourceOwner(f"param.{m.group(1)}", "", line, line, kind="param") if m else None
        lines = text.split("\n")
        for kind, name, rtype, s, e in self._decls(text):
            if s <= line <= e:
                if kind in ("param", "var"):
                    return SourceOwner(f"{kind}.{name}", "", s, e, kind="param")
                if kind == "output":
                    return None
                paths = brace_paths(lines[s - 1:e], s, _BICEP_KEY, first=1)
                setting = paths.get(line, "")
                setting = setting[len("properties."):] if setting.startswith("properties.") else setting
                return SourceOwner(name, setting, s, e, kind="module" if kind == "module" else "resource",
                                   rtype=rtype.split("@")[0])
        return None

    def readers(self, files: dict[str, str], address: str) -> list[str]:
        name = address.split(".", 1)[1] if "." in address else address
        pat = re.compile(rf"\b{re.escape(name)}\b")
        out = []
        for rel, text in files.items():
            if not rel.endswith(".bicep"):
                continue
            lines = text.split("\n")
            for kind, dname, _t, s, e in self._decls(text):
                if kind in ("resource", "module") and pat.search("\n".join(lines[s:e])) and dname not in out:
                    out.append(dname)
        return out

    def state(self, root: Path, extra: list[Path] | None = None) -> list[OwnedResource]:
        return deployment_operations(extra, self.tool)

    def reapply(self, address: str) -> list[str]:
        return ["az deployment group what-if --resource-group <rg> --template-file main.bicep",
                f"az deployment group create --resource-group <rg> --template-file main.bicep   # puts {address} back"]


class ARMAdapter(Adapter):
    tool = "arm"
    clouds = ("azure",)

    def detect(self, root: Path) -> bool:
        return any(self.handles(p.name, _safe(p)) for p in root.rglob("*.json"))

    def handles(self, rel: str, text: str) -> bool:
        return rel.endswith(".json") and "deploymentTemplate.json" in text[:2000]

    def owner_at(self, rel: str, text: str, line: int) -> SourceOwner | None:
        p = json_paths(text).get(line) or []
        if len(p) >= 2 and p[0] == "resources" and p[1].startswith("["):
            name = p[1][1:-1]
            rest = [x for x in p[2:] if x != "properties"]
            return SourceOwner(name, ".".join(rest), line, line)
        if len(p) >= 2 and p[0] == "parameters":
            return SourceOwner(f"param.{p[1]}", ".".join(p[2:]), line, line, kind="param")
        return None

    def readers(self, files: dict[str, str], address: str) -> list[str]:
        name = address.split(".", 1)[1] if "." in address else address
        pat = re.compile(rf"parameters\(\s*'{re.escape(name)}'\s*\)")
        out = []
        for rel, text in files.items():
            if not self.handles(rel, text):
                continue
            paths = json_paths(text)
            for n, line in enumerate(text.split("\n"), start=1):
                if pat.search(line):
                    p = paths.get(n) or []
                    if len(p) >= 2 and p[0] == "resources" and p[1][1:-1] not in out:
                        out.append(p[1][1:-1])
        return out

    def state(self, root: Path, extra: list[Path] | None = None) -> list[OwnedResource]:
        return deployment_operations(extra, self.tool)

    def reapply(self, address: str) -> list[str]:
        return [f"az deployment group create --resource-group <rg> --template-file azuredeploy.json   # puts {address} back"]


def deployment_operations(paths: list[Path] | None, tool: str) -> list[OwnedResource]:
    """``az deployment operation group list`` output -> owned resources."""
    out = []
    for p in paths or []:
        data = read_json(p)
        rows = data.get("value", data) if isinstance(data, dict) else data
        for op in rows or []:
            tr = ((op or {}).get("properties") or {}).get("targetResource") or {}
            rid = tr.get("id") or ""
            if not rid:
                continue
            name = tr.get("resourceName") or rid.rstrip("/").split("/")[-1]
            out.append(OwnedResource(name, tool, "azure", tr.get("resourceType", ""), [rid]))
    return out


def _safe(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")[:3000]
    except OSError:
        return ""

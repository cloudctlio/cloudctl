"""The one shape every IaC tool plugs into.

An adapter answers four questions for its tool, on any cloud:

  owner_at   which declared resource (and setting) owns this line of source?
  readers    which resources read this parameter / variable / local?
  locate     where in source is this resource declared?
  state      which live resource IDs does each declared address map to?

plus how to put drift back (``reapply``). Adapters read files and exported
JSON only; they never call a cloud or run the tool."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class SourceOwner:
    address: str                 # the tool's own name for the block/resource
    setting: str                 # key path inside it ('' for the header)
    start: int                   # block's first line
    end: int                     # block's last line (best effort)
    kind: str = "resource"       # resource | param | module | construct | local
    rtype: str = ""              # resource type, when the source says it


@dataclass
class OwnedResource:
    """A declared resource and the live IDs it maps to."""
    address: str
    tool: str
    cloud: str                   # aws | azure | gcp | any
    rtype: str = ""
    ids: list[str] = field(default_factory=list)   # ARNs, Azure resource IDs, GCP self links, names
    file: str | None = None
    line: int | None = None


class Adapter:
    tool = "unknown"
    clouds: tuple[str, ...] = ("aws", "azure", "gcp")

    # -- detection ------------------------------------------------------------
    def detect(self, root: Path) -> bool:  # noqa: ARG002
        return False

    def handles(self, rel: str, text: str) -> bool:  # noqa: ARG002
        return False

    # -- source ---------------------------------------------------------------
    def owner_at(self, rel: str, text: str, line: int) -> SourceOwner | None:  # noqa: ARG002
        return None

    def readers(self, files: dict[str, str], address: str) -> list[str]:  # noqa: ARG002
        return []

    def locate(self, files: dict[str, str], address: str) -> tuple[str, int, int] | None:
        """(file, start, end) of the declaration of address."""
        for rel, text in files.items():
            if not self.handles(rel, text):
                continue
            for n in range(1, text.count("\n") + 2):
                own = self.owner_at(rel, text, n)
                if own and own.address == address and own.kind != "param":
                    return rel, own.start, own.end
        return None

    # -- state ----------------------------------------------------------------
    def state(self, root: Path, extra: list[Path] | None = None) -> list[OwnedResource]:  # noqa: ARG002
        return []

    # -- repair ---------------------------------------------------------------
    def reapply(self, address: str) -> list[str]:  # noqa: ARG002
        return []


def read_json(p: Path):
    import json  # noqa: PLC0415
    try:
        return json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None


def brace_paths(lines: list[str], start: int, key_re, first: int = 1) -> dict[int, str]:
    """Generic key path by brace nesting for brace languages whose keys look
    like ``key = v`` (HCL) or ``key: v`` (Bicep, TS objects). ``start`` is the
    absolute number of lines[0]; ``first`` is how many header lines to skip."""
    out: dict[int, str] = {}
    stack: list[tuple[str, int]] = []
    depth = 0
    for i, raw in enumerate(lines):
        n = start + i
        if i < first:
            depth += net_brackets(raw)
            out[n] = ""
            continue
        m = key_re.match(raw)
        key = m.group(1) if m else None
        out[n] = ".".join([s for s, _ in stack] + ([key] if key else []))
        before = depth
        depth += net_brackets(raw)
        if key is not None and depth > before:
            stack.append((key, before))
        while stack and depth <= stack[-1][1]:
            stack.pop()
    return out


def net_brackets(s: str) -> int:
    n, quote, i = 0, "", 0
    while i < len(s):
        c = s[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = ""
        else:
            if c in "\"'`":
                quote = c
            elif c == "#" or s.startswith("//", i):
                break
            elif c in "{[(":
                n += 1
            elif c in "}])":
                n -= 1
        i += 1
    return n


def block_end(lines: list[str], start_idx: int) -> int:
    """Index of the line that closes the block opened on lines[start_idx]."""
    depth = 0
    for i in range(start_idx, len(lines)):
        depth += net_brackets(lines[i])
        if depth <= 0 and i > start_idx:
            return i
        if depth <= 0 and i == start_idx and "{" in lines[i] and "}" in lines[i]:
            return i
    return len(lines) - 1

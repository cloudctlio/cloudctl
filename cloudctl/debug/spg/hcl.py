"""Just enough HCL reading for the graph: blocks, the setting path at a line,
references, and who reads a variable or local. Shared by Terraform and OpenTofu
(.tf and .tofu files). Tolerant by design: unknown syntax degrades to a shorter
path, never an exception."""

from __future__ import annotations

import re
from pathlib import Path

from cloudctl.debug.iac_fix import _tf_blocks

HCL_SUFFIXES = (".tf", ".tofu")
_SKIP_DIRS = {".terraform", ".git", "node_modules", "cdk.out", ".venv", "venv", "__pycache__"}

_ATTR = re.compile(r'^\s*"?([A-Za-z0-9_\-./:*]+)"?\s*=(?![=>])\s*(.*)$')
_NESTED = re.compile(r'^\s*([A-Za-z_][\w-]*)((?:\s+"[^"]*")*)\s*\{\s*$')
_REF = re.compile(r"\b(var|local|module|data)\.([A-Za-z_][\w-]*)(?:\.([A-Za-z_][\w-]*))?")
_RES_REF = re.compile(r"\b((?:aws|azurerm|azuread|google|kubernetes|helm|random|null|archive|time|tls)_[\w]+)\.([A-Za-z_][\w-]*)")


def block_address(b: dict) -> str:
    t = b["type"]
    if t == "resource":
        return f"{b['a']}.{b['b']}"
    if t == "data":
        return f"data.{b['a']}.{b['b']}"
    if t == "module":
        return f"module.{b['a']}"
    if t == "variable":
        return f"var.{b['a']}"
    return "locals"


def blocks(text: str) -> list[dict]:
    out = []
    for b in _tf_blocks(text):
        b = dict(b)
        b["address"] = block_address(b)
        out.append(b)
    return out


def _net_brackets(s: str) -> int:
    n, in_str, i = 0, False, 0
    while i < len(s):
        c = s[i]
        if in_str:
            if c == "\\":
                i += 1
            elif c == '"':
                in_str = False
        else:
            if c == '"':
                in_str = True
            elif c == "#" or s.startswith("//", i):
                break
            elif c in "{[(":
                n += 1
            elif c in "}])":
                n -= 1
        i += 1
    return n


def line_paths(block: dict) -> dict[int, str]:
    """Map each absolute line of a block to the setting path that holds it,
    e.g. ``environment.variables.QUEUE_URL`` or ``timeout``."""
    lines = block["text"].split("\n")
    out: dict[int, str] = {}
    stack: list[tuple[str, int]] = []
    depth = 0
    heredoc: str | None = None
    for i, raw in enumerate(lines):
        n = block["start"] + i
        if heredoc:
            out[n] = ".".join(s for s, _ in stack)
            if raw.strip() == heredoc:
                heredoc = None
                while stack and stack[-1][1] >= depth:
                    stack.pop()
            continue
        if i == 0:
            depth += _net_brackets(raw)
            out[n] = ""
            continue
        key = None
        m = _ATTR.match(raw)
        nm = _NESTED.match(raw) if not m else None
        if m:
            key = m.group(1)
            rest = m.group(2)
            out[n] = ".".join([s for s, _ in stack] + [key])
            hd = re.search(r"<<-?\s*([A-Z_]+)\s*$", rest)
            if hd:
                stack.append((key, depth))
                heredoc = hd.group(1)
                continue
        elif nm:
            key = nm.group(1)
            out[n] = ".".join([s for s, _ in stack] + [key])
        else:
            out[n] = ".".join(s for s, _ in stack)
        before = depth
        depth += _net_brackets(raw)
        if key is not None and depth > before:
            stack.append((key, before))
        while stack and depth <= stack[-1][1]:
            stack.pop()
    return out


def locals_at(block: dict) -> dict[int, str]:
    """For a ``locals`` block: line -> local name defined there."""
    out = {}
    for n, path in line_paths(block).items():
        if path:
            out[n] = path.split(".")[0]
    return out


def references(text: str) -> set[str]:
    refs = set()
    for m in _REF.finditer(text):
        kind, name, sub = m.groups()
        if kind == "data" and sub:
            refs.add(f"data.{name}.{sub}")
        elif kind != "data":
            refs.add(f"{kind}.{name}")
    for m in _RES_REF.finditer(text):
        refs.add(f"{m.group(1)}.{m.group(2)}")
    return refs


def iter_hcl_files(root: Path):
    for p in sorted(root.rglob("*")):
        if p.suffix in HCL_SUFFIXES and p.is_file() and not (set(p.relative_to(root).parts[:-1]) & _SKIP_DIRS):
            yield p


def index_dir(root: Path) -> list[dict]:
    """Every block of every .tf/.tofu file under root, with 'file' relative to root."""
    out = []
    for p in iter_hcl_files(root):
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for b in blocks(text):
            b["file"] = p.relative_to(root).as_posix()
            out.append(b)
    return out


def readers(name: str, all_blocks: list[dict]) -> list[str]:
    """Resources (and modules) that read var.X or local.X, following locals and
    other variables' defaults one hop at a time."""
    seen, todo, found = {name}, [name], []
    local_defs: dict[str, str] = {}
    for b in all_blocks:
        if b["type"] == "locals":
            lines = b["text"].split("\n")
            for n, lname in locals_at(b).items():
                local_defs.setdefault(f"local.{lname}", "")
                local_defs[f"local.{lname}"] += lines[n - b["start"]] + "\n"
    while todo:
        cur = todo.pop()
        pat = re.compile(rf"\b{re.escape(cur)}\b(?![\w-])")
        for b in all_blocks:
            if b["type"] in ("resource", "module", "data") and pat.search(b["text"]):
                if b["address"] not in found:
                    found.append(b["address"])
        for lname, body in local_defs.items():
            if lname not in seen and pat.search(body):
                seen.add(lname)
                todo.append(lname)
    return found


def find_block(address: str, all_blocks: list[dict]) -> dict | None:
    for b in all_blocks:
        if b["address"] == address:
            return b
    return None


def setting_line(block: dict, setting: str) -> int | None:
    """First line in a block whose path is the setting or its closest parent."""
    paths = line_paths(block)
    parts = setting.split(".")
    while parts:
        want = ".".join(parts)
        for n, p in sorted(paths.items()):
            if p == want or p.lower() == want.lower():
                return n
        parts.pop()
    return None

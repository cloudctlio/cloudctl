"""Setting paths at a line for YAML and JSON documents (CloudFormation, SAM,
ARM, Deployment Manager, Config Connector, Pulumi YAML). Indentation and
bracket based, so it needs no parser and tolerates templates with tags like
!Ref or {{ jinja }}."""

from __future__ import annotations

import re

_YKEY = re.compile(r'^(\s*)(-\s+)?["\']?([^\s:"\'#][^:#]*?)["\']?\s*:(\s|$)')
_YITEM = re.compile(r"^(\s*)-\s+(.*)$")


def yaml_paths(text: str) -> dict[int, list[str]]:
    """line -> key path (list) for every line of a YAML document. A list item
    that starts with ``name: x`` is shown as ``[x]`` so items keep their identity."""
    out: dict[int, list[str]] = {}
    stack: list[tuple[int, str]] = []
    block_scalar_ind: int | None = None
    for n, raw in enumerate(text.split("\n"), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            out[n] = [k for _, k in stack]
            continue
        ind = len(raw) - len(raw.lstrip())
        if block_scalar_ind is not None:
            if ind > block_scalar_ind:
                out[n] = [k for _, k in stack]
                continue
            block_scalar_ind = None
        if raw.strip() == "---":
            stack = []
            out[n] = []
            continue
        m = _YKEY.match(raw)
        it = _YITEM.match(raw)
        if it:
            # a list item: its own indentation level, named by name/Name/id if
            # present. Items may sit at their parent key's indentation.
            while stack and (stack[-1][0] > ind or (stack[-1][0] == ind and stack[-1][1].startswith("["))):
                stack.pop()
            body = it.group(2)
            nm = re.match(r'["\']?(name|Name|id|Id)["\']?\s*:\s*["\']?([^"\'\s#]+)', body)
            label = f"[{nm.group(2)}]" if nm else "[]"
            stack.append((ind, label))
            if m and m.group(2):
                key = m.group(3).strip()
                stack.append((ind + 2 + len(it.group(1)) - len(it.group(1)), key))
                out[n] = [k for _, k in stack]
                if not raw.split(":", 1)[1].strip():
                    pass
                else:
                    stack.pop()
                if re.search(r":\s*[|>][-+]?\s*$", raw):
                    block_scalar_ind = ind
                continue
            out[n] = [k for _, k in stack]
            continue
        if m:
            while stack and stack[-1][0] >= ind:
                stack.pop()
            key = m.group(3).strip()
            stack.append((ind, key))
            out[n] = [k for _, k in stack]
            rest = raw.split(":", 1)[1].strip() if ":" in raw else ""
            if re.match(r"^[|>][-+]?$", rest):
                block_scalar_ind = ind
            continue
        while stack and stack[-1][0] >= ind:
            stack.pop()
        out[n] = [k for _, k in stack]
    return out


_JKEY = re.compile(r'"((?:[^"\\]|\\.)*)"\s*:')


def json_paths(text: str) -> dict[int, list[str]]:
    """line -> key path for a JSON document. Array elements that are objects
    are labelled by their "name" (ARM) or index."""
    names: dict[tuple[int, int], str] = {}
    _json_scan(text, names)
    return _json_scan(text, names)


def _json_scan(text: str, names: dict[tuple[int, int], str]) -> dict[int, list[str]]:
    out: dict[int, list[str]] = {}
    stack: list[list] = []          # [kind, key, index, name, open_pos]
    pending_key: str | None = None
    line = 1
    i, n = 0, len(text)
    line_first_path: dict[int, list[str]] = {}

    def cur_path() -> list[str]:
        p = []
        for kind, key, idx, name, pos in stack:
            if key is not None:
                p.append(key)
            if kind == "[":
                nm = names.get((pos, idx), "")
                p.append(f"[{nm}]" if nm else f"[{idx}]")
        return p

    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c == '"':
            m = _JKEY.match(text, i)
            if m:
                pending_key = m.group(1)
                path = cur_path() + [pending_key]
                line_first_path.setdefault(line, path)
                if pending_key == "name" and stack and stack[-1][0] == "{" and len(stack) >= 2 and stack[-2][0] == "[":
                    vm = re.match(r'\s*"((?:[^"\\]|\\.)*)"', text[m.end():])
                    if vm:
                        names.setdefault((stack[-2][4], stack[-2][2]), vm.group(1)[:60])
                i = m.end()
                continue
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\\":
                    j += 1
                elif text[j] == "\n":
                    line += 1
                j += 1
            i = j + 1
            pending_key = None
            continue
        if c in "{[":
            parent = stack[-1] if stack else None
            if parent and parent[0] == "[" and pending_key is None:
                parent[2] += 1
            stack.append([c, pending_key, -1 if c == "[" else 0, "", i])
            pending_key = None
        elif c in "}]":
            if stack:
                stack.pop()
            pending_key = None
        elif c == ",":
            pending_key = None
        i += 1
    total = text.count("\n") + 1
    last: list[str] = []
    for ln in range(1, total + 1):
        if ln in line_first_path:
            last = line_first_path[ln]
        out[ln] = last
    return out

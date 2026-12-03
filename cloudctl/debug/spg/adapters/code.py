"""Programs that declare infrastructure in a general-purpose language: CDK,
CDKTF and Pulumi in TypeScript, JavaScript, Python, Java, Go or C#.

A change belongs to the nearest construct at or above it; its setting is the
key path from the construct call down to the changed line."""

from __future__ import annotations

import re

from cloudctl.debug.spg.adapters.base import SourceOwner, block_end

CODE_SUFFIXES = (".ts", ".js", ".mjs", ".py", ".java", ".go", ".cs")

CONSTRUCT = [
    # CDK / CDKTF, TS/JS/Java/C#: new s3.Bucket(this, 'Receipts', {
    re.compile(r"new\s+([\w.]+)\s*\(\s*(?:this|scope|stack|self|\w+)\s*,\s*['\"]([\w\-./]+)['\"]"),
    # CDK / CDKTF Python: s3.Bucket(self, "Receipts",
    re.compile(r"\b([\w.]*[A-Z]\w*)\s*\(\s*(?:self|scope|stack)\s*,\s*['\"]([\w\-./]+)['\"]"),
    # CDK Go: awss3.NewBucket(stack, jsii.String("Receipts"),
    re.compile(r"\b([\w.]*New\w+)\s*\(\s*\w+\s*,\s*jsii\.String\(\s*\"([\w\-./]+)\"\s*\)"),
    # Pulumi TS/JS/C#/Java: new aws.lambda.Function("worker", {
    re.compile(r"new\s+([\w.]+)\s*\(\s*['\"]([\w\-./]+)['\"]\s*,"),
    # Pulumi Python: aws.lambda_.Function("worker", / azure_native.web.WebApp("app",
    re.compile(r"\b((?:aws|azure|azure_native|azuread|gcp|google_native|kubernetes)\.[\w.]+)\s*\(\s*(?:resource_name\s*=\s*)?['\"]([\w\-./]+)['\"]"),
    # Pulumi Go: lambda.NewFunction(ctx, "worker",
    re.compile(r"\b(\w+\.New\w+)\s*\(\s*ctx\s*,\s*\"([\w\-./]+)\""),
]
_KEY = re.compile(r"^\s*['\"]?([A-Za-z_][\w]*)['\"]?\s*[:=](?!=)")
_PY_KW = re.compile(r"^\s*([A-Za-z_]\w*)\s*=(?!=)")


def constructs(text: str) -> list[tuple[str, str, int, int]]:
    """(id, class, start, end) for every construct call in a file."""
    lines = text.split("\n")
    out = []
    for i, raw in enumerate(lines):
        for rx in CONSTRUCT:
            m = rx.search(raw)
            if m:
                end = block_end(lines, i)
                out.append((m.group(2), m.group(1), i + 1, end + 1))
                break
    return out


def owner_at(text: str, line: int) -> SourceOwner | None:
    best = None
    for cid, cls, s, e in constructs(text):
        if s <= line <= e and (best is None or s >= best[2]):
            best = (cid, cls, s, e)
    if best is None:
        return None
    cid, cls, s, e = best
    return SourceOwner(cid, setting_path(text, line, s), s, e, kind="construct", rtype=cls)


def setting_path(text: str, line: int, owner_line: int) -> str:
    """Key path from the construct's line down to line, by indentation."""
    lines = text.split("\n")
    path: list[tuple[int, str]] = []
    first = lines[owner_line - 1] if owner_line - 1 < len(lines) else ""
    # keys on the construct line itself (Python one-liners) are its top level
    base_ind = len(first) - len(first.lstrip())
    for n in range(owner_line + 1, min(line, len(lines)) + 1):
        raw = lines[n - 1]
        m = _KEY.match(raw) or _PY_KW.match(raw)
        if not m:
            continue
        ind = len(raw) - len(raw.lstrip())
        if ind <= base_ind:
            continue
        while path and path[-1][0] >= ind:
            path.pop()
        path.append((ind, m.group(1)))
    return ".".join(k for _, k in path)


def readers(files: dict[str, str], name: str) -> list[str]:
    """Constructs whose body mentions a changed constant/prop by name."""
    pat = re.compile(rf"\b{re.escape(name)}\b")
    out = []
    for rel, text in files.items():
        if not rel.endswith(CODE_SUFFIXES):
            continue
        lines = text.split("\n")
        for cid, _cls, s, e in constructs(text):
            body = "\n".join(lines[s - 1:e])
            if pat.search(body) and cid not in out:
                out.append(cid)
    return out

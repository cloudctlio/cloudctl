"""Which declared resources refer to which, for any IaC tool: the request path
a symptom can travel along. Built from the source alone."""

from __future__ import annotations

import re
from collections import deque


def declarations(adapters: list, files: dict[str, str]) -> dict[str, dict]:
    """address -> {file, start, end, text, kind, rtype, tool} for every
    declaration the adapters can see, found by asking who owns each line."""
    from cloudctl.debug.spg.adapters import for_file
    out: dict[str, dict] = {}
    for rel, text in files.items():
        adapter = for_file(adapters, rel, text)
        if adapter is None:
            continue
        lines = text.split("\n")
        n = 1
        while n <= len(lines):
            o = adapter.owner_at(rel, text, n)
            if o is None or o.address in out:
                n += 1
                continue
            end = max(o.end, n)
            out[o.address] = {"file": rel, "start": o.start, "end": end, "kind": o.kind, "rtype": o.rtype, "tool": adapter.tool,
                              "text": "\n".join(lines[o.start - 1:end])}
            n = end + 1
    return out


def short_name(address: str) -> str:
    tail = re.split(r"[./:]", address)[-1]
    return tail.strip("[]'\"")


def edges(decls: dict[str, dict]) -> dict[str, set[str]]:
    """Undirected: A ~ B when A's text names B by its full address (Terraform,
    Bicep symbols) or by its logical id inside a reference (!Ref X, GetAtt X,
    ${X.arn}, resourceId('...', X))."""
    g: dict[str, set[str]] = {a: set() for a in decls}
    pats = {}
    for b in decls:
        nm = short_name(b)
        full = re.escape(b)
        pats[b] = re.compile(rf"(?<![\w.]){full}(?![\w])|(?:Ref|GetAtt|Fn::GetAtt|Sub)\W+{re.escape(nm)}\b"
                             rf"|\$\{{{re.escape(nm)}[.}}]")
    for a, d in decls.items():
        body = d["text"]
        for b, rx in pats.items():
            if b != a and rx.search(body):
                g[a].add(b)
                g[b].add(a)
    return g


def hops(g: dict[str, set[str]], starts: list[str], goal: str, limit: int = 4) -> int | None:
    """Fewest reference hops from any start to goal, or None."""
    seen = {s: 0 for s in starts if s in g}
    q = deque(seen)
    while q:
        cur = q.popleft()
        if cur == goal:
            return seen[cur]
        if seen[cur] >= limit:
            continue
        for nxt in g.get(cur, ()):
            if nxt not in seen:
                seen[nxt] = seen[cur] + 1
                q.append(nxt)
    return None

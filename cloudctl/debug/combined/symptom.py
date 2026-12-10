"""Read the user's symptom: which request path it is about, whether it came
with a deploy or without one, and which parts of the app it names.

Nothing here is specific to one app, cloud or IaC tool: the words are matched
against the names the IaC itself gives its resources (flow map nodes and the
names code uses for them)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from cloudctl.debug.trace.flowmap import (
    ACCESS,
    COMPUTE,
    CONNECTOR,
    ENTRY,
    NETWORK,
    PARAM,
    QUEUE,
    STORE,
    FlowMap,
)

IAC_CHANGE_HINT = "iac_change"
OUT_OF_BAND_HINT = "out_of_band"

_HAND = re.compile(r"\b(nobody|no one|no-one|none of us)\b[^.]{0,30}\b(deploy|chang|touch|releas|push)"
                   r"|\bno (recent )?(deploy|release|change)s?\b|\bwithout (a|any) (deploy|release)"
                   r"|\b(hasn't|has not|haven't|have not|didn't|did not|wasn't|was not)\b[^.]{0,20}\b(deploy|release|chang)"
                   r"|\b(by hand|manually|in the console|outside (the )?(iac|terraform|pipeline))\b", re.IGNORECASE)
_DEPLOY = re.compile(r"\b(after|since|following|right after|with)\b[^.]{0,50}\b(deploy\w*|release\w*|rollout|"
                     r"roll-out|push(ed)?|merge[ds]?|apply|applied|change[ds]? went out|upgrade)\b"
                     r"|\b(deploy\w*|release\w*)\b[^.]{0,30}\b(ago|earlier|today|this (morning|afternoon|evening))\b"
                     r"|\bturned on\b|\bwe (changed|updated|switched|enabled|added)\b", re.IGNORECASE)
_ROUTE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+(/[\w{}\-./:$]*)", re.IGNORECASE)
_PATH_ONLY = re.compile(r"(?<![\w/])(/[a-z][\w\-]*(?:/[\w{}\-.:$]+)*)", re.IGNORECASE)

# words that name a kind of resource rather than a part of this app
STOP = {
    "aws", "lambda", "function", "functions", "fn", "table", "role", "policy", "policies", "the", "and", "for",
    "with", "from", "default", "resource", "resources", "cctl", "prefix", "var", "local", "param", "context",
    "config", "stack", "service", "queue", "bucket", "topic", "rule", "group", "log", "logs", "data", "document",
    "iam", "sqs", "sns", "dynamodb", "s3", "api", "gateway", "stage", "route", "integration", "permission",
    "attachment", "statement", "event", "events", "source", "mapping", "task", "definition", "cluster", "vpc",
    "subnet", "security", "alarm", "metric", "this", "that", "they", "them", "are", "was", "were", "not", "but",
    "our", "all", "any", "some", "every", "new", "now", "out", "has", "have", "been", "its", "into", "when",
    "while", "since", "after", "minutes", "minute", "hour", "hours", "ago", "today", "look", "still", "never",
    "about", "than", "more", "less", "many", "much", "just", "also", "only", "deploy", "deployed", "started",
    "working", "work", "works", "fail", "fails", "failed", "failing", "error", "errors", "status", "state",
    "returns", "return", "lookup", "looked", "see", "seeing", "don", "doesn", "isn", "aren",
}


@dataclass
class Symptom:
    text: str = ""
    method: str = ""
    path: str = ""
    hint: str = ""                       # IAC_CHANGE_HINT | OUT_OF_BAND_HINT | ""
    words: set[str] = field(default_factory=set)

    def route(self) -> str:
        return f"{self.method} {self.path}".strip()


def stem(w: str) -> str:
    w = w.lower()
    for suf in ("ies", "es", "s"):
        if len(w) > 4 and w.endswith(suf) and not w.endswith("ss"):
            return w[: -len(suf)] + ("y" if suf == "ies" else "")
    return w


def tokens(text: str) -> set[str]:
    """Words of a name or a sentence: camelCase, snake_case and kebab-case split."""
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text or "")
    return {stem(w) for w in re.split(r"[^A-Za-z0-9]+", s) if len(w) >= 3 and w.lower() not in STOP and not w.isdigit()}


def parse(text: str) -> Symptom:
    sym = Symptom(text=text or "")
    m = _ROUTE.search(sym.text)
    if m:
        sym.method, sym.path = m.group(1).upper(), m.group(2).rstrip(".,;:)")
    else:
        p = _PATH_ONLY.search(sym.text)
        if p and "/" in p.group(1)[1:] or (p and len(p.group(1)) > 2):
            sym.path = p.group(1).rstrip(".,;:)")
    if _HAND.search(sym.text):
        sym.hint = OUT_OF_BAND_HINT
    elif _DEPLOY.search(sym.text):
        sym.hint = IAC_CHANGE_HINT
    sym.words = tokens(_ROUTE.sub(" ", sym.text)) | tokens(sym.path)
    return sym


def norm_path(p: str) -> str:
    """/orders/{id} and /orders/{order_id} and /orders/:id are the same path."""
    p = re.sub(r"\{[^}]*\}|:[A-Za-z_]\w*|\$\{[^}]*\}", "{}", (p or "").strip().strip('"\''))
    return p.rstrip("/") or "/"


def split_route(v) -> tuple[str, str]:
    s = str(v or "").strip().strip('"\'')
    m = re.match(r"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY|\$default)\s*(\S*)", s, re.IGNORECASE)
    if m:
        return m.group(1).upper(), m.group(2)
    return "", s


def route_matches(sym: Symptom, value) -> bool | None:
    """Does a route value serve the symptom's request? None when the symptom names no path."""
    if not sym.path:
        return None
    meth, path = split_route(value)
    if not path.startswith("/"):
        return None
    if sym.method and meth and meth not in (sym.method, "ANY"):
        return False
    return norm_path(path) == norm_path(sym.path)


def node_words(fm: FlowMap, a: str) -> set[str]:
    out = tokens(a.split(".")[-1] if "." in a else a)
    for al in fm.aliases.get(a, set()):
        out |= tokens(al)
    return out


def path_nodes(fm: FlowMap, sym: Symptom) -> tuple[set[str], list[str]]:
    """The parts of the app the symptom's request goes through, and why.
    An empty set means the symptom matched nothing: treat everything as on the path."""
    why: list[str] = []
    hit: set[str] = set()
    moving = (ENTRY, CONNECTOR, COMPUTE, QUEUE, STORE)
    if sym.path:
        for a, d in fm.decls.items():
            txt = d.get("text") or ""
            for m in re.finditer(r"(GET|POST|PUT|PATCH|DELETE|ANY)\s+(/[^\"'\s]*)", txt):
                if route_matches(sym, f"{m.group(1)} {m.group(2)}"):
                    hit.add(a)
                    why.append(f"{a} serves {sym.route() or sym.path}")
                    break
    for a, role in fm.nodes.items():
        if role in moving and sym.words & node_words(fm, a):
            hit.add(a)
    if not hit:
        return set(), ["the symptom names no part of the app the IaC declares, so every change is weighed alike"]
    on = set(hit)
    for a in list(hit):
        on |= fm.ancestors(a)
        stack, seen = [(d, 1) for d in fm.downstream(a)], set()
        while stack:
            n, depth = stack.pop()
            if n in seen or depth > 3:
                continue
            seen.add(n)
            on.add(n)
            stack.extend((x, depth + 1) for x in fm.downstream(n))
    # what configures a hop on the path is on the path too
    for a, role in fm.nodes.items():
        if role in (ACCESS, NETWORK, PARAM) or role not in moving:
            try:
                if fm.affected_hops(a) & on:
                    on.add(a)
            except Exception:  # noqa: BLE001
                continue
    why.append(f"the symptom names {', '.join(sorted(hit)[:4])}{'…' if len(hit) > 4 else ''}")
    return on, why

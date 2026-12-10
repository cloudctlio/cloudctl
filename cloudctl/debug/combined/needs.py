"""Check each changed value against what the app needs from it.

A change is only a cause if the request path needs something the new value no
longer gives. Each check here is a general rule about cloud resources, written
once for every IaC tool and cloud: it reads the change's old and new values
(as source text or live values), the flow map (what calls what), and the code
the app runs. None of it names an app, a scenario or a provider service.

Levels, strongest first:
  BLOCKS    the new value can't give the path what it needs (a name nothing
            declares, a permission the code uses taken away, a route the
            client calls renamed, a hop switched off)
  LIKELY    a limit cut so far that ordinary load won't fit (a timeout cut to
            a tenth, capacity or concurrency set to 1)
  POSSIBLE  a limit lowered or access narrowed, but nothing shows the path
            needed the old value
  NEUTRAL   can't tell (a new setting the code reads)
  ALLOWS    the change gives the path as much as before or more (a raised
            limit, a tag, a longer log retention, an added permission)
Changes to monitors are reported apart: a broken alarm is worth fixing, but it
can't cause the request to fail."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from cloudctl.debug.combined.symptom import Symptom, route_matches, split_route
from cloudctl.debug.trace.flowmap import (
    ACCESS,
    COMPUTE,
    CONNECTOR,
    ENTRY,
    NETWORK,
    OBSERVER,
    FlowMap,
)

BLOCKS, LIKELY, POSSIBLE, NEUTRAL, ALLOWS = 4, 3, 2, 1, 0
LEVEL_NAME = {BLOCKS: "blocks", LIKELY: "likely", POSSIBLE: "possible", NEUTRAL: "unknown", ALLOWS: "allows"}

# kinds, used for wording and for matching telemetry
NAME, PERMISSION, NETWORK_K, ROUTE, EVENT, OFF, LIMIT, CAPACITY, TIMEOUT, HARMLESS, OTHER, MONITOR = (
    "name", "permission", "network", "route", "event_routing", "switched_off", "limit", "capacity", "timeout",
    "harmless", "other", "monitor")


@dataclass
class Need:
    level: int
    kind: str
    why: str
    needed: Any = None          # the value the path needs, when known
    used_by: list[str] = field(default_factory=list)
    words: list[str] = field(default_factory=list)   # what the code does that needs it (e.g. put_object)


# ---- value helpers ------------------------------------------------------------
_PLACEHOLDER = re.compile(r"\$\{[^}]*\}|\{[^}]*\}|<p>")
_LITERAL = re.compile(r"""f?(["'])((?:(?!\1).){1,200}?)\1""")


def leaf(setting: str) -> str:
    parts = [x for x in re.split(r"[.\[\]]", setting or "") if x and not x.isdigit()]
    return (parts[-1] if parts else setting or "").strip("\"' ").lower()


def text(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, (dict, list)):
        import json
        return json.dumps(v, default=str)
    return str(v)


def num(v: Any) -> float | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    s = text(v).strip().strip("\"'")
    m = re.fullmatch(r"-?\d+(\.\d+)?", s)
    return float(s) if m else None


def falsy(v: Any) -> bool:
    if v is False:
        return True
    s = text(v).strip().strip("\"'").lower()
    return s in ("false", "disabled", "off", "0", "no", "inactive", "suspended", "paused")


def truthy(v: Any) -> bool:
    if v is True:
        return True
    s = text(v).strip().strip("\"'").lower()
    return s in ("true", "enabled", "on", "yes", "active", "1")


def literals(v: Any) -> list[str]:
    """String values in a source fragment, or the value itself when it isn't source."""
    s = text(v)
    got = [m.group(2) for m in _LITERAL.finditer(s)]
    if not got:
        bare = s.strip()
        if bare.startswith("!Sub "):
            bare = bare[5:].strip().strip("\"'")
        if bare and " " not in bare and not re.search(r"[()\[\]]", bare) and not _is_ref(bare):
            got = [bare]
    return got


def norm_name(s: str) -> str:
    """A name with its prefix placeholders made the same in every tool:
    "${var.prefix}-orders", f"{prefix}-orders", !Sub "${Prefix}-orders" -> "<p>-orders"."""
    s = (s or "").strip().strip("\"'")
    s = re.sub(r"^!Sub\s+", "", s)
    return _PLACEHOLDER.sub("<p>", s).lower()


_REF = re.compile(r"!Ref\s+\w+|!GetAtt\s+[\w.]+|Fn::(GetAtt|Ref)|\$\{[\w-]+\.[\w-]+\.[\w-]+\}|"
                  r"\b[a-z_]\w*\.(arn|url|name|id|table_name|table_arn|queue_url|queue_arn|queue_name|bucket_name|"
                  r"bucket_arn|event_bus_name|event_bus_arn|topic_arn|function_name|function_arn|parameter_name|"
                  r"parameter_arn|repository_url|invoke_arn|endpoint)\b|\b(aws|azurerm|google)_\w+\.\w+", re.IGNORECASE)


def _is_ref(s: str) -> bool:
    return bool(_REF.search(s or ""))


def human(s: str) -> str:
    """A name in plain words: reserved_concurrent_executions -> reserved concurrent executions,
    AWS::Lambda::EventSourceMapping -> lambda event source mapping."""
    s = re.sub(r"^(aws|azurerm|google|azure-native|gcp)[_:]+", "", str(s or ""), flags=re.IGNORECASE)
    s = s.replace("::", " ").replace("/", " ").replace(":", " ")
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", s)
    words = [w for w in re.split(r"[^A-Za-z0-9]+", s) if w]
    out: list[str] = []
    for w in words:
        if not out or out[-1].lower() != w.lower():
            out.append(w.lower())
    return " ".join(out)


def snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", name).lower()


# ---- context --------------------------------------------------------------------
_CODE_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".go", ".java", ".cs", ".rb", ".php", ".sh", ".bash", ".ps1")
_SKIP_DIRS = {".git", "node_modules", "cdk.out", ".terraform", "__pycache__", "venv", ".venv", ".pulumi", "dist",
              "build", ".aws-sam"}


def _scan_code(root: str) -> dict[str, str]:
    """Code files under the IaC root that the flow map didn't read (handlers, scripts)."""
    import os
    out: dict[str, str] = {}
    if not root:
        return out
    for dp, dns, fns in os.walk(root):
        dns[:] = [x for x in dns if x not in _SKIP_DIRS and not x.startswith(".")]
        for fn in fns:
            if not fn.lower().endswith(_CODE_EXT):
                continue
            full = os.path.join(dp, fn)
            try:
                if os.path.getsize(full) > 200_000:
                    continue
                with open(full, encoding="utf-8", errors="replace") as fh:
                    out[os.path.relpath(full, root).replace(os.sep, "/")] = fh.read()
            except OSError:
                continue
            if len(out) >= 400:
                return out
    return out
_IAC_MARK = re.compile(r"\bimport\s+pulumi\b|\bfrom\s+aws_cdk\b|\bimport\s+aws_cdk\b|\bfrom\s+constructs\b|"
                       r"from\s+cdktf\b|['\"]aws-cdk-lib|@pulumi/|\bimport\s+\*\s+as\s+cdk\b")


class Context:
    """What the checks read: the flow map, the symptom, code, and the names
    the IaC (and the live account, when known) gives resources."""

    def __init__(self, fm: FlowMap, sym: Symptom, live_names: list[str] | None = None,
                 old_files: dict[str, str] | None = None):
        self.fm, self.sym = fm, sym
        self.old_files = old_files or {}
        files = {**_scan_code(fm.root), **(fm.files or {})}
        self.code_files = {p: t for p, t in files.items()
                           if p.lower().endswith(_CODE_EXT) and not _IAC_MARK.search(t or "")}
        self.declared = self._declared_names()
        self.prefixes = self._learn_prefixes(live_names or [])
        self._code_cache: dict[str, str] = {}

    # names ----------------------------------------------------------------
    _KEY = re.compile(r"""(?:^|[\s,{(])["']?((?:[A-Za-z_][\w-]*?)?(?:name|Name|NAME|bucket|Bucket|_id|Id))["']?"""
                      r"""\s*[:=]\s*(?:!Sub\s+|f)?(["'])([^"'\n]{2,200})\2""", re.MULTILINE)
    _BARE = re.compile(r"^\s*(\w*Name|Bucket)\s*:\s*(?:!Sub\s+)?([^\s\"'#]+)\s*$", re.MULTILINE)

    @classmethod
    def names_in(cls, t: str, first_only: bool = False) -> list[str]:
        """Names resources give themselves (name = ..., TableName: ..., function_name=...).
        Environment variables (UPPER_CASE keys or values) are values, not names."""
        got: list[tuple[int, str]] = []
        for m in cls._KEY.finditer(t):
            k, val = m.group(1), m.group(3)
            if k.isupper() or " " in val or re.fullmatch(r"[A-Z][A-Z0-9_]+", val):
                continue
            got.append((m.start(), norm_name(val)))
        for m in cls._BARE.finditer(t):
            got.append((m.start(), norm_name(m.group(2))))
        got.sort()
        vals = [v for _, v in got if v and v != "<p>"]
        return vals[:1] if first_only else vals

    def _declared_names(self) -> set[str]:
        """Names that existed before the change (every name in the previous IaC), plus each
        resource's own name now (the first name its declaration gives). A literal the change
        itself wrote somewhere else (an environment value, an alarm's dimension) isn't a
        declaration, so it doesn't count."""
        out: set[str] = set()
        if self.old_files:
            for t in self.old_files.values():
                out |= set(self.names_in(t))
            for d in self.fm.decls.values():
                out |= set(self.names_in(d.get("text") or "", first_only=True))
        else:
            for t in [d.get("text") or "" for d in self.fm.decls.values()] + list((self.fm.files or {}).values()):
                out |= set(self.names_in(t))
        return out

    def _learn_prefixes(self, live: list[str]) -> list[str]:
        """Real prefix values, from live names that match a declared name pattern."""
        found: list[str] = []
        pats = [d for d in self.declared if d.count("<p>") == 1 and len(d) > 4]
        for n in live:
            low = n.lower()
            for p in pats:
                head, tail = p.split("<p>")
                if low.startswith(head) and low.endswith(tail) and len(low) > len(head) + len(tail):
                    val = low[len(head): len(low) - len(tail) if tail else None]
                    if val and val not in found:
                        found.append(val)
        found.sort(key=len, reverse=True)
        return found

    def normalize(self, s: str) -> str:
        n = norm_name(s)
        for p in self.prefixes:
            n = n.replace(p, "<p>")
        return n

    def is_declared(self, s: str) -> bool:
        n = self.normalize(s)
        if n in self.declared:
            return True
        # a URL or ARN ending in a declared name
        tail = re.split(r"[/:]", n)[-1]
        return bool(tail) and any(d == tail or d.endswith("/" + tail) or d.endswith(":" + tail) for d in self.declared)

    # code -----------------------------------------------------------------
    def code_for(self, node: str) -> str:
        """The code a compute runs (its files, or code written inline), plus its declaration."""
        if node in self._code_cache:
            return self._code_cache[node]
        d = self.fm.decls.get(node) or {}
        decl = d.get("text") or self.fm.texts.get(node, "")
        # what the compute runs may be declared beside it (a task definition, a container)
        for m in sorted(self.fm.refs.get(node, set())):
            if self.fm.role(m) not in (COMPUTE, ACCESS, NETWORK, OBSERVER) and self.fm.role(m) in ("config",):
                decl += "\n" + ((self.fm.decls.get(m) or {}).get("text") or "")
        got = []
        for p, t in self.code_files.items():
            base = p.replace("\\", "/").split("/")[-1]
            stem = base.rsplit(".", 1)[0]
            if base in decl or re.search(rf"[/\"']{re.escape(stem)}[\"'/.]", decl):
                got.append(t)
        if not got and self.fm.role(node) == COMPUTE:
            short = {w.lower() for w in re.split(r"[^A-Za-z0-9]+", re.sub(r"([a-z])([A-Z])", r"\1 \2", node))
                     if w and w.lower() not in ("function", "fn", "lambda", "service", "task", "aws", "definition")}
            for p, t in self.code_files.items():
                stem = p.replace("\\", "/").split("/")[-1].rsplit(".", 1)[0].lower()
                if stem in short:
                    got.append(t)
        out = decl + "\n" + "\n".join(got)
        self._code_cache[node] = out
        return out

    def all_code(self) -> str:
        return "\n".join(self.code_files.values()) + "\n" + "\n".join(
            (d.get("text") or "") for a, d in self.fm.decls.items() if self.fm.role(a) == COMPUTE)

    def users(self, address: str) -> list[str]:
        """The computes whose behaviour a change on this address can alter."""
        try:
            hops = self.fm.affected_hops(address)
        except Exception:  # noqa: BLE001
            hops = set()
        return sorted(h for h in hops if self.fm.role(h) == COMPUTE) or sorted(hops)


# ---- the checks -----------------------------------------------------------------
def check(d, ctx: Context) -> Need:
    """The strongest thing that can be said about one change."""
    fm = ctx.fm
    role = fm.role(d.resources[0] if d.resources else d.address) if d.resources else fm.role(d.address)
    if fm.role(d.address) == OBSERVER or role == OBSERVER:
        n = _name_ref(d, ctx)
        return Need(n.level if n else NEUTRAL, MONITOR,
                    (n.why if n else "a monitor's setting changed") + "; a monitor can't make requests fail")
    order = (_switched_off, _name_ref, _permission, _network, _route, _event_pattern, _entry_point, _limit, _harmless)
    if fm.role(d.address) == ACCESS:
        # a policy's resources are permissions, not references to follow
        order = (_switched_off, _permission, _network, _route, _event_pattern, _limit, _harmless)
    for fn in order:
        n = fn(d, ctx)
        if n is not None:
            return n
    if d.before is None and d.after is not None:
        return Need(NEUTRAL, OTHER, f"{d.setting} was added")
    return Need(NEUTRAL, OTHER, f"{d.setting} changed; no rule says what the path needs from it")


_ONOFF = re.compile(r"enabled?$|^state$|^status$|active$|^is_?enabled$|eventbridge_?enabled$|^enable_\w+", re.IGNORECASE)
# settings where false means MORE is allowed (block_public_acls=false), or true means off
_NEGATIVE = re.compile(r"^(disable|block|deny|skip|prevent|restrict|no_|ignore|suspend|pause|force|delete|protect|"
                       r"encrypt|require|enforce|retain|deletion|termination|read_?only|private|internal)", re.IGNORECASE)
_COUNT = re.compile(r"count$|desired|replica|instances?$|min_?size|max_?size|^capacity$|concurren", re.IGNORECASE)


def _switched_off(d, ctx) -> Need | None:
    lf = leaf(d.setting)
    if d.setting == "(resource)" or lf == "(resource)":
        if d.after is None:
            return Need(BLOCKS, OFF, f"{d.address} was deleted", needed="exists")
        return None
    if _ONOFF.search(lf) and falsy(d.after) and not falsy(d.before):
        return Need(BLOCKS, OFF, f"{human(lf)} on {d.address} switched it off (disabled: {_v(d.before)} -> "
                                 f"{_v(d.after)}), so it no longer passes work on",
                    needed=d.before if d.before is not None else True)
    if num(d.before) is not None or num(d.after) is not None:
        pass
    elif (truthy(d.before) and falsy(d.after) and not _NEGATIVE.search(lf)) or (
            _NEGATIVE.search(lf) and re.match(r"disable|suspend|pause", lf) and falsy(d.before) and truthy(d.after)):
        moves = ctx.fm.role(d.address) in (CONNECTOR, ENTRY) or re.search(r"notif|deliver|trigger|forward|publish|"
                                                                          r"stream|event", lf + " " + d.address, re.IGNORECASE)
        return Need(BLOCKS if moves else POSSIBLE, OFF,
                    f"{human(lf)} on {d.address} switched off (disabled: {_v(d.before)} -> {_v(d.after)})"
                    + (", so it no longer passes work on" if moves else ""), needed=d.before)
    if _COUNT.search(lf) and num(d.after) == 0 and (num(d.before) is None or num(d.before) != 0):
        effect = ("every invocation is throttled" if re.search(r"concurren", lf, re.IGNORECASE) else
                  "no tasks or instances run" if re.search(r"count|desired|replica|instance|size", lf, re.IGNORECASE) else
                  "nothing runs")
        return Need(BLOCKS, OFF, f"{human(lf)} on {d.address} is now 0 ({_v(d.before)} -> 0), so {effect}",
                    needed=d.before)
    return None


def _name_ref(d, ctx) -> Need | None:
    """The setting used to point at a resource and now names one nothing declares."""
    if d.after is None or d.before is None:
        return None
    after_lits = [x for x in literals(d.after) if len(x) >= 3]
    if not after_lits:
        return None
    if _is_ref(text(d.after)) and not any(ctx.normalize(x).count("<p>") or "/" in x for x in after_lits):
        return None
    before_ref = _is_ref(text(d.before)) or any(ctx.is_declared(x) for x in literals(d.before))
    if not before_ref:
        return None
    before_lits = set(literals(d.before))
    unknown = [x for x in after_lits if x not in before_lits and not ctx.is_declared(x)]
    unknown = [x for x in unknown if ctx.normalize(x) not in ("<p>", "")]
    if not unknown:
        return None
    name = unknown[-1]
    ours = "<p>" in ctx.normalize(name)
    tail = re.split(r"[/:]", name)[-1] or name
    users = ctx.users(d.address) if d.address in ctx.fm.nodes else []
    why = (f"{d.setting} on {d.address} used to reference {_v(d.before)} and now names {_v(name)}, "
           f"which no resource in the IaC declares, so the code looks for a resource that doesn't exist "
           f"(not found: {tail})")
    return Need(BLOCKS if ours else LIKELY, NAME, why, needed=d.before, used_by=users)


_ACTION = re.compile(r"""["']?([a-z0-9-]{2,}):([A-Za-z*][A-Za-z0-9*]*)["']?""")
_PATHPART = re.compile(r"""(?<=[}\w])/([\w.-]+)/\*|["']([\w.-]+)/\*["']""")


def _grants(v: Any) -> tuple[set[tuple[str, str]], set[str], set[str]]:
    s = text(v)
    acts = {(a.lower(), b) for a, b in _ACTION.findall(s) if a.lower() not in ("arn", "http", "https", "s3a")}
    paths = {(m.group(1) or m.group(2)) for m in _PATHPART.finditer(s)}
    refs = {m.group(0) for m in re.finditer(r"!Ref\s+\w+|!GetAtt\s+\w+|\b[a-z_]\w*(?=\.(?:arn|table_arn|queue_arn|"
                                            r"bucket_arn|topic_arn|function_arn|parameter_arn|event_bus_arn|"
                                            r"stream_arn|id)\b)|\b(?:aws|azurerm|google)_\w+\.\w+", s)}
    return acts, paths, refs


def _statement_around(ctx, d) -> str:
    """The policy statement around a changed line, to know which action a narrowed resource is for."""
    t = (ctx.fm.files or {}).get(d.file or "", "")
    if not t or not d.line:
        return ""
    lines = t.split("\n")
    lo, hi = max(0, d.line - 8), min(len(lines), (d.end_line or d.line) + 6)
    return "\n".join(lines[lo:hi])


def _uses_action(code: str, svc: str, act: str) -> str | None:
    if act == "*" or act.endswith("*"):
        return None
    for form in (snake(act), snake(act).replace("_", "-"), act, act[0].lower() + act[1:]):
        if re.search(rf"(?<![A-Za-z0-9]){re.escape(form)}(?![A-Za-z0-9])", code):
            return form
    if re.search(rf"\b{re.escape(svc)}:{re.escape(act)}\b", code, re.IGNORECASE):
        return f"{svc}:{act}"
    return None


def _permission(d, ctx) -> Need | None:
    fm = ctx.fm
    lf = leaf(d.setting)
    is_access = fm.role(d.address) == ACCESS or re.search(r"statement|polic|action|permission|grant", d.setting, re.IGNORECASE)
    if not is_access:
        return None
    ba, bp, br = _grants(d.before)
    aa, ap, ar = _grants(d.after)
    lost_a, lost_p, lost_r = ba - aa, bp - ap, br - ar
    users = ctx.users(d.address)
    if not (lost_a or lost_p or lost_r):
        if (aa - ba) or (ap - bp) or (ar - br) or (d.before is None and d.after is not None):
            return Need(ALLOWS, PERMISSION, f"{d.address} only gained access ({lf})", used_by=users)
        return None
    around = _statement_around(ctx, d)
    stmt_acts = sorted({f"{s}:{a}" for s, a in _ACTION.findall(around) if s.lower() not in ("arn", "http", "https")})
    found: list[str] = []
    for u in users:
        code = ctx.code_for(u)
        for svc, act in sorted(lost_a):
            f = _uses_action(code, svc, act)
            if f:
                found.append(f"{u} calls {f} ({svc}:{act})")
        for p in sorted(lost_p):
            if re.search(rf"""["'/]{re.escape(p)}/""", code):
                acts = [a for a in stmt_acts if _uses_action(code, *a.split(":", 1))]
                found.append(f"{u} {'uses ' + ', '.join(acts) + ' ' if acts else ''}on {p}/*")
        for r in sorted(lost_r):
            name = r.split()[-1].split(".")[-1] if r.startswith("!") else r
            node = _node_named(fm, name)
            if node and (node in fm.downstream(u) or node in fm.refs.get(u, set())
                         or any(al in code for al in fm.aliases.get(node, {name}))):
                own = [f"{s}:{a}" for s, a in sorted(ba)] or stmt_acts
                acts = [a for a in own if _uses_action(code, *a.split(":", 1))]
                found.append(f"{u} uses {node}{' (' + ', '.join(acts) + ')' if acts else ''}")
    lost_txt = ", ".join([f"{s}:{a}" for s, a in sorted(lost_a)] + [f"{p}/*" for p in sorted(lost_p)]
                         + sorted(lost_r))
    if found:
        return Need(BLOCKS, PERMISSION,
                    f"{d.address} no longer grants {lost_txt}, and {'; '.join(dict.fromkeys(found))}, so that call "
                    f"is denied (AccessDenied: not authorized by the IAM policy)",
                    needed=d.before, used_by=users, words=found)
    return Need(POSSIBLE, PERMISSION, f"{d.address} no longer grants {lost_txt}; nothing shows the code uses it",
                needed=d.before, used_by=users)


def _node_named(fm, name: str) -> str | None:
    if name in fm.nodes:
        return name
    for a, als in fm.aliases.items():
        if name in als:
            return a
    for a in fm.nodes:
        if a.split(".")[-1] == name:
            return a
    return None


_PORT = re.compile(r"port|portrange|port_range", re.IGNORECASE)
_CLOUD_API_PORT = 443


def _ports(v) -> tuple[float, float] | None:
    s = text(v).strip().strip("\"'")
    m = re.fullmatch(r"(\d+)\s*(?:-|to)\s*(\d+)", s)
    if m:
        return float(m.group(1)), float(m.group(2))
    n = num(v)
    if n is not None:
        return (0.0, 65535.0) if n in (-1,) else (n, n)
    if s in ("*", "all", "-1"):
        return 0.0, 65535.0
    return None


def _network(d, ctx) -> Need | None:
    lf = leaf(d.setting)
    if not _PORT.search(lf) and not re.search(r"cidr|address_prefix|destination|source_ranges", lf):
        return None
    users = ctx.users(d.address)
    decl = (ctx.fm.decls.get(d.address) or {}).get("text", "") + " " + d.address
    egress = bool(re.search(r"egress|outbound", decl, re.IGNORECASE)) and not re.search(r"ingress|inbound", d.address, re.IGNORECASE)
    if _PORT.search(lf):
        b, a = _ports(d.before), _ports(d.after)
        if b and a:
            covered = lambda r: r[0] <= _CLOUD_API_PORT <= r[1]
            if covered(b) and not covered(a) and egress and users:
                return Need(BLOCKS, NETWORK_K,
                            f"{d.address} (outbound rule) {lf} changed {_v(d.before)} -> {_v(d.after)}: "
                            f"{', '.join(users)} reaches cloud service APIs over HTTPS on port 443, which the "
                            f"rule no longer allows, so its calls time out", needed=d.before, used_by=users)
            if b != a:
                return Need(POSSIBLE, NETWORK_K, f"{d.address} {lf} changed {_v(d.before)} -> {_v(d.after)}",
                            needed=d.before, used_by=users)
        return None
    anywhere = lambda v: bool(re.search(r"0\.0\.0\.0/0|::/0|\*|\binternet\b|\bany\b", text(v), re.IGNORECASE))
    private = lambda v: bool(re.search(r"\b(10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|"
                                       r"192\.168\.\d+\.\d+)/\d+", text(v)))
    if anywhere(d.before) and not anywhere(d.after):
        endpoints = any(re.search(r"endpoint|private_?link|private_?service", t, re.IGNORECASE) and
                        ctx.fm.role(a) == NETWORK for a, t in ctx.fm.rtypes.items())
        if egress and users and private(d.after) and not endpoints:
            return Need(BLOCKS, NETWORK_K,
                        f"{d.address} (outbound rule) {lf} narrowed from anywhere to {_v(d.after)}: "
                        f"{', '.join(users)} reaches cloud service APIs at public addresses and the IaC declares no "
                        f"private endpoints, so its calls can't leave the network and time out",
                        needed=d.before, used_by=users)
        return Need(POSSIBLE, NETWORK_K, f"{d.address} {lf} narrowed from anywhere to {_v(d.after)}",
                    needed=d.before, used_by=users)
    return None


def _route(d, ctx) -> Need | None:
    lf = leaf(d.setting)
    if not re.search(r"route_?key|^path$|path_?part|^route$|url_?path|^paths$", lf):
        return None
    m = route_matches(ctx.sym, d.after)
    was = route_matches(ctx.sym, d.before)
    bm, bp = split_route(d.before)
    am, ap = split_route(d.after)
    if was and m is False:
        return Need(BLOCKS, ROUTE, f"the route the client calls ({ctx.sym.route() or ctx.sym.path}) was renamed on "
                                   f"{d.address}: {_v(d.before)} -> {_v(d.after)}, so that request no longer "
                                   f"matches any route", needed=d.before)
    if bp != ap and bp.startswith("/"):
        return Need(LIKELY, ROUTE, f"{d.address} route renamed {_v(d.before)} -> {_v(d.after)}: callers of the old "
                                   f"path no longer match it", needed=d.before)
    return None


def _event_pattern(d, ctx) -> Need | None:
    if not re.search(r"event_?pattern|detail[-_]?type|filter_?pattern|filter_?criteria|subscription_?filter|"
                     r"\bsource\b|routing_?key|event_?type", d.setting, re.IGNORECASE):
        return None
    bl = [x for x in literals(d.before) if len(x) > 2]
    al = [x for x in literals(d.after) if len(x) > 2]
    gone = [x for x in bl if x not in al]
    new = [x for x in al if x not in bl]
    if not gone and not new:
        return None
    code = ctx.all_code()
    sends = lambda v: bool(re.search(rf"""["']{re.escape(v)}["']""", code))
    if gone and any(sends(x) for x in gone) and new and not any(sends(x) for x in new):
        sent = [x for x in gone if sends(x)]
        return Need(BLOCKS, EVENT,
                    f"{d.address} now matches {', '.join(new)}, but the app's code sends {', '.join(sent)}, so the "
                    f"rule's event pattern no longer matches and its target is never invoked",
                    needed=d.before, used_by=ctx.users(d.address))
    return Need(POSSIBLE, EVENT, f"{d.address} {leaf(d.setting)} changed {_v(d.before)} -> {_v(d.after)}",
                needed=d.before)


def _entry_point(d, ctx) -> Need | None:
    """The code a compute starts at (handler, entry point, command) must exist in its code."""
    lf = leaf(d.setting)
    if not re.search(r"^handler$|entry_?point|^command$|^cmd$|^entrypoint$|function_?name_?in_?code", lf, re.IGNORECASE):
        return None
    after = (literals(d.after) or [text(d.after).strip()])[0]
    m = re.fullmatch(r"([\w./-]+)\.([A-Za-z_]\w*)", after or "")
    users = [d.address] if ctx.fm.role(d.address) == COMPUTE else ctx.users(d.address)
    if m:
        mod, fn = m.group(1).split("/")[-1], m.group(2)
        files = [t for p, t in ctx.code_files.items() if p.replace("\\", "/").split("/")[-1].rsplit(".", 1)[0] == mod]
        code = "\n".join(ctx.code_for(u) for u in users)
        files = files or ([code] if code.strip() else [])
        if files and not any(re.search(rf"\b(def|function|func|const|let|var|exports\.)\s*{re.escape(fn)}\b|"
                                       rf"\b{re.escape(fn)}\s*[=:]\s*(async\s+)?(function|\()", f) for f in files):
            return Need(BLOCKS, OTHER, f"{human(lf)} on {d.address} changed {_v(d.before)} -> {_v(d.after)}, but its "
                                       f"code defines no {fn} in {mod}, so the runtime can't start it "
                                       f"(entry point not found)", needed=d.before, used_by=users)
    return Need(POSSIBLE, OTHER, f"{human(lf)} on {d.address} changed {_v(d.before)} -> {_v(d.after)}",
                needed=d.before, used_by=users)


_TIME = re.compile(r"timeout|time_?out|visibility|duration|deadline|max_?wait", re.IGNORECASE)
_CAP = re.compile(r"capacity|units|concurren|throttl|rate_?limit|burst|^rate$|quota|provisioned|max_?(records|"
                  r"items|size|batch|count|connections|messages)|batch_?size|limit$|^max|tier|sku", re.IGNORECASE)
_MODE = re.compile(r"billing_?mode|capacity_?mode|throughput_?mode|pricing_?tier", re.IGNORECASE)
_RES = re.compile(r"memory|cpu|vcpu|ephemeral|storage|disk|size_?gb|memorysize", re.IGNORECASE)


def _limit(d, ctx) -> Need | None:
    lf = leaf(d.setting)
    if lf in ("value", "default", "defaultvalue", "default_value"):
        # a parameter's value: what it limits is in the parameter's own name
        lf = snake(d.address.split(".")[-1]).replace("-", "_") or lf
    users = ctx.users(d.address) if d.address in ctx.fm.nodes else []
    if _MODE.search(lf):
        b, a = text(d.before).lower(), text(d.after).lower()
        if re.search(r"pay_?per_?request|on_?demand|unlimited|serverless", b) and re.search(r"provision|fixed", a):
            return Need(LIKELY, CAPACITY, f"{d.address} {lf} changed {_v(d.before)} -> {_v(d.after)}: it now has a "
                                          f"fixed provisioned capacity, so requests past it are throttled",
                        needed=d.before, used_by=users)
        return None
    b, a = num(d.before), num(d.after)
    if _RES.search(lf) and not _TIME.search(lf):
        if b is not None and a is not None:
            return (Need(ALLOWS, HARMLESS, f"{d.address} {lf} raised {_v(d.before)} -> {_v(d.after)}") if a >= b else
                    Need(POSSIBLE, LIMIT, f"{d.address} {lf} lowered {_v(d.before)} -> {_v(d.after)}",
                         needed=d.before, used_by=users))
        return None
    kind = TIMEOUT if _TIME.search(lf) else CAPACITY if _CAP.search(lf) else None
    if kind is None and not re.search(r"\b(max|limit|records|items)\b", lf.replace("_", " ")):
        return None
    kind = kind or LIMIT
    if a is None:
        if d.before is None and kind == CAPACITY and d.after is not None:
            return Need(POSSIBLE, kind, f"{d.address} {lf} set to {_v(d.after)}", needed=None, used_by=users)
        return None
    unlimited_before = b is None and d.before is None or (b is not None and b < 0)
    if b is not None and a >= b and not (b < 0 <= a):
        return Need(ALLOWS, HARMLESS, f"{d.address} {lf} raised {_v(d.before)} -> {_v(d.after)}")
    word = {TIMEOUT: "time limit", CAPACITY: "capacity", LIMIT: "limit"}[kind]
    tiny = a <= 1 and kind != TIMEOUT
    cut = (b is not None and b > 0 and a / b <= 0.25)
    if unlimited_before and a >= 0:
        lvl = LIKELY if a <= 2 else POSSIBLE
        why = f"{d.address} {lf} was unlimited ({_v(d.before)}) and is now capped at {_v(d.after)}"
    elif tiny or cut:
        lvl = LIKELY
        why = (f"{d.address} {lf} cut from {_v(d.before)} to {_v(d.after)}"
               f"{' (a tenth or less)' if b and a / b <= 0.1 else ''}: ordinary load won't fit in that {word}")
    else:
        lvl = POSSIBLE
        why = f"{d.address} {lf} lowered {_v(d.before)} -> {_v(d.after)}"
    if kind == TIMEOUT:
        why += ", so work that takes longer is cut off (timed out)"
    elif kind == CAPACITY:
        why += ", so work beyond it is throttled"
    else:
        why += ", so requests over the new limit fail"
    vis = _visibility_vs_consumer(d, ctx, a)
    if vis:
        return vis
    return Need(lvl, kind, why, needed=d.before, used_by=users)


def _visibility_vs_consumer(d, ctx, after: float) -> Need | None:
    """A queue's visibility timeout shorter than its consumer's time limit hands the
    same message to a second consumer while the first is still on it."""
    if not re.search(r"visibility", d.setting, re.IGNORECASE):
        return None
    for c in ctx.fm.consumers(d.address):
        t = re.search(r"\b[Tt]imeout\s*[:=]\s*(?:Duration\.seconds\()?(\d+)", (ctx.fm.decls.get(c) or {}).get("text", ""))
        if t and float(t.group(1)) > after:
            return Need(BLOCKS, TIMEOUT, f"{d.address} visibility timeout is now {_v(d.after)}s, shorter than its "
                                         f"consumer {c}'s time limit ({t.group(1)}s), so messages are handed out again "
                                         f"while still being worked on", needed=d.before, used_by=[c])
    return None


_HARMLESS = re.compile(r"^tags?$|tags_all|^labels?$|description|retention|log_?level|^comment$|display_?name|"
                       r"^alias$|xray|tracing|insights", re.IGNORECASE)


def _harmless(d, ctx) -> Need | None:
    lf = leaf(d.setting)
    if _HARMLESS.search(lf) or _HARMLESS.search(d.setting.split(".")[0]) or (
            lf in ("value", "default") and _HARMLESS.search(snake(d.address.split(".")[-1]))):
        return Need(ALLOWS, HARMLESS, f"{d.address} {lf} changed; it doesn't change what the request path gets")
    if d.before is None and d.after is not None and re.search(r"environment|env|variables", d.setting, re.IGNORECASE):
        name = leaf(d.setting).upper()
        code = "\n".join(ctx.code_for(u) for u in ctx.users(d.address)) if d.address in ctx.fm.nodes else ctx.all_code()
        if name and not re.search(re.escape(name), code, re.IGNORECASE):
            return Need(ALLOWS, HARMLESS, f"{d.setting} was added to {d.address}; its code doesn't read it")
    return None


def _v(v, n: int = 70) -> str:
    s = "unset" if v is None else " ".join(text(v).split())
    return s if len(s) <= n else s[: n - 1] + "…"

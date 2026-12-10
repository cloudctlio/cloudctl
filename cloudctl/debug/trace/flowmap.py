"""The app's flow map: which hops work passes through, and which settings can
change how each hop behaves.

Built from the IaC source alone (any tool the Setting Provenance Graph reads:
Terraform, OpenTofu, CloudFormation, SAM, CDK, CDKTF, Pulumi, Bicep, ARM,
Deployment Manager, Kubernetes-style YAML) or, with no IaC, from the live
resources diff-first discovers. No state file, tracing or flow logs needed.

A hop's ROLE comes from words in its resource type, the same words for every
cloud. The roles say what part a resource plays in moving work; they say
nothing about how it fails."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

ENTRY, CONNECTOR, COMPUTE, QUEUE, STORE, ACCESS, NETWORK, PARAM, OBSERVER, CONFIG = (
    "entry", "connector", "compute", "queue", "store", "access", "network", "param", "observer", "config")

# First match wins. Words cover AWS, Azure and Google Cloud type names in the
# spellings of each IaC tool (aws_lambda_function, AWS::Lambda::Function,
# aws:lambda/function:Function, Microsoft.Web/sites, google_cloudfunctions_function).
_ROLES: list[tuple[str, re.Pattern]] = [
    (OBSERVER, re.compile(r"alarm|metric_?alert|dashboard|log_?group|logs?_?(stream|subscription|metric)|"
                          r"monitor|insights|diagnostic|alert_?policy|log_?sink|notification_?channel", re.I)),
    (CONFIG, re.compile(r"task_?definition|taskdefinition|launch_?template|table_?item|_stage$|::stage$|"
                        r"deployment_?config|version$|alias$|layer", re.I)),
    (PARAM, re.compile(r"^(var|local|param|context|config|globals)\.|ssm_?parameter|parameter$|::ssm::parameter|"
                       r"secret|key_?vault_?secret|secret_?manager|app_?configuration|config_?map", re.I)),
    (ACCESS, re.compile(r"iam|polic|role|permission|grant|rbac|access_?(key|point)|identity|principal|"
                        r"service_?account|authori[sz]|public_?access", re.I)),
    (CONNECTOR, re.compile(r"event_?source_?mapping|eventsourcemapping|event_?target|events?_?rule|::rule$|"
                           r"eventbridge|subscription|bucket_?notification|notification$|integration|"
                           r"apigatewayv2_?route|apigatewayv2::route|api_?gateway.*route|trigger|pipe$|::pipe$|event_?grid|"
                           r"pubsub_?subscription|eventarc|scheduler|schedule", re.I)),
    (NETWORK, re.compile(r"security_?group|securitygroup|ingress|egress|subnet|vpc|route_?table|"
                         r"internet_?gateway|nat|network|firewall|nacl|network_?acl|endpoint|peering|^aws_route$|_route$|::route$|"
                         r"private_?link|dns|load_?balancer_?(rule|listener)?_?rule", re.I)),
    (ENTRY, re.compile(r"api_?gateway|apigateway|_api$|::api$|rest_?api|http_?api|load_?balancer|_lb$|"
                       r"listener|cloudfront|front_?door|application_?gateway|function_?url|ingress_?controller|"
                       r"api_?management|endpoints?_?service", re.I)),
    (QUEUE, re.compile(r"queue|topic|sns|sqs|event_?bus|eventbus|kinesis|stream|event_?hub|service_?bus|"
                       r"pubsub_?topic|kafka|msk", re.I)),
    (COMPUTE, re.compile(r"lambda_?function|::function$|function$|function_?app|cloud_?functions?|"
                         r"cloud_?run|ecs_?service|::ecs::service|ecs_?task_?definition|task_?definition|"
                         r"container_?app|container_?group|app_?service|web_?app|linux_?web|"
                         r"state_?machine|statemachine|sfn|step_?function|logic_?app|workflow|"
                         r"instance$|virtual_?machine|compute_?instance|deployment$|stateful_?set|job$|"
                         r"batch|glue_?job|ec2", re.I)),
    (STORE, re.compile(r"table|bucket|dynamodb|s3|storage|database|db_?instance|rds|cosmos|sql|redis|"
                       r"cache|bigtable|spanner|firestore|blob|container$|filesystem|efs", re.I)),
]

# A compute's access to a queue says whether it consumes or produces.
_CONSUME = re.compile(r"receive|delete_?message|deletemessage|consume|subscriber|poll|dequeue|receiver|"
                      r"changemessagevisibility|getrecords|listen", re.I)
_PRODUCE = re.compile(r"send_?message|sendmessage|publish|put_?events|putevents|putrecord|producer|"
                      r"sender|enqueue", re.I)
# A queue pointing at another queue for failed work (dead-letter / on-failure).
_REDRIVE = re.compile(r"redrive|dead_?letter|deadletter|on_?failure|failure_?destination|maxreceivecount|"
                      r"max_?receive_?count", re.I)


def norm_type(rtype: str) -> str:
    """One spelling for every tool's type name: AWS::EC2::Route, ec2.CfnRoute,
    aws.ec2.Route and aws_route all become snake words (aws_ec2_route, ec2_route)."""
    t = re.sub(r"(?:(?<=[.:/])|^)Cfn(?=[A-Z])", "", rtype or "")
    t = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", t)
    return re.sub(r"[^a-z0-9]+", "_", t.lower()).strip("_")


def role_of(rtype: str, address: str = "") -> str:
    text = rtype or address
    if address.startswith(("var.", "local.", "param.", "context.", "config.", "globals.")):
        return PARAM
    if address.startswith("data.") and "polic" not in text:
        return CONFIG
    for t in dict.fromkeys([norm_type(text), text]):
        for role, rx in _ROLES:
            if rx.search(t or ""):
                return role
    return CONFIG


@dataclass
class FlowMap:
    nodes: dict[str, str] = field(default_factory=dict)          # address -> role
    rtypes: dict[str, str] = field(default_factory=dict)
    refs: dict[str, set[str]] = field(default_factory=dict)      # undirected reference graph
    flow: dict[str, set[str]] = field(default_factory=dict)      # directed: work moves a -> b
    flow_rev: dict[str, set[str]] = field(default_factory=dict)
    redrive: dict[str, set[str]] = field(default_factory=dict)   # queue -> its dead-letter queue
    texts: dict[str, str] = field(default_factory=dict)          # declaration text (source maps only)
    origin: str = ""                                             # source | live | merged
    notes: list[str] = field(default_factory=list)
    decls: dict[str, dict] = field(default_factory=dict)         # address -> {file, start, end, tool, ...}
    files: dict[str, str] = field(default_factory=dict)          # IaC source files (rel path -> text)
    root: str = ""
    tools: list[str] = field(default_factory=list)
    aliases: dict[str, set[str]] = field(default_factory=dict)   # address -> names code/templates use for it

    # building -----------------------------------------------------------------
    def add_flow(self, a: str, b: str) -> None:
        if a and b and a != b:
            self.flow.setdefault(a, set()).add(b)
            self.flow_rev.setdefault(b, set()).add(a)

    # queries --------------------------------------------------------------------
    def role(self, a: str) -> str:
        return self.nodes.get(a, CONFIG)

    def upstream(self, a: str) -> set[str]:
        return set(self.flow_rev.get(a, set()))

    def downstream(self, a: str) -> set[str]:
        return set(self.flow.get(a, set()))

    def hops(self) -> list[str]:
        """Nodes work passes through, in flow order (entry points first)."""
        moving = {n for n, r in self.nodes.items() if r in (ENTRY, CONNECTOR, COMPUTE, QUEUE, STORE)
                  and (self.upstream(n) or self.downstream(n) or n in self.redrive
                       or any(n in v for v in self.redrive.values()))}
        order, seen = [], set()
        indeg = {n: len(self.upstream(n) & moving) for n in moving}
        ready = sorted(n for n in moving if indeg[n] == 0)
        while ready:
            n = ready.pop(0)
            if n in seen:
                continue
            seen.add(n)
            order.append(n)
            for d in sorted(self.downstream(n) & moving):
                indeg[d] -= 1
                if indeg[d] <= 0:
                    ready.append(d)
        order += sorted(moving - seen)       # cycles: append the rest
        return order

    def ancestors(self, a: str, limit: int = 8) -> set[str]:
        out, stack = set(), [(u, 1) for u in self.upstream(a)]
        while stack:
            n, d = stack.pop()
            if n in out or d > limit:
                continue
            out.add(n)
            stack.extend((u, d + 1) for u in self.upstream(n))
        return out

    def consumers(self, q: str) -> set[str]:
        """Computes that take work from q, directly or through a connector."""
        out = set()
        for d in self.downstream(q):
            if self.role(d) == COMPUTE:
                out.add(d)
            elif self.role(d) == CONNECTOR:
                out |= {x for x in self.downstream(d) if self.role(x) == COMPUTE}
        return out

    def affected_hops(self, a: str) -> set[str]:
        """Hops whose behaviour a change on ``a`` can alter."""
        r = self.role(a)
        if r == OBSERVER:
            return set()
        if r == COMPUTE:
            return {a} | self._compute_family(a)
        if r == CONNECTOR:
            out, stack = {a}, list(self.downstream(a))
            while stack:
                d = stack.pop()
                if d in out:
                    continue
                if self.role(d) in (COMPUTE, QUEUE):
                    out.add(d)
                elif self.role(d) == CONNECTOR:
                    out.add(d)
                    stack.extend(self.downstream(d))
            return out
        if r in (QUEUE, ENTRY):
            return {a} | self.consumers(a) | {d for d in self.downstream(a) if self.role(d) == COMPUTE}
        if r == STORE:
            return {a} | {u for u in self.refs.get(a, set()) if self.role(u) == COMPUTE}
        # access / network / param / config: the nearest computes reachable
        # through configuration-only nodes (policy -> role -> function,
        # rule -> security group -> service). Only the nearest ones: a shared
        # assume-role document must not make one role's policy reach every role.
        found: dict[str, int] = {}
        seen, frontier = {a}, [(a, 0)]
        while frontier:
            n, d = frontier.pop(0)
            for m in sorted(self.refs.get(n, set())):
                if m in seen:
                    continue
                seen.add(m)
                rm = self.role(m)
                if rm in (COMPUTE, CONNECTOR, ENTRY):
                    found.setdefault(m, d + 1)
                elif rm in (ACCESS, NETWORK, CONFIG) and d < (0 if _is_input(a) else 3):
                    frontier.append((m, d + 1))
        if not found:
            return set()
        best = min(found.values())
        out = {m for m, d in found.items() if d == best}
        for m in list(out):
            out |= self._compute_family(m)
        return out

    def _compute_family(self, a: str) -> set[str]:
        """A task definition and its service are one hop for health purposes."""
        return {m for m in self.refs.get(a, set()) if self.role(m) == COMPUTE}

    def to_edges(self) -> list[list[str]]:
        return sorted([a, b] for a, bs in self.flow.items() for b in bs)


def _direct_flow(fm: FlowMap) -> None:
    """Directed flow edges from roles and reference text."""
    for a, r in fm.nodes.items():
        nbrs = fm.refs.get(a, set())
        text = fm.texts.get(a, "")
        if r == CONNECTOR:
            srcs = {n for n in nbrs if fm.role(n) in (QUEUE, ENTRY, STORE)}
            dsts = {n for n in nbrs if fm.role(n) == COMPUTE}
            # a rule/target that names a queue as its target sends work into it
            if not dsts:
                dsts = {n for n in nbrs if fm.role(n) == QUEUE and n not in srcs}
            # a rule feeding a target: rule -> target when the target names the rule
            for n in nbrs:
                if fm.role(n) == CONNECTOR and dsts and not {x for x in fm.refs.get(n, set()) if fm.role(x) == COMPUTE}:
                    fm.add_flow(n, a)
            for s in srcs:
                fm.add_flow(s, a)
            for d in dsts:
                fm.add_flow(a, d)
        elif r == ENTRY:
            for n in nbrs:
                if fm.role(n) in (COMPUTE, QUEUE):
                    fm.add_flow(a, n)
        elif r == COMPUTE:
            access = " ".join(fm.texts.get(p, "") for p in _policies_of(fm, a))
            cfg = {n for n in nbrs if fm.role(n) == CONFIG}
            nbrs = set(nbrs) | {m for c in cfg for m in fm.refs.get(c, set())} - {a}
            for n in nbrs:
                rn = fm.role(n)
                if rn == QUEUE:
                    near = next((t for t in (_near(access, x) for x in _names(fm, n)) if t), "")
                    cons = bool(_CONSUME.search(near)) if near else False
                    prod = bool(_PRODUCE.search(near)) if near else False
                    if not cons and not prod:
                        prod = True            # writing is the common case when access says nothing
                    if cons and not any(fm.role(c) == CONNECTOR and a in fm.downstream(c) | fm.refs.get(c, set())
                                        for c in fm.refs.get(n, set())):
                        fm.add_flow(n, a)
                    if prod:
                        fm.add_flow(a, n)
                elif rn == STORE:
                    fm.add_flow(a, n)
                elif rn == COMPUTE and fm.rtypes.get(a, "") and re.search(r"state_?machine|workflow|logic_?app|sfn",
                                                                          fm.rtypes.get(a, ""), re.I):
                    fm.add_flow(a, n)          # an orchestrator calls the functions it names
        elif r == QUEUE:
            for n in nbrs:
                if fm.role(n) == QUEUE and _REDRIVE.search(text) and any(x in text for x in _names(fm, n) if x != a):
                    fm.redrive.setdefault(a, set()).add(n)


def _names(fm: FlowMap, a: str) -> list[str]:
    return sorted(fm.aliases.get(a) or {a, _short(a)}, key=len, reverse=True)


def _is_input(a: str) -> bool:
    return a.startswith(("var.", "local.", "param.", "context.", "config.", "globals."))


def _short(a: str) -> str:
    return re.split(r"[./:]", a)[-1].strip("[]'\"")


def _near(text: str, name: str, span: int = 400) -> str:
    """The access text around mentions of ``name`` (the statement that names it)."""
    out = []
    for m in re.finditer(re.escape(name), text or ""):
        out.append(text[max(0, m.start() - span):m.end() + 60])
    return " ".join(out)


def _policies_of(fm: FlowMap, a: str) -> set[str]:
    out, frontier, seen = set(), [a], {a}
    for _ in range(3):
        nxt = []
        for n in frontier:
            for m in fm.refs.get(n, set()):
                if m not in seen and fm.role(m) in (ACCESS, COMPUTE, CONFIG) and m != a:
                    seen.add(m)
                    if fm.role(m) == ACCESS:
                        out.add(m)
                    nxt.append(m)
        frontier = nxt
    return out


def from_source(iac_root: str | Path) -> FlowMap:
    """Flow map from the IaC source tree, any supported tool."""
    from cloudctl.debug.spg import adapters as ad  # noqa: PLC0415
    from cloudctl.debug.spg import refgraph  # noqa: PLC0415
    from cloudctl.debug.spg.source_diff import read_tree  # noqa: PLC0415
    root = Path(iac_root)
    fm = FlowMap(origin="source")
    adapters = ad.detect(root)
    if not adapters:
        fm.notes.append("no IaC tool recognised under the IaC root")
        return fm
    files = read_tree(root, adapters)
    decls = refgraph.declarations(adapters, files)
    graph = refgraph.edges(decls)
    for a, d in decls.items():
        fm.nodes[a] = role_of(d.get("rtype", ""), a)
        fm.rtypes[a] = d.get("rtype", "")
        fm.texts[a] = d.get("text", "")
    fm.refs = {a: set(graph.get(a, set())) for a in decls}
    _extend_blocks(decls, files)
    for a, d in decls.items():
        fm.texts[a] = d.get("text", "")
    _alias_refs(fm, decls, files)
    fm.decls, fm.files, fm.root = decls, files, str(root)
    fm.tools = sorted({a.tool for a in adapters})
    _direct_flow(fm)
    fm.notes.append(f"flow map from {', '.join(sorted({a.tool for a in adapters}))} source: "
                    f"{len(fm.nodes)} declarations, {sum(len(v) for v in fm.flow.values())} flow edges")
    return fm


def from_topology(topo) -> FlowMap:
    """Flow map from diff-first's live topology (no IaC needed)."""
    fm = FlowMap(origin="live")
    for k, r in topo.resources.items():
        fm.nodes[k] = role_of(r.type, k)
        fm.rtypes[k] = r.type
    for a, bs in topo.flow.items():
        for b in bs:
            fm.add_flow(a, b)
    for a, bs in list(topo.refs.items()) + list(topo.flow.items()):
        for b in bs:
            fm.refs.setdefault(a, set()).add(b)
            fm.refs.setdefault(b, set()).add(a)
    for a, bs in topo.redrive.items():
        fm.redrive[a] = set(bs)
    fm.notes.append(f"flow map from live resources: {len(fm.nodes)} resources")
    return fm


# -- references the generic reference graph can't see ----------------------------

def _extend_blocks(decls: dict, files: dict[str, str]) -> None:
    """Some adapters report only a declaration's first line (CloudFormation's
    logical id). Widen those to the whole block: by indentation in YAML, by
    brackets in JSON."""
    from cloudctl.debug.spg.adapters.base import block_end  # noqa: PLC0415
    for d in decls.values():
        if d.get("kind") == "param" or int(d.get("end") or 0) > int(d.get("start") or 0):
            continue
        lines = files.get(d["file"], "").split("\n")
        i = int(d["start"]) - 1
        if i < 0 or i >= len(lines):
            continue
        head = lines[i]
        if "{" in head and d["file"].endswith(".json"):
            j = block_end(lines, i)
        else:
            ind = len(head) - len(head.lstrip())
            j = i
            for k in range(i + 1, len(lines)):
                ln = lines[k]
                if ln.strip() and (len(ln) - len(ln.lstrip())) <= ind:
                    break
                j = k
            while j > i and not lines[j].strip():
                j -= 1
        d["end"] = j + 1
        d["text"] = "\n".join(lines[i:j + 1])


_ASSIGN = re.compile(r"^\s*(?:const\s+|let\s+|var\s+|self\.)?([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*")


def _alias_refs(fm: FlowMap, decls: dict, files: dict[str, str]) -> None:
    """Names a declaration goes by in code (the variable a CDK/Pulumi/CDKTF
    construct is assigned to) and in templates (a CloudFormation logical id
    used in Ref/GetAtt/Sub), and the references made with them, including
    statements outside any declaration (grants, add_event_source, targets)."""
    for a, d in decls.items():
        names = {a, _short(a)}
        first = (d.get("text") or "").split("\n", 1)[0]
        m = _ASSIGN.match(first)
        if m and (a in first or _short(a) in first) and m.group(1) not in ("self", "this"):
            names.add(m.group(1))
        fm.aliases[a] = {x for x in names if len(x) > 2}
    pats: dict[str, re.Pattern] = {}
    for a, names in fm.aliases.items():
        alts = "|".join(re.escape(x) for x in sorted(names, key=len, reverse=True))
        pats[a] = re.compile(
            rf"(?<![\w.\-]){'(?:' + alts + ')'}(?=\s*[.\[,)\]}}]|\s*$)"           # code: queue.arn, f(queue)
            rf"|(?:Ref|GetAtt|Fn::GetAtt|Fn::Sub|Sub)[\"':\s\[!]*(?:{alts})\b"          # templates
            rf"|\$\{{(?:{alts})[.}}]", re.M)

    def link(x: str, y: str) -> None:
        if x != y and x in fm.nodes and y in fm.nodes:
            fm.refs.setdefault(x, set()).add(y)
            fm.refs.setdefault(y, set()).add(x)

    for a, d in decls.items():
        body = (d.get("text") or "")
        first, _, rest = body.partition("\n")
        own = fm.aliases.get(a, set())
        scan = (re.sub(r"^\s*\w+\s*=", "", first) + "\n" + rest)
        for b, rx in pats.items():
            if b == a or b.startswith(("var.", "local.", "param.", "context.", "config.")):
                continue
            if fm.aliases.get(b, set()) & own:
                continue
            if rx.search(scan):
                link(a, b)
    # statements outside every declaration: queue.grant_consume_messages(role), fn.add_event_source(...)
    covered: dict[str, set[int]] = {}
    for d in decls.values():
        covered.setdefault(d["file"], set()).update(range(int(d["start"]), int(d["end"]) + 1))
    for rel, text in files.items():
        cov = covered.get(rel, set())
        if not cov:
            continue
        for n, ln in enumerate(text.split("\n"), 1):
            if n in cov or not ln.strip() or ln.strip().startswith(("#", "//")):
                continue
            hit = [b for b, rx in pats.items() if rx.search(ln) and not b.startswith(("var.", "local.", "param.", "context.", "config."))]
            if len(hit) < 2:
                continue
            for x in hit:
                fm.texts[x] = fm.texts.get(x, "") + "\n" + ln
                for y in hit:
                    link(x, y)

"""When no recorded change explains a broken hop, check the hop's own
standing configuration.

This is what keeps the engine working with no change history at all (audit
log off, retention passed, a hand change in an account cctl can't read). For
each broken hop it asks the same questions as the proof step, of the
configuration as it is: live settings when they could be read, otherwise the
IaC declaration. A setting that fails the check is reported as the cause; the
result says that no change record ties it to a time, and the confidence is
capped below HIGH."""

from __future__ import annotations

import re

from cloudctl.debug.trace.flowmap import CONFIG, NETWORK, FlowMap, _policies_of
from cloudctl.debug.trace.model import (
    ACCESS_DENIED,
    LIMIT_TIMEOUT,
    STALLED,
    Candidate,
    ChangeRecord,
    HopState,
)
from cloudctl.debug.trace.model import NETWORK as NET_SIGNAL

_RES_KEY = re.compile(r"""["']?(?:Resource|resources?)["']?\s*[:=]\s*""", re.I)
_STR = re.compile(r"""f?(["'])(.*?)(?<!\\)\1""")
_TIMEOUT = re.compile(r"""["']?timeout\w*["']?\s*[:=]\s*(?:[\w.]*Duration\.(?:seconds|minutes)\()?\s*(\d+(?:\.\d+)?)""", re.I)
_PORT = re.compile(r"""["']?(from_?port|to_?port|port_?range|destination_?port_?range)["']?\s*[:=]\s*["']?(\d+)""", re.I)


def _family(fm: FlowMap, hop: str, roles: tuple, depth: int = 3) -> list[str]:
    out, seen, frontier = [], {hop}, [hop]
    for _ in range(depth):
        nxt = []
        for n in frontier:
            for m in sorted(fm.refs.get(n, set())):
                if m in seen or fm.nodes.get(m) not in roles + (CONFIG,):
                    continue
                seen.add(m)
                nxt.append(m)
                if fm.nodes.get(m) in roles:
                    out.append(m)
        frontier = nxt
    return out


def _wild(s: str) -> str:
    """A declared resource string as a match pattern: interpolations become *."""
    s = re.sub(r"\$?\{[^}]*\}", "*", s)
    return s or "*"


def _statement(text: str, pos: int) -> str:
    """The policy statement that holds text[pos]: the innermost bracketed
    block (Terraform/JSON/Python) that also names a resource, otherwise the
    YAML list item the line sits in."""
    opens, closes = "({[", ")}]"
    stack, spans = [], []
    for i, ch in enumerate(text):
        if ch in opens:
            stack.append(i)
        elif ch in closes and stack:
            j = stack.pop()
            if j <= pos < i:
                spans.append((j, i + 1))
    for j, i in sorted(spans, key=lambda x: x[1] - x[0]):
        block = text[j:i]
        if _RES_KEY.search(block) and not re.search(r"\bStatement\b", block[1:], re.I):
            return block
    # YAML: from the "- " item that holds the line to the next item at that indent
    lines = text[:pos].split("\n")
    cur_ind = len(lines[-1]) - len(lines[-1].lstrip())
    start = None
    for k in range(len(lines) - 1, -1, -1):
        ln = lines[k]
        ind = len(ln) - len(ln.lstrip())
        if ln.lstrip().startswith("- ") and ind <= cur_ind:
            start, item_ind = k, ind
            break
    if start is None:
        return ""
    rest = text[pos:].split("\n")
    body = lines[start:] + rest[:1]
    for ln in rest[1:]:
        ind = len(ln) - len(ln.lstrip())
        if ln.strip() and ind <= item_ind:
            break
        body.append(ln)
    return "\n".join(body)


def _resource_values(stmt: str) -> list[str | None]:
    """Declared resources of one statement; None marks a bare reference
    (a variable or an ARN attribute) whose value can't be read from the IaC."""
    out: list[str | None] = []
    for k in _RES_KEY.finditer(stmt):
        tail = stmt[k.end():]
        if tail.lstrip().startswith("["):
            depth, end = 0, 0
            for i, ch in enumerate(tail):
                depth += ch == "["
                depth -= ch == "]"
                if depth == 0 and ch == "]":
                    end = i
                    break
            items = re.split(r",(?![^\[(]*[\])])", tail.lstrip()[1:end - (len(tail) - len(tail.lstrip()))])
        else:
            items = [tail.split("\n", 1)[0]]
        for it in items:
            it = it.strip().rstrip(",").strip()
            if not it:
                continue
            strs = [x[1] for x in _STR.findall(it)]
            sub = re.match(r"""!Sub\s+(?!["'])(\S+)""", it)
            if sub:
                strs = [sub.group(1)]
            lit = [x for x in strs if re.sub(r"\$?\{[^}]*\}", "", x).strip("/:*")]
            if lit:
                for x in lit:
                    if not re.match(r"arn:|\*|\$?\{", x):
                        x = ("*" if x.startswith("/") else "*/") + x      # a path given to a helper (arn_for_objects)
                    out.append(x)
            elif re.fullmatch(r"""["']\*["']\}?""", it):
                out.append("*")
            else:
                out.append(None)
    return out


def declared_grants(fm: FlowMap, hop: str, action: str) -> list[tuple[str, list[str | None]]]:
    """[(policy address, [declared resources])] for the statements that name
    the action. A resource is None when the IaC only refers to it by name."""
    out = []
    svc, _, verb = action.partition(":")
    act_rx = re.compile(rf"{re.escape(svc)}:(?:{re.escape(verb)}|\*|{re.escape(verb[:3])}\*)(?![\w])", re.I)
    for p in sorted(_policies_of(fm, hop)):
        text = fm.texts.get(p, "")
        for m in act_rx.finditer(text):
            stmt = _statement(text, m.start())
            if re.search(r"""Effect["']?\s*[:=]\s*["']?Deny|effect=iam\.Effect\.DENY""", stmt, re.I):
                continue
            res = _resource_values(stmt)
            if res:
                out.append((p, res))
    return out


def declared_egress(fm: FlowMap, hop: str) -> tuple[str, list[dict]]:
    for n in _family(fm, hop, (NETWORK,)):
        text = fm.texts.get(n, "")
        if not re.search(r"egress|outbound", (fm.rtypes.get(n, "") + " " + text), re.I):
            continue
        ports = [(k.lower().replace("_", ""), int(v)) for k, v in _PORT.findall(text)]
        froms = [v for k, v in ports if k.startswith("from") or k.startswith("port") or k.startswith("dest")]
        tos = [v for k, v in ports if k.startswith("to")] or froms
        if froms:
            return n, [{"protocol": "tcp", "from_port": f, "to_port": t, "cidr": "0.0.0.0/0"} for f, t in zip(froms, tos)]
    return "", []


def declared_inputs(fm: FlowMap, c: Candidate, hop: str, st: HopState) -> tuple[dict, list]:
    """What the IaC declares for the check a candidate needs: (config, policy docs)."""
    if c.kind == "permission":
        den = next((s for s in st.signals if s.kind == ACCESS_DENIED and s.action and s.target), None)
        if den:
            grants = declared_grants(fm, hop, den.action)
            known = [[_wild(r) for r in res if r is not None] for _p, res in grants]
            unknown = any(r is None for _p, res in grants for r in res)
            docs = [{"Statement": [{"Effect": "Allow", "Action": [den.action], "Resource": k}]} for k in known if k]
            if docs or (grants and not unknown):
                if unknown:
                    # some resources are only named by reference: a refusal can't be proved from the IaC
                    docs.append({"Statement": [{"Effect": "Allow", "Action": [den.action], "Resource": ["*"],
                                                "Condition": {"cctl:unknown": {"reference": "not readable"}}}]})
                return {}, docs
    if c.kind == "network":
        _n, rules = declared_egress(fm, hop)
        if rules:
            return {"egress": rules}, []
    if c.kind == "timeout":
        for n in [c.node, hop]:
            m = _TIMEOUT.search(fm.texts.get(n, ""))
            if m:
                return {"timeout": m.group(1)}, []
    return {}, []


def standing_suspects(fm: FlowMap, states: dict[str, HopState], broken: list[str], source) -> list[Candidate]:
    out: list[Candidate] = []

    def add(node, kind, setting, after, basis, hop, policies=None):
        ch = ChangeRecord(resource=node, setting=setting, after=after, source=basis, route="unknown")
        c = Candidate(id=f"s{len(out) + 1}", node=node, changes=[ch], kind=kind, direction="standing",
                      hops=[hop], status="survives", explains=[hop],
                      reason=f"the {kind} setting as it stands fails the check for {hop}")
        c.score = 3 if states[hop].classes & {ACCESS_DENIED, LIMIT_TIMEOUT, NET_SIGNAL} else 1
        if policies is not None:
            c.proof = {"policies": policies}
        out.append(c)

    for hop in broken:
        st = states[hop]
        cls = st.classes
        den = next((s for s in st.signals if s.kind == ACCESS_DENIED and s.action and s.target), None)
        if den:
            live = _safe(lambda h=hop: source.policies(h), [])
            grants = declared_grants(fm, hop, den.action)
            if live:
                # the policy whose IaC names the refused action is the one to fix
                pols = sorted(_policies_of(fm, hop))
                node = grants[0][0] if grants else (pols[0] if pols else hop)
                add(node, "permission", "policy", live[0], "config", hop, live)
            else:
                for p, res in grants:
                    if any(r is None for r in res) and not any(r for r in res):
                        continue      # only references: the IaC alone can't show what it grants
                    known = [_wild(r) for r in res if r is not None]
                    doc = {"Statement": [{"Effect": "Allow", "Action": [den.action], "Resource": known}]}
                    if any(r is None for r in res):
                        doc["Statement"].append({"Effect": "Allow", "Action": [den.action], "Resource": ["*"],
                                                 "Condition": {"cctl:unknown": {"reference": "not readable"}}})
                    raw = {"Statement": [{"Effect": "Allow", "Action": [den.action], "Resource": known}]}
                    add(p, "permission", "Resource", raw, "iac", hop, [doc])
                    out[-1].proof["raw"] = raw
        if LIMIT_TIMEOUT in cls:
            cfg = _safe(lambda h=hop: source.config(h), {})
            t = cfg.get("timeout") or cfg.get("timeout_s")
            basis = "config"
            if t is None:
                for n in [hop] + _family(fm, hop, (CONFIG,), 1):
                    m = _TIMEOUT.search(fm.texts.get(n, ""))
                    if m:
                        t, basis = m.group(1), "iac"
                        break
            if t is not None:
                add(hop, "timeout", "timeout", t, basis, hop)
        if NET_SIGNAL in cls or (st.status == STALLED and not cls & {ACCESS_DENIED, LIMIT_TIMEOUT}):
            rules, node, basis = [], "", "config"
            for n in _family(fm, hop, (NETWORK,)):
                eg = _safe(lambda n=n: source.config(n), {}).get("egress")
                if eg:
                    rules, node = eg, n
                    break
            if not rules:
                node, rules = declared_egress(fm, hop)
                basis = "iac"
            if rules:
                add(node, "network", "egress", rules, basis, hop)
                out[-1].changes = [ChangeRecord(resource=node, setting=k, after=rules[0].get(k), source=basis, route="unknown")
                                   for k in ("from_port", "to_port")]
                out[-1].proof = {"egress": rules}
    return out


def _safe(fn, default):
    try:
        return fn() or default
    except Exception:  # noqa: BLE001
        return default

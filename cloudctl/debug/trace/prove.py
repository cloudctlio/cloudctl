"""Prove or disprove a surviving cause with cctl's own evaluators.

Nothing here calls a cloud analysis service. Each check reads the live (or
declared) configuration and answers one yes/no question itself:
  * permission  would this principal's policies allow the refused action on
                the refused resource? (Allow/Deny, NotAction, NotResource,
                wildcards; a Condition makes the answer "depends")
  * network     do the security-group / firewall egress rules allow the port
                the hop needs (HTTPS 443 for cloud APIs, or the port the
                target declares)?
  * limit       do the hop's measured run times stop at the new limit?
  * on/off      is the setting that turned something off still off?
A cloud checker (IAM policy simulator, Reachability Analyzer, Network
Watcher, Connectivity Tests) can be passed in as a second opinion; it is never
required."""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
from typing import Any, Callable

from cloudctl.debug.trace.model import (
    ACCESS_DENIED,
    LIMIT_TIMEOUT,
    NO_INPUT,
    NOT_RUNNING,
    THROTTLED,
    Candidate,
    HopState,
)

PROVED, DISPROVED, NOT_CHECKED, DEPENDS = "proved", "disproved", "not_checked", "depends"


# ── permission ────────────────────────────────────────────────────────────────

def _as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _doc(v) -> dict | None:
    if isinstance(v, dict):
        return v
    if isinstance(v, str):
        try:
            d = json.loads(v)
            return d if isinstance(d, dict) else None
        except ValueError:
            from urllib.parse import unquote  # noqa: PLC0415
            try:
                d = json.loads(unquote(v))
                return d if isinstance(d, dict) else None
            except ValueError:
                return None
    return None


def _match(pattern: str, value: str, ci: bool) -> bool:
    p, v = (pattern.lower(), value.lower()) if ci else (pattern, value)
    return fnmatch.fnmatchcase(v, p)


def iam_decision(docs: list, action: str, resource: str) -> tuple[str, str]:
    """('allow' | 'deny' | 'implicit_deny' | 'depends', why). Explicit Deny wins."""
    allow_why, depends_why = "", ""
    for raw in docs:
        d = _doc(raw)
        if not d:
            continue
        for st in _as_list(d.get("Statement")):
            if not isinstance(st, dict):
                continue
            acts, nacts = _as_list(st.get("Action")), _as_list(st.get("NotAction"))
            res, nres = _as_list(st.get("Resource")), _as_list(st.get("NotResource"))
            a_ok = any(_match(a, action, True) for a in acts) if acts else (
                bool(nacts) and not any(_match(a, action, True) for a in nacts))
            r_ok = any(_match(r, resource, False) for r in res) if res else (
                bool(nres) and not any(_match(r, resource, False) for r in nres))
            if not (a_ok and r_ok):
                continue
            sid = st.get("Sid") or "a statement"
            if str(st.get("Effect", "")).lower() == "deny":
                return "deny", f"{sid} explicitly denies {action} on it"
            if st.get("Condition"):
                depends_why = f"{sid} allows it only under a condition"
            else:
                allow_why = f"{sid} allows {action} on it"
    if allow_why:
        return "allow", allow_why
    if depends_why:
        return "depends", depends_why
    return "implicit_deny", f"no statement allows {action} on {resource}"


def _granted(docs: list, action: str) -> list[str]:
    """Resources the policies do allow the action on (for the explanation)."""
    out = []
    for raw in docs:
        d = _doc(raw) or {}
        for st in _as_list(d.get("Statement")):
            if isinstance(st, dict) and str(st.get("Effect", "")).lower() == "allow" and \
                    any(_match(a, action, True) for a in _as_list(st.get("Action"))):
                out += [str(r) for r in _as_list(st.get("Resource"))]
    return out


# ── network ───────────────────────────────────────────────────────────────────

def egress_allows(rules: list[dict], port: int, dest: str = "0.0.0.0/0", proto: str = "tcp") -> tuple[bool, str]:
    """rules: [{protocol, from_port, to_port, cidr}] (AWS, Azure NSG and GCP
    firewall rules normalised to this shape)."""
    if not rules:
        return False, "no egress rule at all"
    try:
        want = ipaddress.ip_network(dest, strict=False)
    except ValueError:
        want = ipaddress.ip_network("0.0.0.0/0")
    if any("access" in r or "action" in r for r in rules):
        return _ordered_allows(rules, port, want, proto)
    for r in rules:
        p = str(r.get("protocol", r.get("ip_protocol", "-1"))).lower()
        if p not in ("-1", "all", "*", proto, "6"):
            continue
        lo = r.get("from_port", r.get("FromPort"))
        hi = r.get("to_port", r.get("ToPort"))
        lo = -1 if lo in (None, "", "*") else int(lo)
        hi = -1 if hi in (None, "", "*") else int(hi)
        if not (lo == -1 or p in ("-1", "all", "*") or lo <= port <= hi):
            continue
        cidr = r.get("cidr", r.get("cidr_ipv4", r.get("CidrIpv4", "0.0.0.0/0"))) or "0.0.0.0/0"
        try:
            net = ipaddress.ip_network(str(cidr), strict=False)
        except ValueError:
            net = None
        if net is None or (net.version == want.version and want.subnet_of(net)):
            return True, f"an egress rule allows {proto}/{port} to {cidr}"
    ports = sorted({f"{r.get('from_port')}-{r.get('to_port')}" if r.get("from_port") != r.get("to_port")
                    else str(r.get("from_port")) for r in rules})
    return False, f"egress allows only port(s) {', '.join(ports)}, not {proto}/{port}"


def _rule_hits(r: dict, port: int, want, proto: str) -> bool:
    p = str(r.get("protocol", "*")).lower()
    if p not in ("-1", "all", "*", "any", proto, "6"):
        return False
    lo, hi = r.get("from_port"), r.get("to_port")
    if lo not in (None, "", "*", -1, "-1"):
        hi = lo if hi in (None, "", "*") else hi
        if not int(lo) <= port <= int(hi):
            return False
    cidr = str(r.get("cidr") or "0.0.0.0/0")
    if cidr.lower() in ("*", "any", "internet"):
        return True
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return True        # a service tag or named range: can't narrow it, so it may match
    return net.version == want.version and want.subnet_of(net)


def _ordered_allows(rules: list[dict], port: int, want, proto: str) -> tuple[bool, str]:
    """Azure NSG and GCP firewall rules: lowest priority number first, the
    first matching rule decides (GCP: deny wins a tie). When no rule matches,
    both clouds allow outbound traffic by default (Azure's
    AllowInternetOutBound, GCP's implied allow egress)."""
    def key(r):
        act = str(r.get("access", r.get("action", "allow"))).lower()
        return (int(r.get("priority", 1000)), 0 if act == "deny" else 1)
    for r in sorted((r for r in rules if str(r.get("direction", "egress")).lower() in
                     ("egress", "outbound", "out")), key=key):
        if _rule_hits(r, port, want, proto):
            act = str(r.get("access", r.get("action", "allow"))).lower()
            name = r.get("name") or f"priority {r.get('priority')}"
            if act == "deny":
                return False, f"rule {name} denies {proto}/{port} outbound before any rule allows it"
            return True, f"rule {name} allows {proto}/{port} outbound"
    return True, f"no rule matches {proto}/{port}, and outbound traffic is allowed by default"


def _rules_from(c: Candidate, config: dict) -> list[dict]:
    if config.get("egress"):
        return list(config["egress"])
    vals: dict[str, Any] = {}
    for ch in c.changes:
        if ch.after is None:
            continue
        leaf = re.split(r"[.\[]", ch.setting)[-1].lower().replace("_", "")
        vals[leaf] = ch.after
    if "fromport" in vals or "toport" in vals:
        return [{"protocol": vals.get("ipprotocol", vals.get("protocol", "tcp")),
                 "from_port": vals.get("fromport", vals.get("toport")),
                 "to_port": vals.get("toport", vals.get("fromport")),
                 "cidr": vals.get("cidripv4", vals.get("cidr", "0.0.0.0/0"))}]
    return []


# ── the checks ────────────────────────────────────────────────────────────────

def prove(c: Candidate, hop: HopState, config: dict | None = None, policies: list | None = None,
          cloud_check: Callable | None = None) -> dict:
    """{'result': proved|disproved|depends|not_checked, 'check': ..., 'why': ...}"""
    config = config or {}
    k = c.kind
    if k == "permission":
        denials = [s for s in hop.signals if s.kind == ACCESS_DENIED and s.action and s.target]
        docs = list(policies or [])
        after_docs = [_doc(ch.after) for ch in c.changes if _doc(ch.after)]
        before_docs = [_doc(ch.before) for ch in c.changes if _doc(ch.before)]
        docs = docs or after_docs
        if not denials:
            return {"result": NOT_CHECKED, "check": "policy evaluation",
                    "why": "the refused action and resource were not in what the hop showed"}
        if not docs:
            return {"result": NOT_CHECKED, "check": "policy evaluation",
                    "why": "the principal's policy documents could not be read"}
        s = denials[0]
        dec, why = iam_decision(docs, s.action, s.target)
        out = {"check": "cctl policy evaluation", "action": s.action, "target": s.target, "decision": dec}
        if dec in ("implicit_deny", "deny"):
            granted = _granted(docs, s.action)
            out["result"] = PROVED
            out["why"] = why + (f"; it allows {s.action} only on {', '.join(granted[:3])}" if granted else "")
            if before_docs:
                bdec, _ = iam_decision(before_docs, s.action, s.target)
                if bdec == "allow":
                    out["why"] += "; the policy before the change allowed it"
        elif dec == "depends":
            out.update(result=DEPENDS, why=why)
        else:
            out.update(result=DISPROVED, why=why + ", so this policy is not what refuses it")
        if cloud_check:
            out["second_opinion"] = _safe(cloud_check, "iam", action=s.action, target=s.target)
        return out
    if k == "network":
        rules = _rules_from(c, config)
        port = int(config.get("needs_port") or 443)
        if not rules:
            return {"result": NOT_CHECKED, "check": "egress rule evaluation",
                    "why": "the security group's rules could not be read"}
        ok, why = egress_allows(rules, port)
        out = {"check": "cctl egress rule evaluation", "port": port,
               "result": DISPROVED if ok else PROVED, "why": why}
        if cloud_check:
            out["second_opinion"] = _safe(cloud_check, "network", port=port)
        return out
    if k == "timeout":
        lim = [s for s in hop.signals if s.kind == LIMIT_TIMEOUT]
        new = _num(c.change.after)
        if new is None:
            new = _num(config.get("timeout") or config.get("timeout_s"))
        if lim and new is not None:
            hits = [s for s in lim if re.search(rf"\b{new:g}(\.0+)?\s*(s|sec|seconds)\b", s.detail)
                    or f"{new:g} s limit" in s.detail]
            if hits:
                return {"result": PROVED, "check": "measured run time against the limit",
                        "why": f"runs stop at exactly the new {new:g} s limit ({hits[0].detail[:120]})"}
            return {"result": PROVED, "check": "measured run time against the limit",
                    "why": f"runs are being stopped at their time limit, now {new:g} s"}
        return {"result": NOT_CHECKED, "check": "measured run time against the limit",
                "why": "no run that hit its time limit was seen"}
    if k in ("capacity", "throttling", "event_routing") or c.direction == "turned_off":
        cls = hop.classes
        if c.direction == "turned_off" and (cls & {NO_INPUT, NOT_RUNNING} or hop.status in ("quiet", "stalled")):
            return {"result": PROVED, "check": "state against what the hop shows",
                    "why": f"{c.change.setting} is {c.change.after} and the hop gets no work through"}
        if c.direction == "lowered" and cls & {THROTTLED, NOT_RUNNING}:
            return {"result": PROVED, "check": "limit against what the hop shows",
                    "why": f"{c.change.setting} was lowered to {c.change.after} and the hop is "
                           f"{'throttled' if THROTTLED in cls else 'short of running copies'}"}
        return {"result": NOT_CHECKED, "check": "limit against what the hop shows",
                "why": "what the hop shows doesn't pin it to this limit"}
    return {"result": NOT_CHECKED, "check": "", "why": f"no built-in check for a {k} setting"}


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _safe(fn: Callable, *a, **kw) -> dict:
    try:
        return fn(*a, **kw) or {}
    except Exception as exc:  # noqa: BLE001
        return {"result": NOT_CHECKED, "why": f"cloud check unavailable: {exc}"}

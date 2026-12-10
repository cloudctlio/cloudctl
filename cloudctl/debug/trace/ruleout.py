"""Rule out changes by footprint, not by timing.

Every change made since the app was healthy is a suspect. A change can only
break the hops it can reach, and only in the ways its kind of setting breaks
things: a narrowed permission shows refusals, a lowered time limit shows runs
cut off at that limit, a closed port shows connections that never complete.
A suspect is dropped when the hops it can reach are healthy, when what they
show is something its kind can't produce, when it made something looser
rather than tighter, or when it happened after the hop was already failing.
Metric lag doesn't matter here: a hop's footprint is read from what it shows
now (state, recent log lines, run records), not from when an aggregate moved."""

from __future__ import annotations

import re
from datetime import datetime, timezone

from cloudctl.debug.spg.predeploy import _lowered, _narrowed, _num, _state
from cloudctl.debug.spg.signatures import setting_kind
from cloudctl.debug.trace.flowmap import FlowMap
from cloudctl.debug.trace.model import (
    ACCESS_DENIED,
    BACKLOG,
    CRASH,
    DEAD_LETTERS,
    INVALID_CONFIG,
    LIMIT_TIMEOUT,
    NETWORK,
    NO_INPUT,
    NOT_FOUND,
    NOT_RUNNING,
    OK,
    OUT_OF_MEMORY,
    SPECIFIC,
    THROTTLED,
    UNKNOWN,
    Candidate,
    ChangeRecord,
    HopState,
)

# What each kind of setting breaks: strong = only this kind (and few others)
# produces it; compatible = it can produce it, but so can much else.
EXPECT: dict[str, tuple[set, set]] = {
    # retries after any failure can push a function into throttling, so
    # throttling alone never rules out a failure-causing change
    "permission": ({ACCESS_DENIED}, {CRASH, DEAD_LETTERS, BACKLOG, NOT_RUNNING, NO_INPUT, THROTTLED}),
    "network": ({NETWORK}, {BACKLOG, NOT_RUNNING, NO_INPUT, CRASH, DEAD_LETTERS, THROTTLED}),
    "timeout": ({LIMIT_TIMEOUT}, {CRASH, DEAD_LETTERS, BACKLOG, THROTTLED}),
    "capacity": ({THROTTLED, OUT_OF_MEMORY, NOT_RUNNING}, {BACKLOG, CRASH, DEAD_LETTERS, NO_INPUT, LIMIT_TIMEOUT}),
    "throttling": ({THROTTLED}, {BACKLOG, CRASH, DEAD_LETTERS, NO_INPUT}),
    "event_routing": ({NO_INPUT}, {BACKLOG, DEAD_LETTERS, CRASH, INVALID_CONFIG}),
    "reference": ({NOT_FOUND}, {ACCESS_DENIED, CRASH, NO_INPUT, DEAD_LETTERS, INVALID_CONFIG, THROTTLED}),
    "other": (set(), {CRASH, BACKLOG, DEAD_LETTERS, NOT_RUNNING, NO_INPUT, INVALID_CONFIG, NOT_FOUND,
                      ACCESS_DENIED, NETWORK, LIMIT_TIMEOUT, THROTTLED, OUT_OF_MEMORY}),
}
# Turning something off stops work instead of erroring it.
_OFF_STRONG = {NO_INPUT, BACKLOG, NOT_RUNNING}

# Calls that use a resource rather than change how it's set up.
_NOT_SETTINGS = re.compile(
    r"^(Start|Send|Invoke|Publish|Run|Execute|Get|List|Describe|Receive|Purge|Tag|Untag|AssumeRole|Decrypt|"
    r"Encrypt|Generate|Lookup|Search|Query|Scan|Batch|Consume|Poll|Retry|Redrive|Test|Simulate|Validate|"
    r"Put(Object|Item|Events|Records?|MetricData|LogEvents)|CreateLogStream|\w*Tagging$|\w*Tags$|"
    r"(Create|Delete|Attach|Detach)NetworkInterface|SubmitTask|Heartbeat|Report)", re.I)
# When an audit record didn't carry the changed values, the call's own name
# still says what kind of setting it touches.
_EVENT_KIND = [
    ("permission", r"polic|role|permission|grant|acl(?!e)|rbac|iam|principal"),
    ("network", r"securitygroup|route|networkacl|firewall|subnet|vpc|nat|endpoint|peering|nsg"),
    ("timeout", r"timeout"),
    ("capacity", r"concurren|scal|desiredcount|capacity|throughput|memory|nodegroup"),
    ("event_routing", r"rule|eventsourcemapping|subscription|notification|trigger|schedule|disable|enable"),
    ("observability", r"alarm|metric|dashboard|log(group)?|trail"),
]
_SKEW_S = 180
_AFTER_OK_S = 60      # a hop that fully stopped but worked this long after a change wasn't stopped by it


def _ts(t):
    if not t:
        return None
    try:
        return datetime.fromisoformat(str(t).replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def _words(s: str) -> list[str]:
    return [w for w in re.split(r"[^a-z0-9]+", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", s or "").lower()) if w]


_NAME_ATTR = re.compile(
    r"""(?im)^\s*["']?(?:\w*name|bucket|queue_?name|topic_?name|table_?name|function_?name|role_?name|"""
    r"""policy_?name|group_?name|rule_?name)["']?\s*[:=]\s*(?:!Sub\s+|Fn::Sub:\s*)?f?["']?([^"'\s,)]+)""")


def declared_names(fm: FlowMap) -> list[tuple[re.Pattern, str]]:
    """Live-name patterns from the names each declaration gives its resource
    (name = "${var.prefix}-worker-sg", Name: !Sub "${Prefix}-worker-sg",
    name=f"{prefix}-worker-sg"): the interpolated parts become wildcards."""
    out = []
    for a, text in fm.texts.items():
        if a.startswith(("var.", "local.", "param.", "context.", "config.", "globals.")):
            continue
        for m in _NAME_ATTR.finditer(text or ""):
            tmpl = m.group(1)
            if "{" not in tmpl and len(tmpl) < 4:
                continue
            parts = re.split(r"\$?\{[^}]*\}", tmpl)
            if sum(len(p) for p in parts) < 3:
                continue
            rx = re.compile("^" + ".+?".join(re.escape(p) for p in parts) + "$")
            out.append((rx, a))
    return out


def bind(resource: str, fm: FlowMap, names: dict[str, str] | None = None, event: str = "",
         patterns: list[tuple[re.Pattern, str]] | None = None) -> str:
    """Flow-map node for a changed resource: exact address, a known live name,
    a name the IaC gives it, else the node whose type fits the call and whose
    name fits the live name."""
    names = names or {}
    if resource in fm.nodes:
        return resource
    ev_words = set(_words(re.sub(r"^(Put|Update|Modify|Create|Delete|Attach|Detach|Set|Add|Remove|Authorize|"
                                 r"Revoke|Replace|Associate|Disassociate|Enable|Disable|Register|Deregister)",
                                 "", event or "")))
    exact = []
    for part in [p.strip() for p in re.split(r",\s*", resource or "") if p.strip()]:
        if part in names:
            exact.append(names[part])
        elif part in fm.nodes:
            exact.append(part)
    if exact:
        # A call that names several resources (UpdateService names the cluster and
        # the service) belongs to the one whose type fits the call.
        def tfit(n: str) -> int:
            rt = (fm.rtypes.get(n, "") + " " + n).lower().replace("_", "").replace(".", "").replace(":", "")
            return sum(1 for w in ev_words if w and w in rt)
        return max(exact, key=tfit)
    # Live names this source already knows for a node. A name that only fits the
    # node's naming pattern but isn't its known live name is another resource
    # (another deployment, an old copy): it isn't this node.
    known: dict[str, set[str]] = {}
    for live, addr in names.items():
        known.setdefault(addr, set()).add(live)

    def other_copy(addr: str, part: str) -> bool:
        ks = known.get(addr)
        return bool(ks) and not any(k == part or k in part or part in k for k in ks)
    ev = set(_words(re.sub(r"^(Put|Update|Modify|Create|Delete|Attach|Detach|Set|Add|Remove|Authorize|Revoke|"
                           r"Replace|Associate|Disassociate|Enable|Disable|Register|Deregister)", "", event or "")))
    ev -= {"20150331v2", "v2", "configuration", "rules"} if ev - {"configuration", "rules"} else set()

    def fit(n: str) -> int:
        rt = (fm.rtypes.get(n, "") + " " + n).lower().replace("_", "").replace(".", "").replace(":", "")
        return sum(1 for w in ev if w and w in rt)

    parts = [p.strip() for p in re.split(r",\s*", resource or "") if p.strip()]
    by_name = {(a, p) for p in parts for rx, a in (patterns if patterns is not None else declared_names(fm))
               if rx.match(p) and not other_copy(a, p)}
    if not by_name and any(rx.match(p) for p in parts for rx, _ in (
            patterns if patterns is not None else declared_names(fm))):
        return ""          # fits a naming pattern, but it's another copy of the resource
    if by_name:
        return max(by_name, key=lambda ap: (fit(ap[0]), len(ap[1])))[0]
    toks = set(_words(resource))
    best, best_score = "", 0
    for n in fm.nodes:
        short = re.split(r"[./:]", n)[-1]
        sw = set(_words(short))
        if not sw or not sw <= toks or any(other_copy(n, p) for p in parts):
            continue
        score = 10 * fit(n) + len(sw)
        if score > best_score:
            best, best_score = n, score
    return best


def kind_of(ch: ChangeRecord, rtype: str = "", role: str = "") -> str:
    if ch.setting and ch.setting not in ("*", "?"):
        k = setting_kind(ch.setting, ch.resource, rtype)
        if k == "permission" and role == "network":
            return "network"          # a security group's "IpPermissions" are network rules
        if k != "other":
            return k
    ev = (ch.event or "").lower()
    for k, rx in _EVENT_KIND:
        if re.search(rx, ev):
            return k
    return setting_kind("", ch.resource, rtype)


def direction_of(ch: ChangeRecord, kind: str) -> str:
    b, a = ch.before, ch.after
    ev = ch.event or ""
    if re.match(r"(Delete|Remove|Detach|Revoke|Disable|Stop|Deregister|Disassociate)", ev):
        return "turned_off" if re.match(r"(Disable|Stop)", ev) else "narrowed"
    if b is None and re.match(r"Create[A-Z]", ev) and not re.match(r"Create\w*(Version|Alias)", ev):
        return "created"           # the call made the resource; nothing it had was taken away
    if a is None and b is None:
        if re.match(r"(Create|Attach|Authorize|Add|Enable|Register|Associate)", ev):
            return "created"
        return "changed"
    if b is None:
        if _state(a) == "off":
            return "turned_off"
        return "changed"
    sb, sa = _state(b), _state(a)
    if sb and sa and sb != sa:
        return "turned_off" if sa == "off" else "turned_on"
    if _num(b) is not None and _num(a) is not None and not isinstance(b, (dict, list)) and \
            re.fullmatch(r"\s*-?\d+(\.\d+)?\s*", str(b)) and re.fullmatch(r"\s*-?\d+(\.\d+)?\s*", str(a)):
        if kind == "network":          # a port that moved is a narrowing of the old port
            return "narrowed" if str(a).strip() != str(b).strip() else "changed"
        if _lowered(b, a):
            return "lowered"
        if _lowered(a, b):
            return "raised"
        return "changed"
    if _narrowed(b, a):
        return "narrowed"
    if _narrowed(a, b):
        return "widened"
    return "repointed" if kind == "reference" else "changed"


def suspects(changes: list[ChangeRecord], fm: FlowMap, names: dict[str, str] | None = None) -> tuple[list[Candidate], list[Candidate]]:
    """Group raw changes into suspects; returns (suspects, dropped-as-not-a-setting)."""
    dropped: list[Candidate] = []
    kept: list[tuple[str, ChangeRecord]] = []
    pats = declared_names(fm)
    for ch in sorted(changes, key=lambda c: c.time or ""):
        node = bind(ch.resource, fm, names, ch.event, pats) or ch.resource
        if ch.event and _NOT_SETTINGS.match(ch.event):
            dropped.append(Candidate(id=f"x{len(dropped)}", node=node, changes=[ch], kind="none", direction="used",
                                     status="eliminated", reason=f"{ch.event} uses the resource; it doesn't change a setting"))
            continue
        if ch.route == "automation":
            dropped.append(Candidate(id=f"x{len(dropped)}", node=node, changes=[ch], kind="none", direction="used",
                                     status="eliminated", reason="made by the cloud itself, not by a person or the IaC"))
            continue
        kept.append((node, ch))
    # the latest change to each setting stands; an earlier one it replaced is history
    latest: dict[tuple, tuple[str, ChangeRecord]] = {}
    history: dict[tuple, list[ChangeRecord]] = {}
    for node, ch in kept:
        key = (node, ch.setting or ch.event)
        history.setdefault(key, []).append(ch)
        latest[key] = (node, ch)
    groups: dict[tuple, list[ChangeRecord]] = {}
    for (node, setting), (_, ch) in latest.items():
        hist = history[(node, setting)]
        if ch.before is None and len(hist) > 1 and hist[-2].after is not None:
            ch.before = hist[-2].after       # what the earlier call set is what this one replaced
        if len(hist) > 1 and ch.after is not None and str(ch.after) == str(hist[0].before) and hist[0].before is not None:
            dropped.append(Candidate(id=f"x{len(dropped)}", node=node, changes=hist, kind="none", direction="reverted",
                                     status="eliminated", reason="set back to what it was before"))
            continue
        groups.setdefault((node, ch.event or "", ch.time or ""), []).append(ch)
    out: list[Candidate] = []
    for i, ((node, _ev, _t), chs) in enumerate(sorted(groups.items(), key=lambda kv: kv[0][2])):
        rtype = fm.rtypes.get(node, "")
        kinds = [kind_of(c, rtype, fm.nodes.get(node, "")) for c in chs]
        kind = next((k for k in kinds if k not in ("other", "reference", "observability")), kinds[0])
        dirs = [direction_of(c, kind) for c in chs]
        direction = next((d for d in dirs if d not in ("changed",)), dirs[0])
        out.append(Candidate(id=f"c{i + 1}", node=node, changes=chs, kind=kind, direction=direction))
    return out, dropped


def rule_out(cands: list[Candidate], fm: FlowMap, states: dict[str, HopState], broken: list[str],
             last_healthy: str | None = None) -> None:
    """Sets status, score, hops, explains and reason on each candidate in place."""
    broken_set = set(broken)
    lh = _ts(last_healthy)
    for c in cands:
        if c.kind == "observability":
            c.status, c.reason = "eliminated", "a monitoring setting; it can't stop the app working"
            continue
        if c.node not in fm.nodes:
            c.status, c.reason = "unchecked", "couldn't place this resource on the app's request path"
            continue
        if c.direction in ("raised", "widened", "turned_on") and not (
                c.kind == "capacity" and any(THROTTLED in states[h].classes for h in broken_set if h in states)):
            c.status, c.reason = "eliminated", f"it {c.direction.replace('_', ' ')} {c.change.setting or 'a setting'}; that can't cause a new failure"
            continue
        if lh and c.change.time and (_ts(c.change.time) or lh) < lh:
            c.status, c.reason = "eliminated", "made while the app was still healthy"
            continue
        if c.direction == "created" and (c.kind not in ("permission", "network") or not any(
                re.search(r"\bdeny\b", str(x.after or ""), re.I) for x in c.changes)):
            # A new grant or a new allow rule only adds access; a new Deny can take it away.
            c.status, c.reason = "eliminated", "it created something new; that doesn't take away what was working"
            continue
        c.hops = sorted(h for h in fm.affected_hops(c.node) if h in states)
        hit = [h for h in c.hops if h in broken_set]
        if not hit:
            if c.hops and all(states[h].status == OK for h in c.hops):
                c.status, c.reason = "eliminated", "every hop it can affect is working"
            elif any(states[h].status == UNKNOWN for h in c.hops) or not c.hops:
                c.status, c.reason = "unchecked", "the hops it can affect couldn't be read"
            else:
                c.status, c.reason = "eliminated", "the hops it can affect aren't where the failure starts"
            continue
        if c.kind in ("other", "reference"):
            c.kind = _refine(c, hit, states, fm) or c.kind
        strong, compat = EXPECT.get(c.kind, EXPECT["other"])
        if c.direction == "turned_off":
            strong = strong | _OFF_STRONG
        score, explains, mismatch = 0, [], []
        for h in hit:
            cls = states[h].classes
            spec = cls & SPECIFIC
            if spec and not spec & (strong | compat):
                mismatch.append(f"{_short(h)} shows {', '.join(sorted(spec)).replace('_', ' ')}")
                continue
            first_bad = _ts(states[h].first_bad)
            ct = _ts(c.change.time)
            last_ok = _ts(states[h].last_ok)
            if last_ok and ct and states[h].status in ("stalled", "quiet") and \
                    (last_ok - ct).total_seconds() > _AFTER_OK_S:
                mismatch.append(f"{_short(h)} was still working after it (last seen working {states[h].last_ok})")
                continue
            if first_bad and ct and (ct - first_bad).total_seconds() > _SKEW_S:
                mismatch.append(f"{_short(h)} was already failing before it")
                continue
            if cls & strong:
                score += 3
            elif cls & compat:
                score += 1
            else:
                continue
            explains.append(h)
        if not explains:
            exp = ", ".join(sorted(strong)).replace("_", " ") or "nothing specific"
            c.status = "eliminated"
            spec_mis = any(" shows " in m for m in mismatch)
            c.reason = ("; ".join(mismatch) + (f"; a {c.kind} change shows {exp}" if spec_mis else "")) \
                if mismatch else "nothing the affected hops show fits this kind of change"
            continue
        c.status, c.score, c.explains = "survives", score, explains
        c.reason = f"a {c.kind} change ({c.direction.replace('_', ' ')}) on the path of " + \
                   ", ".join(_short(h) for h in explains)


# words a declaration uses for the setting behind each strong signal
_SETTING_WORDS = {"timeout": r"timeout", "capacity": r"memory|concurren|desired_?count|capacity",
                  "throttling": r"throttl|rate_?limit|burst"}


def _refine(c: Candidate, hit: list[str], states: dict[str, HopState], fm: FlowMap) -> str:
    """A change whose record doesn't say what it set (UpdateFunctionConfiguration
    with no values) made on the broken hop itself: when the hop hit one of its
    own limits and the hop declares that limit, it's that kind of change."""
    if c.node not in hit:
        return ""
    cls = states[c.node].classes
    text = fm.texts.get(c.node, "")
    for kind, words in _SETTING_WORDS.items():
        if cls & EXPECT[kind][0] and re.search(words, text, re.I):
            return kind
    return ""


def _short(a: str) -> str:
    return re.split(r"[./:]", a)[-1]

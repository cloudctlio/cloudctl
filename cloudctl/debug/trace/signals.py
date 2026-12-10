"""Turn what a hop shows into signals, and a hop's signals into its state.

The error classes below are the cloud's own error vocabulary (AWS, Azure,
Google Cloud, plus common runtime and network errors). They say what KIND of
failure a line reports, never which setting or service caused it: that link
is made only by the rule-out step, from the setting's kind."""

from __future__ import annotations

import re

from cloudctl.debug.trace.model import (
    ACCESS_DENIED,
    BACKLOG,
    CRASH,
    DEAD_LETTERS,
    FAILING,
    INVALID_CONFIG,
    LIMIT_TIMEOUT,
    NETWORK,
    NO_INPUT,
    NOT_FOUND,
    NOT_RUNNING,
    OK,
    OUT_OF_MEMORY,
    QUIET,
    SPECIFIC,
    STALLED,
    THROTTLED,
    UNKNOWN,
    HopState,
    Observation,
    Signal,
)

# Order matters: the first class whose words match a line wins, so the more
# specific ones (a time limit, a refused permission) come before generic ones.
_CLASSES: list[tuple[str, re.Pattern]] = [
    (LIMIT_TIMEOUT, re.compile(
        r"task timed out after|status:\s*timeout|sandbox\.timedout|states\.timeout|functiontimeout|"
        r"function (execution )?timed out|execution timed out|timeout of [\d.]+ ?s(econds)? exceeded|"
        r"exceeded (the )?(configured )?time ?limit", re.I)),
    (ACCESS_DENIED, re.compile(
        r"accessdenied|access denied|not authori[sz]ed to perform|is not authorized|unauthorizedoperation|"
        r"authorizationfailed|authorizationpermissionmismatch|permission_denied|permission denied|"
        r"does not have (the )?(required )?permission|forbidden|kmsaccessdenied|\b403\b", re.I)),
    (NETWORK, re.compile(
        r"connect ?timeout|connecttimeouterror|could not connect to the endpoint|connection timed out|"
        r"connection (was )?refused|econnrefused|enetunreach|ehostunreach|etimedout|no route to host|"
        r"network is unreachable|i/o timeout|dial tcp|cannotpullcontainer|resourceinitializationerror|"
        r"unable to pull|failed to resolve|name or service not known|getaddrinfo|temporary failure in name "
        r"resolution|endpointconnectionerror|read timeout on endpoint", re.I)),
    (THROTTLED, re.compile(
        r"throttl|toomanyrequests|too many requests|rate exceeded|provisionedthroughputexceeded|"
        r"requestlimitexceeded|concurrentinvocationlimitexceeded|resource_exhausted|\b429\b|slowdown", re.I)),
    (OUT_OF_MEMORY, re.compile(
        r"out ?of ?memory|memoryerror|oomkilled|signal: killed|runtime exited with error: signal: killed|"
        r"java\.lang\.outofmemory|exit code 137", re.I)),
    (NOT_FOUND, re.compile(
        r"resourcenotfound|nosuchbucket|queuedoesnotexist|nonexistentqueue|parameternotfound|"
        r"secretnotfound|functionnotfound|tablenotfound|not_found|does not exist|\b404\b|notfound", re.I)),
    (INVALID_CONFIG, re.compile(
        r"validationexception|invalidparameter|invalid ?parameter ?value|invalidrequest|malformed|"
        r"invalid_argument|badrequest", re.I)),
    (CRASH, re.compile(r"\berror\b|exception|traceback|fatal|panic|failed", re.I)),
]

# "not authorized to perform: s3:PutObject on resource: arn:..." and the
# shorter "... perform: s3:PutObject on arn:..."; Azure "action 'X' over scope 'Y'".
_DENIAL = [
    re.compile(r"perform:\s*([A-Za-z0-9\-]+:[A-Za-z0-9*]+)\s+on\s+(?:resource:\s*)?\"?([^\s\"]+)", re.I),
    re.compile(r"action\s+'([^']+)'\s+over\s+scope\s+'([^']+)'", re.I),
    re.compile(r"permission\s+'([^']+)'\s+denied\s+on\s+resource\s+'([^']+)'", re.I),
]


def classify(text: str) -> str | None:
    for kind, rx in _CLASSES:
        if rx.search(text or ""):
            return kind
    return None


def denial(text: str) -> tuple[str, str]:
    for rx in _DENIAL:
        m = rx.search(text or "")
        if m:
            return m.group(1), m.group(2).rstrip(".,;)'\"")
    return "", ""


def signals_from_lines(lines: list[dict]) -> list[Signal]:
    """One signal per (class, action, target), counted, earliest first seen."""
    out: dict[tuple, Signal] = {}
    for ln in lines or []:
        text = str(ln.get("text") or "")
        kind = classify(text)
        if not kind:
            continue
        action, target = denial(text) if kind == ACCESS_DENIED else ("", "")
        key = (kind, action, _shape(target))
        s = out.get(key)
        t = ln.get("time")
        if s is None:
            out[key] = Signal(kind, text.strip()[:240], 1, t, ln.get("source") or "logs", action, target)
        else:
            s.count += 1
            if t and (s.first_seen is None or t < s.first_seen):
                s.first_seen = t
    return list(out.values())


def _shape(target: str) -> str:
    """A refused resource with its ids blurred (receipts/<uuid>.json -> receipts/*)."""
    return re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27,}|\d{4,}", "*", target or "")


def _num(m: dict, k: str):
    v = m.get(k)
    return float(v) if isinstance(v, (int, float)) else None


def hop_state(obs: Observation | None) -> HopState:
    """Decide a hop's state from what was read. Nothing read means UNKNOWN,
    never OK: a hop is only called healthy on positive evidence."""
    if obs is None:
        return HopState(node="", status=UNKNOWN, why="not probed", missing=["no probe for this hop"])
    st = HopState(node=obs.node, missing=list(obs.missing))
    st.signals = signals_from_lines(obs.lines)
    m = obs.metrics or {}
    errs_now, errs_before = _num(m, "errors_now"), _num(m, "errors_before")
    in_now, in_before = _num(m, "in_now"), _num(m, "in_before")
    backlog_now, backlog_before = _num(m, "backlog_now"), _num(m, "backlog_before")
    dlq_now, dlq_before = _num(m, "dlq_now"), _num(m, "dlq_before")
    running, desired = _num(m, "running"), _num(m, "desired")
    thr = _num(m, "throttles_now")
    durs = [float(x) for x in (m.get("durations_ms") or []) if isinstance(x, (int, float))]
    st.durations_ms = durs
    tmo = _num(m, "timeout_s") or _num(obs.config or {}, "timeout")

    if durs and tmo and sum(1 for d in durs if d >= 0.98 * tmo * 1000) >= 1 and LIMIT_TIMEOUT not in st.classes:
        hit = sum(1 for d in durs if d >= 0.98 * tmo * 1000)
        st.signals.append(Signal(LIMIT_TIMEOUT, f"{hit} of {len(durs)} recent runs stopped at the {tmo:g} s limit",
                                 hit, None, "metrics"))
    if thr and thr > 0 and THROTTLED not in st.classes:
        st.signals.append(Signal(THROTTLED, f"{thr:g} throttled requests in the recent window", int(thr), None, "metrics"))
    if errs_now and errs_now > 0 and not st.signals:
        st.signals.append(Signal(CRASH, f"errors rose to {errs_now:g} (healthy {errs_before or 0:g})",
                                 int(errs_now), None, "metrics"))
    if backlog_now is not None and backlog_now > 0 and (backlog_before is None or backlog_now > 1.5 * max(backlog_before, 1)):
        st.signals.append(Signal(BACKLOG, f"{backlog_now:g} waiting" + (f" (healthy {backlog_before:g})" if backlog_before is not None else " (healthy level not known)"),
                                 int(backlog_now), None, "state"))
    if dlq_now is not None and dlq_now > (dlq_before or 0):
        st.signals.append(Signal(DEAD_LETTERS, f"{dlq_now:g} in its dead-letter queue (healthy {dlq_before or 0:g})",
                                 int(dlq_now - (dlq_before or 0)), None, "state"))
    if desired is not None and desired > 0 and running is not None and running < desired:
        st.signals.append(Signal(NOT_RUNNING, f"{running:g} of {desired:g} copies running", int(desired - running), None, "state"))
    out_now, out_before = _num(m, "out_now"), _num(m, "out_before")
    if out_before and out_before > 0 and out_now is not None and out_now < 0.2 * out_before and \
            (in_now is None or in_now > 0.2 * (in_before or in_now or 1)):
        st.signals.append(Signal(BACKLOG, f"finished work dropped from {out_before:g} to {out_now:g}"
                                 + (f" while {in_now:g} kept arriving" if in_now else ""), 0, None, "metrics"))
    quiet = in_before is not None and in_before > 0 and in_now is not None and in_now < 0.2 * in_before

    errs_up = bool(errs_now and errs_now > max(2 * (errs_before or 0), 0))
    if st.signals and (errs_up or any(s.kind in SPECIFIC or s.kind == CRASH for s in st.signals)):
        st.status = FAILING
    elif any(s.kind in (BACKLOG, DEAD_LETTERS, NOT_RUNNING) for s in st.signals):
        st.status = STALLED
    elif quiet:
        st.status = QUIET
        st.signals.append(Signal(NO_INPUT, f"work arriving dropped from {in_before:g} to {in_now:g}", 0, None, "metrics"))
    elif in_now is not None or errs_now is not None or running is not None or backlog_now is not None \
            or out_now is not None or durs:
        st.status = OK
    else:
        st.status = UNKNOWN
        if not st.missing:
            st.missing.append("no metrics, state or log lines could be read")
    oks = [str(ln.get("time")) for ln in obs.lines or [] if ln.get("time") and not classify(str(ln.get("text") or ""))]
    if m.get("last_ok"):
        oks.append(str(m["last_ok"]))
    st.last_ok = max(oks) if oks else None
    times = [s.first_seen for s in st.signals if s.first_seen]
    st.first_bad = min(times) if times else None
    st.why = "; ".join(s.detail for s in st.signals[:3]) if st.signals else (
        "work flowing normally" if st.status == OK else "")
    return st

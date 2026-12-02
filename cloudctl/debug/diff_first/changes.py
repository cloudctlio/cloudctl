"""Which changes can be the cause? Only write calls made inside the incident
window that still hold.

A change is dropped (kept as context, never a cause candidate) when:

* the call failed (it changed nothing);
* it happened before the system was last seen healthy, or after the onset;
* a later call on the same resource set the same fields again (superseded);
* live config no longer has the values it set (reverted).
"""

from __future__ import annotations

import subprocess
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cloudctl.debug.diff_first.model import Change, IncidentWindow, Resource, iso, to_dt
from cloudctl.debug.diff_first.normalize import flatten, norm_key
from cloudctl.debug.diff_first.resolve import _SERVICE_ALIASES, Resolver, type_service

_ID_SUFFIXES = ("name", "arn", "id", "url", "uuid", "identifier")


def _id_params(params: dict) -> list[tuple[str, Any]]:
    """Top-level (key, value) request parameters that identify the target. The
    resource is named by these, not by ARNs or names that happen to sit inside
    a policy document, a pattern or an environment block."""
    out: list[tuple[str, Any]] = []
    if not isinstance(params, dict):
        return out
    for k, v in params.items():
        nk = norm_key(k)
        if nk.endswith(_ID_SUFFIXES) and isinstance(v, (str, list)):
            out.append((k, v))
    return out


def _event_service(row: dict) -> str:
    """The AWS service that handled the call (``lambda.amazonaws.com`` -> lambda)."""
    src = str(row.get("event_source") or "").lower()
    if not src.endswith(".amazonaws.com"):
        return ""
    svc = norm_key(src[: -len(".amazonaws.com")])
    return _SERVICE_ALIASES.get(svc, svc)


def match_resources(row: dict, rs: Resolver) -> list[str]:
    keys: set[str] = set()
    types = row.get("resource_types") or {}
    for x in row.get("resources") or []:
        if x:
            keys |= rs.resolve_str(str(x), types.get(x, ""))
    for k, v in _id_params(row.get("params") or {}):
        keys |= rs.resolve(v, None, k)
    # A bare name can fit resources of several services. The change is to the
    # one the called service owns (a Lambda call changes the function, not an
    # HTTP API that happens to share its name), when one of them is.
    svc = _event_service(row)
    if svc and len(keys) > 1:
        own = {k for k in keys if type_service(rs.resources[k].type) == svc}
        keys = own or keys
    return sorted(keys)


def _value_keys(params: dict) -> dict[str, Any]:
    """Request parameters minus the ones that only identify the target. Only
    top-level parameters identify it (as in ``_id_params``): a nested
    ``Environment.Variables.QUEUE_URL`` or ``VpcConfig.SubnetIds`` is a setting
    even though its name ends like an identifier."""
    flat = flatten(params or {})
    return {k: v for k, v in flat.items()
            if "." in k or not k.endswith(_ID_SUFFIXES)}


_CALLER_FIELDS = ("cloud", "principal", "principal_type", "user_agent", "source_ip", "invoked_by",
                  "console", "client_app", "correlation_id")


def to_changes(rows: list[dict], resources: dict[str, Resource]) -> list[Change]:
    rs = Resolver(resources)
    points_at: dict[str, set[str]] = {}
    out: list[Change] = []
    for row in rows:
        keys = match_resources(row, rs)
        if len(keys) > 1:
            # PutRule names the rule and its bus; PutRolePolicy the policy and its
            # role. The change is to the one that points at the others.
            for k in keys:
                if k not in points_at:
                    points_at[k] = rs.resolve(resources[k].config, resources[k])
            specific = [k for k in keys if not any(k in points_at[o] for o in keys if o != k)]
            keys = specific or keys
        ch = Change(time=row.get("time") or "", event_name=row.get("event_name", ""),
                    event_source=row.get("event_source", ""), actor=row.get("actor", ""),
                    params=row.get("params") or {}, error_code=row.get("error_code", ""),
                    **{k: row[k] for k in _CALLER_FIELDS if row.get(k) not in (None, "")})
        ch.resource_key = ",".join(keys)
        ch.resource_name = ", ".join(dict.fromkeys(resources[k].label() for k in keys))
        out.append(ch)
    return sorted(out, key=lambda c: c.time or "")


# A change needs a couple of metric buckets before an anomaly from it can be
# seen (the detector wants 2 of the last 3 points abnormal). Anything newer than
# (metrics end - this) can't show in the metrics yet.
SHOW_DELAY_S = 120


def too_new(t: datetime | None, metrics_end: datetime | None) -> bool:
    return bool(t and metrics_end and t > metrics_end - timedelta(seconds=SHOW_DELAY_S))


# Verbs that take something away. A call like this can leave a lasting fault
# without setting any value, so it is never treated as a one-off action.
_TAKES_AWAY = ("Delete", "Remove", "Detach", "Revoke", "Disassociate", "Deregister")


def classify(changes: list[Change], window: IncidentWindow,
             live_configs: dict[str, dict] | None = None,
             in_line: set[str] | None = None,
             observer_keys: set[str] | None = None) -> list[Change]:
    """Set ``status`` and ``reason`` on every change (in place) and return them.

    ``in_line`` holds the resources whose live config was read and matches
    what is declared. Without it (no declared state) no change is called a
    revert or a one-off action, because nothing shows where things should be.

    ``observer_keys``: resources that only watch the system; a change that
    touches nothing else gets status ``observer``."""
    start, end = to_dt(window.start), to_dt(window.end)
    metrics_end = to_dt(getattr(window, "metrics_end", None))
    live_configs = live_configs or {}
    for i, c in enumerate(changes):
        t = to_dt(c.time)
        c.restores = c.one_off = False
        if c.error_code:
            c.status, c.reason = "failed_call", f"the call failed ({c.error_code}), so it changed nothing"
            continue
        if not c.resource_key:
            c.status, c.reason = "unmatched", "touches nothing in the app's resources"
            continue
        if observer_keys and set(c.resource_key.split(",")) <= observer_keys:
            c.status = "observer"
            c.reason = ("changes a monitor (alarm, alert rule, dashboard or log pipeline): it can hide "
                        "an outage but cannot stop work flowing, so it is never a cause")
            continue
        if start and t and t < start:
            c.status = "before_window"
            c.reason = (f"made at {c.time}, before the system was last seen healthy "
                        f"({window.last_healthy}); a cause has to come after that")
            continue
        # CloudWatch lags: a change this recent can't show in the metrics yet, so
        # they can't say what it did. Not "after the symptom": too recent to judge.
        newer = bool(t and (end is None or t > end) and too_new(t, metrics_end))
        if not newer and end and t and t > end:
            c.status = "after_onset"
            c.reason = f"made at {c.time}, after the symptom started ({window.onset})"
            continue
        mine = set(c.resource_key.split(","))
        keys = set(_value_keys(c.params))
        later = None
        for d in changes[i + 1:]:
            if d.error_code or not d.resource_key:
                continue
            if mine & set(d.resource_key.split(",")) and (
                    keys & set(_value_keys(d.params)) or d.event_name.startswith("Delete")):
                later = d
                break
        if later is not None:
            c.status, c.superseded_by = "superseded", f"{later.event_name} at {later.time}"
            c.reason = f"{later.event_name} at {later.time} set the same fields again, so this change no longer holds"
            continue
        verdict = _holds_live(c, mine, live_configs)
        if verdict is False:
            c.status = "reverted"
            c.reason = "live config no longer has the values this change set"
            continue
        settled = in_line is not None and mine <= in_line
        back = settled and _restores(c, changes[:i], mine, keys)
        c.one_off = bool(settled and not keys and not c.event_name.startswith(_TAKES_AWAY))
        if newer and back:
            # A recent change that puts back the values in force before an
            # earlier change undoes that change: a revert or a fix, not a fault.
            c.status = "restored"
            c.reason = (f"made at {c.time}; puts back the values in force before an earlier "
                        "change on the same settings, so it undoes that change")
            continue
        if newer:
            c.status = "after_metrics"
            c.reason = (f"made at {c.time}, too close to the latest metric point ({window.metrics_end}) "
                        "for the metrics to show its effect yet, so timing can't rule it out"
                        + ("; live config still has its values" if verdict else ""))
            continue
        c.status = "candidate"
        c.reason = ("inside the incident window and live config still has its values"
                    if verdict else "inside the incident window; nothing later undid it")
        if back:
            # Timing alone can't clear it, but A -> B -> A with live now as
            # declared is what a revert or a fix looks like. Kept as a lead to
            # check, never ranked as a cause on timing alone.
            c.restores = True
            c.reason += ("; it puts back the values in force before an earlier change and live "
                         "now matches what is declared, so it is most likely a revert or a fix")
        elif c.one_off:
            c.reason += ("; it sets no settings and live config matches what is declared, so it "
                         "left nothing behind that could keep a symptom going")
    return changes


# Calls on a resource within this long of the call that created it, by the
# same caller, are part of building it (one IaC apply).
CREATE_BURST_S = 300


def mark_worked_after(changes: list[Change], series: dict[str, dict[str, list]],
                      period: int = 60) -> list[Change]:
    """Rule out calls that built a resource that then worked.

    A call made while its resource was being created (the Create call itself,
    or one by the same caller within ``CREATE_BURST_S`` of it, such as the
    AddPermission or CreateRoute an IaC apply makes right after CreateFunction
    or CreateApi) set the resource up as it then ran. When that resource's own
    metrics later show work that succeeded (traffic in, fewer errors than
    traffic, in two buckets after the call), the call did not break it.

    The incident window can't rule these out when the last healthy point is
    unknown or sits at the deploy, and a deploy-time call that nothing later
    set again (AddPermission, CreateRoute) then stays a candidate and gets
    ranked as the cause. ``series`` is {resource key: {role: [(time, value)]}}
    as the window code builds it. Changes on resources with no metrics are
    left as they are."""
    created: dict[str, tuple[datetime, str]] = {}
    for c in changes:
        t = to_dt(c.time)
        if c.error_code or not c.resource_key or t is None or not c.event_name.startswith("Create"):
            continue
        for k in c.resource_key.split(","):
            created.setdefault(k, (t, c.actor))
    for c in changes:
        if c.status != "candidate":
            continue
        t = to_dt(c.time)
        if t is None:
            continue
        for k in filter(None, c.resource_key.split(",")):
            born = created.get(k)
            if not born or not born[0] <= t <= born[0] + timedelta(seconds=CREATE_BURST_S):
                continue
            if born[1] and c.actor and born[1] != c.actor:
                continue
            when = _good_work_after(series.get(k) or {}, t + timedelta(seconds=period))
            if when:
                c.status = "worked_after"
                c.reason = (f"made while {c.resource_name or k} was being created, and it then did work "
                            f"that succeeded (from {iso(when)}): it built the resource as it ran, so it "
                            "is not what broke it")
                break
    return changes


def _good_work_after(roles: dict[str, list], after: datetime, need: int = 2) -> datetime | None:
    """First bucket at or after ``after`` from which the resource handled work
    with fewer errors than work, in ``need`` buckets."""
    work = roles.get("in") or []
    errs = {t: v for t, v in roles.get("errors") or []}
    good = [t for t, v in work if t >= after and (v or 0) > 0 and (errs.get(t) or 0.0) < v]
    return good[0] if len(good) >= need else None


def _short_diff(new: Any, old: Any, ctx: int = 24, width: int = 70) -> tuple[str, str]:
    """The part of two values that differs, with a little context, so a long
    JSON pattern or policy shows "...OrderCompleted..." vs "...OrderProcessed..."."""
    def txt(v: Any) -> str:
        return str(int(v)) if isinstance(v, float) and v.is_integer() else str(v)
    a, b = txt(new), txt(old)
    if len(a) <= width and len(b) <= width:
        return a, b
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    j = 0
    while j < min(len(a), len(b)) - i and a[-1 - j] == b[-1 - j]:
        j += 1
    lo = max(0, i - ctx)

    def cut(x: str) -> str:
        hi = min(len(x), len(x) - j + ctx)
        return ("…" if lo else "") + x[lo:hi][:width] + ("…" if hi < len(x) else "")
    return cut(a), cut(b)


def value_changes(params: dict, resource_key: str, time: str, changes: list[Change],
                  limit: int = 4) -> str:
    """What a call set, next to what the same settings held before it (from the
    latest earlier call that set them on the same resource): "timeout 2 (was
    10)". Empty when the call sets no settings. Generic: request parameter
    names only."""
    want = _value_keys(params or {})
    if not want:
        return ""
    mine = set(filter(None, resource_key.split(",")))
    t = to_dt(time)
    prev: dict[str, Any] = {}
    for d in changes:
        dt = to_dt(d.time)
        if d.error_code or not d.resource_key or not (mine & set(d.resource_key.split(","))):
            continue
        if t is None or dt is None or dt >= t:
            continue
        for k, v in _value_keys(d.params).items():
            prev[k.split(".")[-1]] = v
    parts = []
    for k, v in want.items():
        leaf = k.split(".")[-1]
        if leaf in prev and prev[leaf] != v:
            n, o = _short_diff(v, prev[leaf])
            parts.append(f"{k} {n} (was {o})")
        elif leaf not in prev:
            parts.append(f"{k} {_short_diff(v, '')[0]}")
    changed = [p for p in parts if "(was " in p]
    shown = (changed or parts)[:limit]
    return "; ".join(shown)


def _restores(c: Change, earlier: list[Change], mine: set[str], keys: set[str]) -> bool:
    """True when ``c`` sets its settings back to what they were before the
    latest earlier change of them (A -> B, then this sets A again)."""
    if not keys:
        return False
    want = _value_keys(c.params)
    hist = [d for d in earlier if not d.error_code and d.resource_key
            and mine & set(d.resource_key.split(","))]
    by_leaf = lambda vals: {k.split(".")[-1]: v for k, v in vals.items()}  # noqa: E731
    w = by_leaf(want)
    seen_other = False
    for d in reversed(hist):
        dv = by_leaf(_value_keys(d.params))
        shared = set(w) & set(dv)
        if not shared:
            continue
        if any(dv[k] != w[k] for k in shared):
            seen_other = True
            continue
        if seen_other:
            return True
        return False
    return False


def _holds_live(c: Change, keys: set[str], live_configs: dict[str, dict]) -> bool | None:
    """True = live still has every comparable value; False = it differs; None = can't tell."""
    want = _value_keys(c.params)
    if not want:
        return None
    compared = False
    for k in keys:
        cfg = live_configs.get(k)
        if not isinstance(cfg, dict) or cfg.get("__not_found__"):
            continue
        have = flatten(cfg)
        # match on the leaf name: request params and live configs nest differently
        by_leaf: dict[str, Any] = {}
        for hk, hv in have.items():
            by_leaf.setdefault(hk.split(".")[-1], hv)
            by_leaf.setdefault(hk, hv)
        for wk, wv in want.items():
            hv = have.get(wk, by_leaf.get(wk.split(".")[-1], by_leaf.get(norm_key(wk))))
            if hv is None:
                continue
            compared = True
            if hv != wv:
                return False
    return True if compared else None


# ── IaC history (git) ────────────────────────────────────────────────────────

def iac_commits(iac_root: str | None, start: datetime | None, end: datetime | None,
                limit: int = 20) -> list[Change]:
    """Commits to the IaC root inside the window (when it is a git repo)."""
    if not iac_root or not start or not (Path(iac_root) / ".git").exists() and not _in_git(iac_root):
        return []
    cmd = ["git", "-C", str(iac_root), "log", f"--since={iso(start)}",
           f"--until={iso(end or datetime.now(start.tzinfo))}", f"-n{limit}",
           "--format=%H%x09%cI%x09%an%x09%s", "--name-only", "--", "."]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    commits: list[Change] = []
    cur: Change | None = None
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) == 4 and len(parts[0]) == 40:
            cur = Change(time=iso(to_dt(parts[1])) or "", event_name=f"commit {parts[0][:8]}: {parts[3][:80]}",
                         actor=parts[2], origin="iac_commit", status="context",
                         reason="IaC commit inside the incident window", params={"files": []})
            commits.append(cur)
        elif line.strip() and cur is not None:
            cur.params["files"].append(line.strip())
    return commits


def _in_git(path: str) -> bool:
    try:
        r = subprocess.run(["git", "-C", str(path), "rev-parse", "--is-inside-work-tree"],
                           capture_output=True, text=True, timeout=5, check=False)
        return r.stdout.strip() == "true"
    except (OSError, subprocess.SubprocessError):
        return False


# ── Annotating the agent's own CloudTrail tool ───────────────────────────────
# The model can still call search_cloudtrail_events with a fixed look-back from
# now. While an investigation runs, every row it gets back is labelled with
# where it sits relative to the incident window, so a stale or undone change
# can't pass for a fresh one.

_LOCK = threading.Lock()
_ACTIVE: dict = {}


def set_active_window(window: IncidentWindow | None) -> None:
    with _LOCK:
        _ACTIVE.clear()
        if window and window.start:
            _ACTIVE.update({"start": window.start, "end": window.end, "onset": window.onset,
                            "last_healthy": window.last_healthy,
                            "metrics_end": getattr(window, "metrics_end", None)})


def annotate_rows(rows: list[dict]) -> list[dict]:
    with _LOCK:
        w = dict(_ACTIVE)
    if not w or not rows:
        return rows
    start, end = to_dt(w.get("start")), to_dt(w.get("end"))
    metrics_end = to_dt(w.get("metrics_end"))
    # newest-first input; group by resource to spot later calls on the same thing
    ordered = sorted(rows, key=lambda r: str(r.get("time") or r.get("event_time") or ""))
    for i, r in enumerate(ordered):
        t = to_dt(r.get("time") or r.get("event_time"))
        if t is None:
            continue
        if start and t < start:
            r["incident_window"] = (f"BEFORE: made before the last healthy point "
                                    f"({w.get('last_healthy')}); cannot have started this incident")
        elif (end is None or t > end) and too_new(t, metrics_end):
            r["incident_window"] = (f"NEWER THAN THE METRICS: made too close to the latest metric "
                                    f"point ({w.get('metrics_end')}) for the metrics to show its "
                                    "effect yet, so timing can't rule it out")
        elif end and t > end:
            r["incident_window"] = f"AFTER: made after the symptom began ({w.get('onset')})"
        else:
            r["incident_window"] = "INSIDE: between the last healthy point and the onset"
        res = {str(x).lower() for x in (r.get("resources") or []) if x}
        for later in ordered[i + 1:]:
            lres = {str(x).lower() for x in (later.get("resources") or []) if x}
            if res & lres and later.get("event_name") == r.get("event_name") and not later.get("error_code"):
                r["superseded_by"] = f"{later.get('event_name')} at {later.get('time') or later.get('event_time')}"
                break
    return rows


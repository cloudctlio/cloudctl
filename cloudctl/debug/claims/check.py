"""Check one claim against the data that would show it.

Each check returns a verdict and why, naming the fetched-data keys it rests
on. A check that has to read the cloud does it through the Reader, and only
for a claim no fetched data already settles."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

from cloudctl.debug.claims.model import (
    ABSENCE, CHANGE, FACT, INFERENCE, NOT_CHECKABLE, REFUTED, SUPPORTED, UNBACKED, WORKLOAD, Check, Claim,
)


# ── the fetched data, as text ────────────────────────────────────────────────

def _grounding():
    from cloudctl.ai.graph_agent import _norm_times, _quoted_literals, _salient_tokens  # noqa: PLC0415
    return _norm_times, _quoted_literals, _salient_tokens


class Corpus:
    """What cctl fetched, keyed as in the report's provenance, lower-cased
    with UTC times in one format, plus the report's own record of which
    evidence it could trace (used when the fetched data itself is not at hand,
    as for a saved run)."""

    def __init__(self, all_fetched: dict | None, report: dict):
        norm, _, _ = _grounding()
        self.entries: dict[str, str] = {}
        for k, v in (all_fetched or {}).items():
            try:
                t = json.dumps(v, default=str).lower()
            except Exception:  # noqa: BLE001
                t = str(v).lower()
            self.entries[str(k)] = norm(re.sub(r"\s+", " ", t.replace('\\"', '"')))
        self.raw = dict(all_fetched or {})
        # Offline fallback: what the provenance pass traced, and what it could not.
        self.traced = {}
        for p in report.get("provenance") or []:
            if isinstance(p, dict) and p.get("claim"):
                self.traced[norm(str(p["claim"]).lower())] = list(p.get("evidence_keys") or [])
        self.unsourced = {norm(str(c).lower()) for c in report.get("unsourced_claims") or []}

    def __bool__(self) -> bool:
        return bool(self.entries)

    def add(self, fetched: dict) -> None:
        norm, _, _ = _grounding()
        for k, v in fetched.items():
            self.raw[k] = v
            self.entries[k] = norm(json.dumps(v, default=str).lower())

    def find(self, needle: str) -> list[str]:
        from cloudctl.ai.graph_agent import _fact_in  # noqa: PLC0415
        return [k for k, t in self.entries.items() if _fact_in(needle, t)]


def has_fact(text: str) -> bool:
    norm, quotes, toks = _grounding()
    return bool(toks(norm(text.lower())) or quotes(text))


def _tokens(text: str) -> list[str]:
    norm, quotes, toks = _grounding()
    return list(dict.fromkeys(toks(norm(text.lower())) + quotes(text)))


# ── fact ─────────────────────────────────────────────────────────────────────

def check_fact(claim: Claim, corpus: Corpus) -> Check:
    toks = _tokens(claim.text)
    if not toks:
        return Check(claim, NOT_CHECKABLE, "no value in it to look up")
    if corpus:
        found = {t: corpus.find(t) for t in toks}
        hit = [t for t, ks in found.items() if ks]
        keys = list(dict.fromkeys(k for t in hit for k in found[t]))[:3]
        # A bare number ("80") is found almost anywhere: when the claim has an
        # identifier, a time or a quote, one of those has to be found.
        named = [t for t in toks if not re.fullmatch(r"[\d.]+", t)]
        if named and not set(named) & set(hit):
            return Check(claim, UNBACKED, f"none of {', '.join(named[:4])} appears in anything cctl fetched")
        if hit:
            missing = [t for t in toks if t not in hit]
            why = f"{', '.join(hit[:4])} found in fetched data"
            if missing:
                why += f"; {', '.join(missing[:3])} not found"
            return Check(claim, SUPPORTED, why, keys)
        return Check(claim, UNBACKED, f"none of {', '.join(toks[:4])} appears in anything cctl fetched")
    # No fetched data at hand (a saved run): go by what the provenance pass recorded.
    norm, _, _ = _grounding()
    me = norm(claim.text.lower())
    if any(me in u or u in me for u in corpus.unsourced):
        return Check(claim, UNBACKED, "the provenance pass could not trace it to fetched data")
    for traced, keys in corpus.traced.items():
        if me in traced or traced in me or (set(toks) & set(_tokens(traced))):
            return Check(claim, SUPPORTED, "traced by the provenance pass", keys[:3])
    return Check(claim, NOT_CHECKABLE, "fetched data not at hand to look it up")


# ── change ───────────────────────────────────────────────────────────────────

def check_change(claim: Claim, corpus: Corpus, spg: dict | None) -> Check:
    before, after = claim.params.get("before", ""), claim.params.get("after", "")
    if isinstance(spg, dict):
        from cloudctl.debug.spg.confidence import _changed_parts, _mentions  # noqa: PLC0415
        text = claim.sentence.lower() or claim.text.lower()
        for d in spg.get("deltas") or []:
            # the changed resource, by a word of its block name (enrich, worker_https)
            words = [w for w in re.split(r"[_\W]+", str(d.get("address") or "").split(".")[-1].lower())
                     if len(w) >= 4]
            if not any(w in text for w in words):
                continue
            old, new = _changed_parts(d.get("before"), d.get("after"))
            if new and _mentions(after, new) and (not old or _mentions(before, old)):
                return Check(claim, SUPPORTED,
                             f"the IaC history shows {d.get('address')} {d.get('setting')}: "
                             f"{d.get('before')} -> {d.get('after')}", [f"spg:{d.get('id')}"])
            if old and new and _mentions(after, old) and _mentions(before, new):
                return Check(claim, REFUTED,
                             f"the IaC history shows the change went the other way: "
                             f"{d.get('address')} {d.get('setting')}: {d.get('before')} -> {d.get('after')}",
                             [f"spg:{d.get('id')}"])
    return check_fact(claim, corpus)


# ── workload: something stopped, crashed, exited, was killed ─────────────────

def _names(report: dict) -> list[str]:
    out = []
    for r in report.get("resources_investigated") or []:
        s = re.sub(r"\s*\(.*\)$", "", str(r)).strip()
        out += re.findall(r"[A-Za-z0-9][\w.:/-]{2,}", s)
    return out


def workload_hint(claim: Claim, report: dict) -> str:
    """The name to look the workload up by: the shortest resource the report
    investigated whose name holds the claim's noun (worker -> 'app-worker'),
    else the noun itself."""
    stem = claim.subject.lower()
    named = [n.rsplit("/", 1)[-1].split(":")[0] for n in _names(report)]
    named = [n for n in named if stem and stem in n.lower()]
    return min(named, key=len) if named else stem


def _when(v) -> datetime | None:
    if isinstance(v, (int, float)):
        return datetime.fromtimestamp(v, tz=timezone.utc)
    s = str(v or "").strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def check_workload(claim: Claim, corpus: Corpus, reader, report: dict, since: datetime) -> Check:
    if reader is None:
        return Check(claim, NOT_CHECKABLE, "no reader for this cloud to count what is running")
    hint = workload_hint(claim, report)
    found = reader.workloads(hint)
    fetched = [k for k in getattr(reader, "fetched", {}) if k.startswith("claim_check:")]
    if not found:
        # Nothing long-running by that name: the claim is about one run of a
        # function or job, which only its own log lines can show.
        c = check_fact(claim, corpus)
        c.why = f"no long-running workload named like '{hint}'; checked as a fact: {c.why}"
        c.fetched = fetched
        return c
    lost, kept = [], []
    for w in found:
        recent = [s for s in w.get("stopped") or [] if (_when(s.get("at")) or since) >= since]
        run, want = w.get("running"), w.get("desired")
        name = str(w.get("id", "")).rsplit("/", 1)[-1]
        if recent or (isinstance(run, int) and isinstance(want, int) and run < want):
            why = ", ".join(sorted({str(s.get("reason") or "stopped")[:80] for s in recent})) or "fewer running than desired"
            lost.append(f"{name}: {run}/{want} running, {len(recent)} stopped in the window ({why})")
        elif isinstance(run, int) and isinstance(want, int) and want > 0 and run >= want:
            kept.append(f"{name}: {run}/{want} running, none stopped in the window")
    if lost:
        return Check(claim, SUPPORTED, "; ".join(lost), fetched=fetched)
    if kept:
        return Check(claim, REFUTED, "; ".join(kept), fetched=fetched)
    return Check(claim, UNBACKED, f"could not tell how many of '{hint}' are running", fetched=fetched)


# ── absence: no X, zero X, never X ───────────────────────────────────────────

_EVENT_TIME = re.compile(r"(\d{4}-\d{2}-\d{2})[t ](\d{2}:\d{2}:\d{2})")


def _after(t: str, after: str) -> bool:
    """True when log time t is at or after `after` (a time, maybe with date)."""
    m = _EVENT_TIME.search(t.lower())
    if not m:
        return False
    if re.match(r"\d{4}-", after):
        return f"{m.group(1)}t{m.group(2)}" >= after.lower().replace(" ", "t")[:19]
    return m.group(2) >= after[-8:]


def _log_events(data) -> list[dict]:
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except ValueError:
            return []
    if not isinstance(data, dict):
        return []
    evs = data.get("events") or []
    return [{"time": str(e.get("time") or e.get("timestamp") or ""),
             "message": str(e.get("event") or e.get("message") or "")} for e in evs if isinstance(e, dict)]


def check_absence(claim: Claim, corpus: Corpus, reader, report: dict, minutes: int) -> Check:
    from cloudctl.debug.claims.extract import specific  # noqa: PLC0415
    what = claim.subject.strip(" '\"")
    after, before = claim.params.get("after", ""), claim.params.get("before", "")
    scope = claim.params.get("scope", "")
    if scope == "metric":
        return Check(claim, NOT_CHECKABLE, "about a metric, which the metric reads already show")
    if len(what) < 3 or not specific(what):
        return Check(claim, NOT_CHECKABLE, "does not say specifically what is missing")
    if scope == "before" and not before:
        return Check(claim, NOT_CHECKABLE, "about a window before the incident, which these checks do not read")

    def judge(events: list[dict], src: list[str], fetched: list[str]) -> Check | None:
        hits = [e for e in events if what in e["message"].lower()]
        late = [e for e in hits if (not after or _after(e["time"], after))
                and (not before or not _after(e["time"], before))]
        if late:
            span = (" after " + after if after else "") + (" before " + before if before else "")
            return Check(claim, REFUTED, f"{len(late)} '{what}' line(s){span}, first at {late[0]['time']}",
                         src, fetched)
        return None

    # 1. A log search cctl already ran that would have shown it.
    groups: list[str] = []
    searched = []
    for k, v in corpus.raw.items():
        if not str(k).startswith(("tail_logs", "claim_check:tail_logs")):
            continue
        evs = _log_events(v)
        if any(what in e["message"].lower() for e in evs):
            m = re.search(r"resource_hint=([^|]+)", str(k))
            if m:
                groups.append(m.group(1))
        if what in str(k).lower():
            searched.append((k, evs))
    for k, evs in searched:
        c = judge(evs, [k], [])
        if c:
            return c
    if searched:
        return Check(claim, SUPPORTED, f"a search for '{what}' returned none"
                                       f"{' after ' + after if after else ''}", [k for k, _ in searched][:3])
    # 2. Search now, in the logs where the thing does show up.
    if reader is not None and groups:
        hint = min(groups, key=len)
        pattern = f'"{what}"' if " " in what else what
        evs = reader.search_logs(hint, pattern, minutes)
        fetched = [k for k in reader.fetched if k.startswith("claim_check:tail_logs")]
        if evs is not None:
            corpus.add({k: reader.fetched[k] for k in fetched})
            c = judge(evs, [], fetched)
            if c:
                return c
            return Check(claim, SUPPORTED, f"searched {hint} for '{what}' over {minutes} min: none"
                                           f"{' after ' + after if after else ''}", fetched=fetched)
    if not corpus:
        return Check(claim, NOT_CHECKABLE, "no fetched logs at hand to check it")
    return Check(claim, UNBACKED, f"no search for '{what}' covers it")


# ── one entry point ──────────────────────────────────────────────────────────

def check(claim: Claim, corpus: Corpus, reader=None, spg=None, report=None,
          minutes: int = 60, now: datetime | None = None) -> Check:
    report = report or {}
    now = now or datetime.now(timezone.utc)
    if claim.kind == WORKLOAD:
        return check_workload(claim, corpus, reader, report, now - timedelta(minutes=minutes))
    if claim.kind == ABSENCE:
        return check_absence(claim, corpus, reader, report, minutes)
    if claim.kind == CHANGE:
        return check_change(claim, corpus, spg)
    if claim.kind == FACT:
        return check_fact(claim, corpus)
    assert claim.kind == INFERENCE
    return Check(claim, NOT_CHECKABLE, "reasoning from the facts, not something the data shows directly")

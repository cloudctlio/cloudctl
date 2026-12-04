"""Split a report into claims and give each a kind. Pure text work, no
model and no cloud vocabulary: the patterns are English verbs and nouns for
compute that runs (workers, tasks, pods, instances), absence words, and the
"from A to B" shape of a change."""

from __future__ import annotations

import re

from cloudctl.debug.claims.model import ABSENCE, CHANGE, FACT, INFERENCE, WORKLOAD, Claim

_QUOTED = re.compile(r"(['\"‘“])(.{2,200}?)(['\"’”])(?!\w)")

_NOUN = (r"(?:workers?|tasks?|containers?|pods?|instances?|replicas?|nodes?|processes|process|"
         r"consumers?|services?|jobs? runners?|daemons?|vms?)")
_VERB = (r"(?:exit(?:s|ed|ing)?|crash(?:es|ed|ing)?|crash-?loop(?:s|ing)?|kill(?:s|ed|ing)?|"
         r"die(?:s|d)?|dying|terminat(?:e|es|ed|ing)|restart(?:s|ed|ing)?|evicted|oom-?killed|"
         r"(?:are|were|is|was|be|being) (?:not running|down|gone|stopped)|"
         r"stop(?:s|ped|ping)?(?! (?:processing|consuming|receiving|sending|polling|writing|reading|working on))|"
         r"scaled? (?:in |down )?to (?:0|zero)|fail(?:s|ed|ing)? to start)")
_WORKLOAD = [
    re.compile(rf"\b(?P<noun>{_NOUN})\b[^.;,]{{0,40}}?\b(?P<verb>{_VERB})\b", re.I),
    re.compile(rf"\b(?P<verb>{_VERB})\b[^.;]{{0,20}}?\b(?:the |all |every |its )?(?:\S+ )?(?P<noun>{_NOUN})\b", re.I),
]
_ABSENCE = re.compile(
    r"\b(?:no|zero|0|never|without any|not a single|none of the)\b(?! longer\b| inbound\b| outbound\b)"
    r"\s+(?P<what>(?:[\w'\-/]+\s+){0,4}?(?:log|logs|entries|entry|lines?|errors?|events?|messages?|"
    r"records?|requests?|invocations?|datapoints?|jobs?|calls?|exceptions?|failures?|retries?))\b", re.I)
_CHANGE = [
    re.compile(r"\bfrom\s+(?P<before>[^\s,;]+(?:\s?[a-z%]{1,3})?)\s+(?:\w+\s){0,2}?to\s+(?P<after>[^\s,;]+)", re.I),
    re.compile(r"(?P<after>[^\s,;]+)\s+instead of\s+(?:\w+\s){0,2}?(?P<before>[^\s,;]+)", re.I),
]
_TIME = re.compile(r"\b(\d{4}-\d{2}-\d{2}[t ])?(\d{2}:\d{2}:\d{2})z?\b", re.I)


def sentences(text: str) -> list[str]:
    """Sentences, keeping the closing punctuation. Does not split inside a
    number (3.00), an identifier (worker.py) or parentheses."""
    out, buf, depth = [], [], 0
    s = (text or "").strip()
    for i, ch in enumerate(s):
        buf.append(ch)
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch in ".!?" and depth == 0 and (i + 1 == len(s) or (s[i + 1] == " " and (i + 2 >= len(s) or s[i + 2].isupper()))):
            out.append("".join(buf).strip())
            buf = []
    if "".join(buf).strip():
        out.append("".join(buf).strip())
    return out


def clauses(sentence: str) -> list[tuple[str, str]]:
    """(separator before it, clause) pairs: split at top-level commas,
    semicolons and dashes, never inside parentheses or quotes."""
    parts: list[tuple[str, str]] = []
    buf, depth, quote, sep = [], 0, None, ""
    i, s = 0, sentence
    while i < len(s):
        ch = s[i]
        if quote:
            buf.append(ch)
            if ch == quote or (quote == "'" and ch == "’"):
                quote = None
            i += 1
            continue
        if ch in "\"“" or (ch in "'‘" and (i == 0 or not s[i - 1].isalnum())):
            quote = "\"" if ch in "\"“" else "'"
            buf.append(ch)
            i += 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        if depth == 0:
            for mark in (", ", "; ", " — ", " - ", "—"):
                if s.startswith(mark, i):
                    parts.append((sep, "".join(buf)))
                    buf, sep = [], mark
                    i += len(mark)
                    break
            else:
                buf.append(ch)
                i += 1
            continue
        buf.append(ch)
        i += 1
    parts.append((sep, "".join(buf)))
    return [(a, b) for a, b in parts if b.strip()]


_GENERIC = re.compile(r"^(?:the |any |new )?(?:log|logs|entries|entry|lines?|errors?|events?|messages?|records?|"
                      r"requests?|invocations?|datapoints?|jobs?|calls?|exceptions?|failures?|retries?)$", re.I)


def _what(raw: str) -> str:
    """What is missing, without a trailing 'in (the) logs'."""
    m = re.match(r"(.+?)\s+in\s+(?:the\s+)?(?:\w+\s+)?(?:logs?|log lines)$", raw.strip(), re.I)
    return m.group(1) if m else raw


def _specific(raw: str) -> bool:
    return not _GENERIC.match(_what(raw).strip())


def specific(what: str) -> bool:
    return bool(what) and not _GENERIC.match(what.strip())


def _unquoted(text: str) -> str:
    return _QUOTED.sub(lambda m: m.group(1) + " " * len(m.group(2)) + m.group(3), text)


def classify(text: str, has_fact) -> tuple[str, str, dict]:
    """(kind, subject, params) for one clause. `has_fact(text)` says whether
    it carries a value the fetched data could hold."""
    bare = _unquoted(text)
    for rx in _WORKLOAD:
        m = rx.search(bare)
        if m:
            noun = m.group("noun").lower()
            stem = re.sub(r"(es|s)$", "", noun) if noun not in ("process", "processes") else "process"
            return WORKLOAD, stem, {"verb": m.group("verb").lower()}
    found = list(_ABSENCE.finditer(bare))
    if found:
        q = _QUOTED.search(text)
        # The most specific absence in the clause: one that names what is
        # missing ('processed job', ProvisionedThroughputExceeded), not just
        # a bare noun ("0 datapoints").
        m = next((x for x in found if _specific(x.group("what"))), found[0])
        what = (q.group(2) if q and q.start() >= m.start() - 1 else _what(m.group("what"))).strip().lower()
        params: dict = {}
        for word, key in (("after|since", "after"), ("before|until|prior to", "before")):
            t = re.search(rf"\b(?:{word})\b[^.;]{{0,30}}?{_TIME.pattern}", text, re.I)
            if t:
                params[key] = (t.group(1) or "") + t.group(2)
        if re.search(r"\b(baseline|before|prior|earlier|previous|until)\b", text, re.I) and "before" not in params:
            params["scope"] = "before"
        if re.search(r"\b(datapoints?|metric|metrics)\b", m.group(0), re.I):
            params["scope"] = "metric"
        return ABSENCE, what, params
    for rx in _CHANGE:
        m = rx.search(bare)
        if m:
            return CHANGE, "", {"before": m.group("before").strip(".").lower(),
                                "after": m.group("after").strip(".").lower()}
    if has_fact(text):
        return FACT, "", {}
    return INFERENCE, "", {}


def extract(report: dict, has_fact) -> list[Claim]:
    out: list[Claim] = []
    for si, sent in enumerate(sentences(str(report.get("root_cause") or ""))):
        for ci, (_sep, cl) in enumerate(clauses(sent)):
            kind, subj, params = classify(cl, has_fact)
            out.append(Claim(cl.strip().rstrip("."), kind, "root_cause", si, sent, subj,
                             {**params, "clause": ci}))
    for ei, ev in enumerate(report.get("evidence") or []):
        if not isinstance(ev, str) or not ev.strip():
            continue
        kind, subj, params = classify(ev, has_fact)
        out.append(Claim(ev.strip(), kind, "evidence", ei, ev, subj, params))
    return out

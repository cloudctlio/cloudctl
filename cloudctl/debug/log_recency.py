"""Which log lines are still happening, and which have stopped?

A log window (an hour by default) can hold an earlier problem that has since
been fixed: errors that ran for a while and then stopped. Shown to the model
next to the current lines, with nothing to tell them apart, they read as part
of the incident, and the diagnosis blames them too.

A line shape (template) has stopped when, since its last occurrence, either

* its own log group kept logging other lines for longer than the shape's
  normal gap (the component kept running, and this no longer happens), or
* nothing in it recurred while the system as a whole kept logging, for longer
  than ``STALE_S`` and than the shape's normal gap (the component went quiet,
  so its last lines are from earlier, not from now).

"Normal gap" scales with how often the shape recurred, so a rare line is not
called stopped just because it is rare. Generic: it reads only times, log
groups and line shapes, never what a line says.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

STALE_S = 300   # quiet this long while the system kept logging: not happening now
GAP_S = 90      # its own group kept logging this long without it: it stopped

_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# hex-looking ids >=6 chars with at least one letter (plain words and numbers
# are untouched, short trace ids and shas still normalize)
_HEX_RE = re.compile(r"\b(?=[0-9a-f]*[a-f])[0-9a-f]{6,}\b")
_NUM_RE = re.compile(r"\b\d+(?:\.\d+)?\b")


def template_of(msg: str) -> str:
    """The line's shape: variable parts (uuids, hex ids, numbers) replaced."""
    t = _UUID_RE.sub("<v>", str(msg)[:400])
    t = _HEX_RE.sub("<v>", t)
    t = _NUM_RE.sub("<v>", t)
    return t[:200]


def _ts(s: object) -> datetime | None:
    if not s:
        return None
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _group(evt: dict) -> str:
    return str(evt.get("_group") or evt.get("source") or "")


def line_shapes(events: list[dict], now: datetime | None = None) -> dict[tuple[str, str], dict]:
    """{(group, template): {count, first, last, stopped, why}} over ``events``
    (dicts with ``time``, ``event`` and ``_group`` or ``source``). ``now``
    defaults to the newest line seen anywhere, so a recording replays the same."""
    shapes: dict[tuple[str, str], dict] = {}
    newest_in: dict[str, datetime] = {}
    newest = None
    for evt in events:
        t = _ts(evt.get("time"))
        msg = str(evt.get("event") or "").strip()
        if t is None or not msg:
            continue
        g = _group(evt)
        newest_in[g] = max(newest_in.get(g, t), t)
        newest = t if newest is None else max(newest, t)
        s = shapes.setdefault((g, template_of(msg)), {"count": 0, "first": t, "last": t})
        s["count"] += 1
        s["first"], s["last"] = min(s["first"], t), max(s["last"], t)
    ref = now or newest
    for (g, _), s in shapes.items():
        n = s["count"]
        every = (s["last"] - s["first"]).total_seconds() / (n - 1) if n > 1 else 0.0
        group_went_on = (newest_in[g] - s["last"]).total_seconds()
        quiet = (ref - s["last"]).total_seconds() if ref else 0.0
        s["stopped"], s["why"] = False, ""
        if group_went_on > max(GAP_S, 3 * every):
            s["stopped"] = True
            s["why"] = (f"last seen {s['last']:%H:%M:%SZ}; its log kept going for "
                        f"{group_went_on / 60:.0f} more min without it")
        elif quiet > max(STALE_S, 3 * every):
            s["stopped"] = True
            s["why"] = (f"last seen {s['last']:%H:%M:%SZ}, {quiet / 60:.0f} min before the newest "
                        "log line; it has not happened since")
    return shapes


def split_stopped(events: list[dict], now: datetime | None = None
                  ) -> tuple[list[dict], list[dict], dict[tuple[str, str], dict]]:
    """(current events, stopped events, shapes). Events without a time are
    kept as current: nothing shows they stopped."""
    shapes = line_shapes(events, now)
    cur, old = [], []
    for evt in events:
        s = shapes.get((_group(evt), template_of(str(evt.get("event") or "").strip())))
        (old if s and s["stopped"] else cur).append(evt)
    return cur, old, shapes


def stopped_templates(shapes: dict[tuple[str, str], dict]) -> dict[str, str]:
    """{template: why} for shapes that stopped in every group they appear in."""
    by_t: dict[str, list[dict]] = {}
    for (_, t), s in shapes.items():
        by_t.setdefault(t, []).append(s)
    return {t: max(ss, key=lambda s: s["last"])["why"]
            for t, ss in by_t.items() if all(s["stopped"] for s in ss)}

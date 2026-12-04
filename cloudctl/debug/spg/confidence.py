"""Let the engine's proof settle what the investigation left open.

The investigator scores confidence on what its branches confirmed. When two
hypotheses both still stand, it lowers confidence ("unresolved"), and when
the chosen cause has no confirmed prediction while a rival does, it lowers
it to LOW. Both rules are about one thing: nothing independent separated the
chosen cause from the others.

The Setting Provenance Graph can be that independent check. It proves, from
the IaC against a healthy baseline, that a named setting changed (exists),
that nothing else explains the symptom better (explain_away), and that the
changed resource is on the symptom's path (path). When one of its proven
changes is the very change the root cause names (the same setting, with the
bad value the root cause cites), the contest is settled, so the steps those
two rules took off are given back. Nothing else is touched: a doubt raised
by the falsification pass, a refuted prediction, or claims that could not be
traced to fetched data still lower confidence exactly as before.
"""

from __future__ import annotations

import re

_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
_LEVEL = {v: k for k, v in _ORDER.items()}
_SETTLED_BY_PROOF = ("two hypotheses retain", "winning hypothesis has no confirmed prediction")


def _changed_parts(before, after) -> tuple[str, str]:
    """The part of each value that differs: '.../receipts/*' vs
    '.../invoices/*' gives ('receipts', 'invoices')."""
    b = str(before if before is not None else "").strip().strip('"').lower()
    a = str(after if after is not None else "").strip().strip('"').lower()
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    j = 0
    while j < min(len(a), len(b)) - i and a[-1 - j] == b[-1 - j]:
        j += 1
    bs, as_ = b[i:len(b) - j], a[i:len(a) - j]
    # Widen a cut that falls inside a number or word, so '30' -> '3' compares
    # '30' with '3', not '0' with ''.
    while i > 0 and (b[i - 1:i].isalnum() and (bs[:1].isalnum() or as_[:1].isalnum() or not bs or not as_)):
        i -= 1
        bs, as_ = b[i:len(b) - j], a[i:len(a) - j]
    while j > 0 and (b[len(b) - j:len(b) - j + 1].isalnum()
                     and (bs[-1:].isalnum() or as_[-1:].isalnum() or not bs or not as_)):
        j -= 1
        bs, as_ = b[i:len(b) - j], a[i:len(a) - j]
    return bs.strip(" ./*:-_"), as_.strip(" ./*:-_")


def _mentions(text: str, value: str) -> bool:
    if not value:
        return False
    return re.search(r"(?<![\w.])" + re.escape(value) + r"(?![\w])", text) is not None \
        or re.search(r"(?<![\w.])" + re.escape(value) + r"(?=[a-z]{1,2}\b)", text) is not None


def _setting_words(setting: str) -> list[str]:
    leaf = re.split(r"[.\[]", str(setting or ""))[-1]
    return [w for w in re.split(r"[_\W]+", leaf.lower()) if len(w) >= 4]


def agreeing_changes(root_cause: str, spg: dict) -> list[dict]:
    """The proven changes that are the change the root cause names. A change
    agrees when the root cause names its resource, cites its new (bad) value,
    and cites either its old value or the setting's name."""
    rc = (root_cause or "").lower()
    if not rc or not isinstance(spg, dict):
        return []
    proven = {v.get("claim_id") for v in spg.get("verdicts") or [] if str(v.get("status")).lower() == "verified"}
    delta_ids = {d for c in spg.get("claims") or [] if c.get("id") in proven for d in c.get("delta_ids") or []}
    out = []
    for d in spg.get("deltas") or []:
        if d.get("id") not in delta_ids:
            continue
        old, new = _changed_parts(d.get("before"), d.get("after"))
        if not new or (len(new) < 2 and not new.isdigit()) or not _mentions(rc, new):
            continue
        # ... and it must be about the same resource: a word of the block's
        # name (enrich, worker_https -> worker) appears in the root cause.
        name = str(d.get("address") or "").split(".")[-1]
        if not any(w in rc for w in re.split(r"[_\W]+", name.lower()) if len(w) >= 4):
            continue
        if _mentions(rc, old) or any(w in rc for w in _setting_words(d.get("setting"))):
            out.append({"address": d.get("address"), "setting": d.get("setting"),
                        "before": d.get("before"), "after": d.get("after"),
                        "file": d.get("file"), "line": d.get("line")})
    return out


def apply(report: dict, spg: dict | None) -> dict | None:
    """Give back the steps the contest rules took off when the engine proved
    the change the root cause names. Records what it did in
    report["spg_confidence"]; returns that record, or None when the engine
    proved nothing the root cause names."""
    if not isinstance(report, dict) or not isinstance(spg, dict) or spg.get("error"):
        return None
    agree = agreeing_changes(str(report.get("root_cause") or ""), spg)
    if not agree:
        return None
    rec = {"agrees": agree, "raised": 0}
    note = str(report.get("confidence_calibration") or "")
    steps = int(report.get("confidence_calibration_steps") or 0)
    if steps > 0 and note.startswith(_SETTLED_BY_PROOF):
        cur = _ORDER.get(report.get("confidence"), 0)
        new = min(2, cur + steps)
        if new > cur:
            report["confidence"] = _LEVEL[new]
            rec["raised"] = new - cur
            ch = agree[0]
            rec["reason"] = (
                f"Raised from {_LEVEL[cur]} to {_LEVEL[new]}: the IaC history proves the change the "
                f"root cause names ({ch['address']} {ch['setting']}: {ch['before']} -> {ch['after']}), "
                f"which settles what the investigation left open ({note})."
            )
    report["spg_confidence"] = rec
    return rec

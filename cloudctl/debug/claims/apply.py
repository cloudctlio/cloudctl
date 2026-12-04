"""Run the claim checks over a finished report and act on the verdicts.

  refuted, in the root cause   the clause is taken out of the root cause (a
                               sentence that opens with it goes with it); if
                               it is the root cause's opening claim, the text
                               stays and confidence goes to LOW
  refuted, in the evidence     the item leaves the evidence for
                               report["refuted_claims"]
  unbacked workload or absence the evidence item moves to
  claim                        report["unverified_claims"]; a root-cause
                               clause stays and is listed there too
                               (an unbacked fact is left to the provenance
                               pass, which already flags and weighs it)
  confidence                   one step down when anything was refuted, and
                               one step down for unbacked workload or absence
                               claims in the root cause, unless the
                               untraced-claims rule already took that step

Everything is recorded in report["claim_checks"], and every read a check made
is added to the fetched data under a "claim_check:" key."""

from __future__ import annotations

from datetime import datetime

from cloudctl.debug.claims.check import Corpus, check, has_fact
from cloudctl.debug.claims.extract import clauses, extract, sentences
from cloudctl.debug.claims.model import ABSENCE, REFUTED, UNBACKED, WORKLOAD

_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
_LEVEL = {v: k for k, v in _ORDER.items()}


def _rewrite_root_cause(text: str, refuted: set[tuple[int, int]]) -> tuple[str, list[str], bool]:
    """Root cause without the refuted clauses. Returns (text, removed, head_refuted)."""
    out, removed, head = [], [], False
    for si, sent in enumerate(sentences(text)):
        parts = clauses(sent)
        end = sent.rstrip()[-1] if sent.rstrip()[-1:] in ".!?" else ""
        if (si, 0) in refuted:
            if si == 0:
                head = True
                out.append(sent)
                continue
            removed.append(sent)
            continue
        kept = []
        for ci, (sep, cl) in enumerate(parts):
            if (si, ci) in refuted:
                removed.append(cl.strip().rstrip("."))
            else:
                kept.append((sep, cl))
        if not kept:
            continue
        s = kept[0][1] + "".join(sep + cl for sep, cl in kept[1:])
        s = s.rstrip(" ,;—-")
        if end and not s.endswith(end):
            s = s.rstrip(".!?") + end
        out.append(s.strip())
    return " ".join(out), removed, head


def _unverified(report: dict, text: str) -> None:
    """report["unverified_claims"] stays a list of claim texts (the renderer
    and the root-cause-chain pass already use it); the why is in claim_checks."""
    lst = report.setdefault("unverified_claims", [])
    if text not in lst:
        lst.append(text)


def check_report(report: dict, all_fetched: dict | None = None, reader=None, spg: dict | None = None,
                 window_minutes: int = 60, now: datetime | None = None) -> dict | None:
    """Check every claim in the report; change the report as above. Returns
    report["claim_checks"], or None for a report with no root cause."""
    if not isinstance(report, dict) or not report.get("root_cause"):
        return None
    corpus = Corpus(all_fetched, report)
    results = [check(c, corpus, reader, spg, report, window_minutes, now) for c in extract(report, has_fact)]
    if reader is not None and isinstance(all_fetched, dict):
        all_fetched.update(getattr(reader, "fetched", {}) or {})

    rc_refuted = {(r.claim.index, r.claim.params.get("clause", 0)) for r in results
                  if r.claim.where == "root_cause" and r.status == REFUTED}
    ev_refuted = {r.claim.index: r for r in results if r.claim.where == "evidence" and r.status == REFUTED}
    ev_unbacked = {r.claim.index: r for r in results if r.claim.where == "evidence" and r.status == UNBACKED
                   and r.claim.kind in (WORKLOAD, ABSENCE)}
    rc_unbacked = [r for r in results if r.claim.where == "root_cause" and r.status == UNBACKED
                   and r.claim.kind in (WORKLOAD, ABSENCE)]

    rec: dict = {"reader": getattr(reader, "cloud", None),
                 "checks": [r.to_dict() for r in results]}

    # Root cause.
    old_rc = str(report["root_cause"])
    new_rc, removed, head = _rewrite_root_cause(old_rc, rc_refuted)
    if removed:
        report["root_cause"] = new_rc
        rec["root_cause_before"] = old_rc
        rec["removed_from_root_cause"] = [
            {"text": t, "why": next((r.why for r in results if r.claim.where == "root_cause"
                                     and r.status == REFUTED and r.claim.text in t), "")} for t in removed]

    # Evidence: drop the refuted, move the unbacked, keep indexes right.
    evidence = list(report.get("evidence") or [])
    if ev_refuted or ev_unbacked:
        keep, remap = [], {}
        for i, e in enumerate(evidence):
            if i in ev_refuted:
                report.setdefault("refuted_claims", []).append({"claim": e, "why": ev_refuted[i].why})
            elif i in ev_unbacked:
                _unverified(report, e)
            else:
                remap[i] = len(keep)
                keep.append(e)
        report["evidence"] = keep
        rce = report.get("root_cause_evidence")
        if isinstance(rce, list):
            report["root_cause_evidence"] = [remap[x] if isinstance(x, int) and not isinstance(x, bool) else x
                                             for x in rce if not (isinstance(x, int) and not isinstance(x, bool)
                                                                  and x not in remap)
                                             and not (isinstance(x, str) and x not in keep)]
    for r in rc_unbacked:
        _unverified(report, r.claim.text)

    # Confidence.
    cur = _ORDER.get(str(report.get("confidence") or "").upper())
    if cur is not None:
        new, why = cur, []
        if head:
            new, why = 0, ["the root cause's opening claim is contradicted by what cctl read"]
        elif rc_refuted or ev_refuted:
            new -= 1
            why.append(f"{len(rc_refuted) + len(ev_refuted)} claim(s) contradicted by what cctl read were removed")
        already = "could not be traced" in str(report.get("confidence_override_reason") or "")
        if rc_unbacked and not already and not head:
            new -= 1
            why.append(f"{len(rc_unbacked)} root-cause claim(s) about what stopped or what is missing are not backed by any read")
        new = max(0, new)
        if new < cur:
            report["confidence"] = _LEVEL[new]
            rec["confidence"] = {"from": _LEVEL[cur], "to": _LEVEL[new],
                                 "reason": f"Lowered from {_LEVEL[cur]} to {_LEVEL[new]}: " + "; ".join(why) + "."}
    rec["summary"] = {s: sum(1 for r in results if r.status == s)
                      for s in ("supported", "refuted", "unbacked", "not_checkable")}
    report["claim_checks"] = rec
    return rec

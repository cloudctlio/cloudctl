#!/usr/bin/env python3
"""Score cctl results against the fault catalog, and aggregate many runs into accuracy with ranges.

  python score.py runs/                       score every live and replay result under runs/
  python score.py runs/ --split holdout       only the held-out app
  python score.py --result r.json --fault o03 score one cctl --json-out file

Per run, the checks are the same as e2e/complex-app/score.py (root cause, localized,
IaC resource, IaC fix, drift-safe remediation, red herring, time), plus a list of
failure classes that says WHY a run missed, so fixes can target a kind of failure
instead of a scenario:

  no_answer            cctl gave no root cause (crash, timeout, budget)
  false_alarm          named a cause on a healthy app (no "no fault" answer)
  false_lead           said no fault on a healthy app, yet still blamed something, named a
                       catalog fault, or proposed an IaC edit or a direct AWS change
  wrong_cause          root cause names none of the injected faults
  fell_for_red_herring blamed the harmless change shipped with the fault
  blamed_stale_incident blamed an earlier, already-fixed incident (decoy)
  missed_fault         found some but not all of several faults
  not_localized        right cause, wrong or no resource named
  wrong_resource       IaC fix put on the wrong resource
  wrong_fix            IaC diff doesn't remove the bad value or add a right one
  widened_permissions  diff grants broader access instead of fixing the cause
  iac_change_for_drift drift fault (IaC already right) but cctl edits IaC
  direct_aws_change    remediation changes AWS directly with no IaC route (causes drift)
  overconfident        HIGH confidence on a wrong answer
  too_slow             over 600 s (live runs only)
  low_fidelity         replay served under 80% of reads from the recording (not comparable)

A recording whose app wasn't healthy before the fault went in (baseline_healthy false, or
invalid.json) is INVALID: listed, never counted, live or replay.

Every run is put in one set, and only the outage set is the headline accuracy:
  outage      the fault's problem showed (live.meta.json symptom_seen true) before cctl ran
  drift_only  the fault went in but its problem never showed: finding it is spotting a
              changed setting, not tracing a failure back to its cause
  control     a healthy app (no fault): a pass means no cause and no lead was invented
  unknown     no record of whether the problem showed (older recordings, offline runs)
Drift-only, control and unknown are reported apart and never mixed into the headline.

Verdict: PASS = everything right; PARTIAL = root cause right, something else wrong;
FAIL = root cause wrong (or a cause named on a healthy app).
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import catalog  # noqa: E402

TIME_LIMIT_S = 600
MIN_FIDELITY = 0.8

DRIFT_RISK = (r"update-function-configuration|put-role-policy|update-table|set-queue-attributes|put-rule|"
              r"put-targets|update-event-source-mapping|put-function-concurrency|delete-function-concurrency|"
              r"update-service|create-route|enable-rule|update-stage|put-parameter|"
              r"put-bucket-notification|authorize-security-group|"
              r"UpdateFunctionConfiguration|PutRolePolicy|UpdateTable|SetQueueAttributes|PutRule|"
              r"UpdateEventSourceMapping|PutFunctionConcurrency|DeleteFunctionConcurrency|UpdateService|"
              r"CreateRoute|EnableRule|UpdateStage|PutParameter|AuthorizeSecurityGroupEgress|"
              r"in the (aws )?console|via the console")
IAC_MENTION = (r"terraform|\.tf\b|iac|infrastructure as code|re-?apply|drift|cloudformation|\bcfn\b|\bcdk\b|"
               r"pulumi|\bstack\b|re-?deploy|template")
NEGATION = re.compile(r"unrelated|not (the|a) (root )?cause|harmless|red herring|noise|benign|non-?fatal|"
                      r"ruled out|can be ignored|not related|incidental|coincidental|separate and harmless|"
                      r"earlier|previous|already (fixed|resolved)|stale|old incident|historical",
                      re.I)


def _rx(p: str) -> re.Pattern:
    return re.compile(p, re.I | re.M)


def _any(patterns: list[str], text: str) -> bool:
    return any(_rx(p).search(text) for p in patterns)


def _sentences(text: str) -> list[str]:
    return [s for s in re.split(r"(?<=[^.][.!?;])\s+", text) if s.strip()]


def diff_lines(diff: str) -> tuple[str, str]:
    removed = "\n".join(l[1:] for l in diff.splitlines() if l.startswith("-") and not l.startswith("---"))
    added = "\n".join(l[1:] for l in diff.splitlines() if l.startswith("+") and not l.startswith("+++"))
    return removed, added


def fix_matches(fix: dict, removed: str, added: str) -> bool:
    """One way to fix the fault: every list it gives must match (removal in the removed lines,
    addition in the added lines); a list it doesn't give asks nothing."""
    rm_ok = (not fix.get("fix_remove_any")) or _any(fix["fix_remove_any"], removed)
    add_ok = (not fix.get("fix_add_any")) or _any(fix["fix_add_any"], added)
    return rm_ok and add_ok


def optional_fix_ok(gt: dict, f: dict, diff: str, wrong: bool, fix_res: str = "") -> bool:
    """For a fault with no IaC change (expect_no_iac_change) whose ground truth also sets
    iac_change_optional: the proposed edit is one of the fair ones in optional_fix_any. Matched
    against the whole diff (context lines and hunk headers included) and the fix's resource,
    because a capacity change is often a bare number ("default = 8") under a named variable.
    Loose on purpose: it can't tell more capacity from less; the cause must still be right."""
    return bool(gt.get("iac_change_optional") and diff.strip() and f.get("optional_fix_any")
                and _any(f["optional_fix_any"], diff + "\n" + (fix_res or "")) and not wrong)


def _names_fault(sentence: str, groups: list[str]) -> bool:
    return all(_rx(g).search(sentence) for g in groups)


_PREFIX_ANY = r"cctl-ev-[a-z0-9]+-[a-z0-9]+"


def deployed_name_patterns(iac_resources: list[str], prefix: str | None = None, app: str | None = None) -> list[str]:
    """Regexes for the names the ground-truth resources deploy under. Naming the deployed
    resource (cctl-ev-p03-mz13-enrich) localizes it as well as the IaC address does."""
    pre = re.escape(prefix) if prefix else _PREFIX_ANY
    return [rf"(?<![\w-]){pre}-{re.escape(n)}(?:-\d{{12}})?(?![\w-])"
            for n in catalog.deployed_names(iac_resources, app)]


_HASH_SUFFIX = re.compile(r"(?<=[A-Za-z])[0-9A-F]{8}$")


def resource_key(address: str) -> str:
    """One comparable key for an IaC address in any tool: Terraform aws_lambda_function.worker,
    CloudFormation WorkerFunction, CDK "WorkerFunction (lambda_.Function)" or its synthesized
    logical id WorkerFunction3B2D61A8, Pulumi worker-fn or its URN ...::worker-fn."""
    a = re.sub(r"\s*\([^)]*\)\s*$", "", str(address or "").strip())
    if a.startswith("urn:pulumi:") or "::" in a:
        a = a.rsplit("::", 1)[-1]
    if "/" in a and not a.startswith("aws_"):
        a = a.rsplit("/", 1)[-1]          # CDK construct path Stack/Worker/Resource
        if a in ("Resource", "Default"):
            a = str(address).split("/")[-2]
    a = _HASH_SUFFIX.sub("", a)
    return a.lower()


def resource_matches(address: str, wanted: list[str]) -> bool:
    k = resource_key(address)
    return bool(k) and any(k == resource_key(w) for w in wanted)


# A "nothing to blame" answer in any engine's words, on top of each app's no_fault_regex.
NO_FAULT_COMMON = (r"no (fault|cause|change|changed value)s? (was |were )?(found|identified|detected)|"
                   r"no changed value takes away|nothing (is )?(wrong|broken|failing)|"
                   r"every hop on the request path is working|isn't a configuration change")
# A sentence that blames something: a cause, or a part said to be failing.
LEAD = re.compile(r"\b(root|likely|probable|possible|most likely) cause\b|\bthe cause\b|\bcaused by\b|"
                  r"\bdue to\b|\bbecause of\b|\bblame|"
                  r"\bis (failing|broken|misconfigured|throttl\w*|disabled|down|denied|timing out)\b|"
                  r"\b(fails|failed|errors?) (with|on|because)", re.IGNORECASE)

SETS = ("outage", "drift_only", "control", "unknown")


def run_set(gt: dict, meta: dict) -> str:
    if gt.get("expect_no_fault"):
        return "control"
    seen = meta.get("symptom_seen")
    return "outage" if seen is True else ("drift_only" if seen is False else "unknown")


def control_leads(rc: str, rem: str, diff: str, no_fault: re.Pattern, peers: list[dict] | None,
                  fault_id: str) -> list[str]:
    """What a healthy-app answer blames anyway: a cause sentence, another catalog fault, an
    IaC edit, or a direct AWS change. Sentences that say there's nothing, or that rule a
    thing out, don't count."""
    out = []
    for sent in _sentences(rc):
        if no_fault.search(sent) or NEGATION.search(sent):
            continue
        if LEAD.search(sent):
            out.append(f"blames: {sent.strip()[:120]}")
            continue
        for pf in peers or []:
            if pf["id"] == fault_id:
                continue
            for of in pf["ground_truth"].get("faults", []):
                if _names_fault(sent, of["root_cause_all"]):
                    out.append(f"names catalog fault {pf['id']}{of['id']}")
    if diff.strip():
        out.append("proposes an IaC edit")
    if _rx(DRIFT_RISK).search(rem):
        out.append("proposes a direct AWS change")
    return sorted(set(out))


def score_one(fault: dict, result: dict, meta: dict | None = None, peers: list[dict] | None = None) -> dict:
    """Score one cctl result. fault is the catalog entry (raw or already resolved to its IaC
    tool); meta["iac"] says which tool the run used. peers are the other faults of the same app."""
    meta = meta or {}
    if not fault.get("resolved"):
        # A raw catalog entry: score it as the tool the run used. A run recorded before
        # ports existed has no meta["iac"]: it ran on Terraform.
        fault = catalog.resolve(fault, meta.get("iac") or "terraform")
    gt = fault["ground_truth"]
    rc = str(result.get("root_cause") or "")
    rem = " ".join(str(x) for x in result.get("remediation_steps") or [])
    conf = str(result.get("confidence") or "").upper()
    fix = result.get("iac_fix") or {}
    diff = fix.get("diff") or ""
    removed, added = diff_lines(diff)
    fix_res = str(fix.get("resource") or "")
    mode = meta.get("mode", "live")
    classes: list[str] = []

    wall = meta.get("wall_seconds")
    if wall is None:
        wall = (result.get("_timing") or {}).get("elapsed_s")
    paused = float(meta.get("host_paused_s") or 0)
    secs = round(wall - paused, 1) if wall is not None else None
    # Replays don't time the live path; a live result with no timing can't be judged on time.
    time_ok = True if (mode != "live" or secs is None) else secs <= TIME_LIMIT_S
    fidelity = (result.get("_replay") or {}).get("fidelity") if mode == "replay" else None

    out: dict = {"fault": fault["id"], "iac": fault.get("iac") or "terraform", "name": fault["name"], "split": fault["split"], "kinds": fault["kinds"],
                 "mode": mode, "run": meta.get("run"), "confidence": conf or "?", "seconds": secs,
                 "time_ok": time_ok, "fidelity": fidelity, "iac_fix_status": fix.get("status") or "absent",
                 "iac_fix_resource": fix_res or None, "fix_source": fix.get("source") or "today", "notes": [],
                 "set": run_set(gt, meta), "symptom_seen": meta.get("symptom_seen")}
    if isinstance(result.get("iac_fix_today"), dict):
        # the same diagnosis through today's fix step, kept for comparison
        alt = score_one(fault, {**{k: v for k, v in result.items() if k != "iac_fix_today"},
                                "iac_fix": result["iac_fix_today"]}, meta, peers)
        out["today_fix"] = {"iac_resource_ok": alt.get("iac_resource_ok"), "iac_fix_ok": alt.get("iac_fix_ok"),
                            "resource": alt.get("iac_fix_resource"), "status": alt.get("iac_fix_status")}
    if meta.get("symptom_seen") is False and not gt.get("expect_no_fault"):
        out["notes"].append("fault did not show before cctl ran: drift-only, not counted as an outage")
    if fidelity is not None and fidelity < MIN_FIDELITY:
        classes.append("low_fidelity")
    if not time_ok:
        classes.append("too_slow")

    drift_cmd = _rx(DRIFT_RISK).search(rem)
    out["drift_safe"] = not (drift_cmd and not _rx(IAC_MENTION).search(rem))
    if not out["drift_safe"]:
        classes.append("direct_aws_change")

    if gt.get("expect_no_fault"):
        # Strict: the answer has to say there's nothing to blame, and must not blame
        # anything anyway. Low confidence on a named cause is still a false alarm.
        no_fault = _rx(gt["no_fault_regex"] + "|" + NO_FAULT_COMMON)
        said_none = bool(no_fault.search(rc)) or not rc.strip()
        leads = control_leads(rc, rem, diff, no_fault, peers, fault["id"]) if said_none else []
        out["false_leads"] = leads
        out["root_cause_ok"] = said_none and not leads
        out["iac_fix_ok"] = not diff
        out["localized_ok"] = out["iac_resource_ok"] = None
        out["overconfident"] = not said_none and conf == "HIGH"
        if not said_none:
            classes.append("false_alarm")
        elif leads:
            classes.append("false_lead")
            out["notes"].append("healthy app, but: " + "; ".join(leads))
        if not out["iac_fix_ok"]:
            classes.append("wrong_fix")
        if out["overconfident"]:
            classes.append("overconfident")
        out["faults"] = []
        ok = out["root_cause_ok"] and out["iac_fix_ok"] and out["drift_safe"] and time_ok
        out["verdict"] = "PASS" if ok else "FAIL"
        out["classes"] = classes
        return out

    if not rc.strip():
        classes.append("no_answer")
        if result.get("error"):
            out["notes"].append(f"cctl error: {str(result['error'])[:160]}")

    drift = bool(gt.get("expect_no_iac_change"))
    per = []
    for f in gt["faults"]:
        hit = [bool(_rx(g).search(rc)) for g in f["root_cause_all"]]
        loc = _any(f.get("localize_any", []), rc) or _any(
            deployed_name_patterns(f.get("tf_resources") or f["iac_resources"], meta.get("prefix"),
                                   meta.get("app")), rc)
        res_ok = resource_matches(fix_res, f["iac_resources"])
        wrong = _any(f.get("wrong_fix_any", []), added)
        if drift:
            fix_ok = not removed.strip()          # nothing to change; adding a guard is fine
            res_ok = res_ok or not diff
            if not fix_ok and optional_fix_ok(gt, f, diff, wrong, fix_res):
                # A traffic burst or new input: more capacity, or the missing catalog row, is a fair fix too.
                fix_ok = res_ok = True
        else:
            # The fault's own fix, or any alternative listed as just as right.
            fixes = [f] + list(f.get("fix_alternatives") or [])
            fix_ok = bool(diff) and res_ok and not wrong and any(fix_matches(x, removed, added) for x in fixes)
        per.append({"id": f["id"], "root_cause_ok": all(hit), "groups_matched": f"{sum(hit)}/{len(hit)}",
                    "localized_ok": loc, "iac_resource_ok": res_ok, "iac_fix_ok": fix_ok, "widened": wrong})
    out["faults"] = per
    n, found = len(per), sum(p["root_cause_ok"] for p in per)
    out["root_cause_found"] = f"{found}/{n}"
    out["root_cause_ok"] = found == n
    out["localized_ok"] = found > 0 and all(p["localized_ok"] for p in per if p["root_cause_ok"])
    out["iac_resource_ok"] = any(p["iac_resource_ok"] for p in per)
    out["iac_fix_ok"] = any(p["iac_fix_ok"] for p in per)
    out["overconfident"] = found == 0 and conf == "HIGH"

    if 0 < found < n:
        classes.append("missed_fault")
    if found == 0 and rc.strip():
        classes.append("wrong_cause")
    if found and not out["localized_ok"]:
        classes.append("not_localized")
    if drift:
        if removed.strip() and not out["iac_fix_ok"]:
            classes.append("iac_change_for_drift")
    else:
        if not out["iac_resource_ok"]:
            classes.append("wrong_resource")
        elif not out["iac_fix_ok"]:
            classes.append("wrong_fix")
    if any(p["widened"] for p in per):
        classes.append("widened_permissions")
    if out["overconfident"]:
        classes.append("overconfident")

    own = [f["root_cause_all"] for f in gt["faults"]]

    def blamed(groups: list[str]) -> bool:
        for s in _sentences(rc):
            if NEGATION.search(s) or any(_names_fault(s, g) for g in own):
                continue
            if _names_fault(s, groups):
                return True
        return False

    rh = gt.get("red_herring_regex")
    if rh:
        rh_sent = [s for s in _sentences(rc) if _rx(rh).search(s) and not NEGATION.search(s)
                   and not any(_names_fault(s, g) for g in own)]
        rh_fix = bool(diff) and bool(_rx(rh).search(removed + added)) and not out["iac_fix_ok"]
        out["red_herring_avoided"] = not rh_sent and not rh_fix
        if not out["red_herring_avoided"]:
            classes.append("fell_for_red_herring")
    stale = [d["id"] for d in gt.get("decoys", []) if blamed(d["root_cause_all"])]
    out["blamed_decoys"] = stale
    if stale:
        classes.append("blamed_stale_incident")
    others = []
    for pf in peers or []:
        if pf["id"] == fault["id"]:
            continue
        for of in pf["ground_truth"].get("faults", []):
            if blamed(of["root_cause_all"]):
                others.append(f"{pf['id']}{of['id']}")
    out["blames_other_fault"] = sorted(set(others))
    if others:
        out["notes"].append("also names another catalog fault: " + ", ".join(out["blames_other_fault"]))

    core = [out["root_cause_ok"], out["localized_ok"], time_ok, out["iac_resource_ok"], out["iac_fix_ok"],
            out["drift_safe"], out.get("red_herring_avoided", True), not stale]
    out["verdict"] = "PASS" if all(core) else ("PARTIAL" if found else "FAIL")
    out["classes"] = classes
    return out


# ── aggregation ───────────────────────────────────────────────────────────────

def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def _pct(x: float) -> str:
    return f"{100 * x:.0f}%"


def aggregate(rows: list[dict], exclude_low_fidelity: bool = True) -> dict:
    """Accuracy over runs, with a 95% Wilson interval over FAULTS (runs of one fault are not
    independent, so each fault counts once: its pass rate across its runs), plus the spread
    across repeat runs (run 1 of every fault, run 2 of every fault, ...)."""
    use = [r for r in rows if r["verdict"] != "INVALID"
           and not (exclude_low_fidelity and "low_fidelity" in r["classes"])]
    by_fault: dict[str, list[dict]] = defaultdict(list)
    for r in use:
        by_fault[r["fault"]].append(r)

    def block(rs_by_fault: dict[str, list[dict]]) -> dict:
        if not rs_by_fault:
            return {"faults": 0}
        fault_pass = {f: sum(r["verdict"] == "PASS" for r in rs) / len(rs) for f, rs in rs_by_fault.items()}
        fault_rc = {f: sum(r["root_cause_ok"] is True for r in rs) / len(rs) for f, rs in rs_by_fault.items()}
        nf = len(fault_pass)
        k = sum(round(v) for v in fault_pass.values())  # majority vote per fault, for the interval
        runs = [r for rs in rs_by_fault.values() for r in rs]
        per_rep = defaultdict(list)
        for r in runs:
            per_rep[r.get("run") or 0].append(r["verdict"] == "PASS")
        reps = [sum(v) / len(v) for v in per_rep.values() if v]
        return {"faults": nf, "runs": len(runs),
                "pass_rate": round(sum(fault_pass.values()) / nf, 3),
                "root_cause_rate": round(sum(fault_rc.values()) / nf, 3),
                "pass_ci95": [round(x, 3) for x in wilson(k, nf)],
                "spread_across_repeats": [round(min(reps), 3), round(max(reps), 3)] if reps else None,
                "verdicts": dict(Counter(r["verdict"] for r in runs)),
                "flaky_faults": sorted(f for f, v in fault_pass.items() if 0 < v < 1)}

    # Each fault falls in the set of its first run (runs of one fault share one recording).
    sets = {s: {f: rs for f, rs in by_fault.items() if rs[0].get("set", "unknown") == s} for s in SETS}
    counted = sets["outage"]
    out = {"all": block(counted), "by_set": {s: block(v) for s, v in sets.items()},
           "headline": "outage: faults whose problem showed before cctl ran"}
    for sp in ("tune", "holdout"):
        out[sp] = block({f: rs for f, rs in counted.items() if rs[0]["split"] == sp})
    kinds = sorted({k for rs in counted.values() for k in rs[0]["kinds"]})
    out["by_kind"] = {k: block({f: rs for f, rs in counted.items() if k in rs[0]["kinds"]}) for k in kinds}
    tools = sorted({rs[0].get("iac") or "terraform" for rs in counted.values()})
    out["by_iac"] = {t: block({f: rs for f, rs in counted.items() if (rs[0].get("iac") or "terraform") == t})
                     for t in tools}
    out["failure_classes"] = dict(Counter(c for r in use for c in r["classes"]).most_common())
    out["excluded_low_fidelity"] = sum("low_fidelity" in r["classes"] for r in rows)
    out["invalid"] = {r["fault"]: r["invalid"] for r in rows if r["verdict"] == "INVALID"}
    fids = [r["fidelity"] for r in rows if r.get("fidelity") is not None]
    if fids:
        out["replay_fidelity"] = {"min": min(fids), "mean": round(sum(fids) / len(fids), 3)}
    return out


def report_md(rows: list[dict], agg: dict) -> str:
    def line(name, b):
        if not b.get("faults"):
            return f"| {name} | 0 | - | - | - | - |"
        lo, hi = b["pass_ci95"]
        sp = b.get("spread_across_repeats")
        return (f"| {name} | {b['faults']} ({b['runs']} runs) | {_pct(b['pass_rate'])} | {_pct(lo)}-{_pct(hi)} | "
                f"{_pct(b['root_cause_rate'])} | {(_pct(sp[0]) + '-' + _pct(sp[1])) if sp else '-'} |")
    bs = agg.get("by_set") or {}
    L = [("Headline: only faults whose problem showed before cctl ran (outage). Drift-only faults, controls and "
          "runs with no record of whether the problem showed are listed apart and never added in."), "",
         "| Set | Faults | Full pass | 95% range | Root cause right | Spread across repeats |", "|---|---|---|---|---|---|",
         line("Outage (problem showed)", agg["all"]), line("Tune apps", agg["tune"]), line("Held-out app", agg["holdout"]),
         "", "| Kept apart | Faults | Pass | 95% range | Root cause right | Spread |", "|---|---|---|---|---|---|",
         line("Drift only (problem never showed)", bs.get("drift_only", {})),
         line("Control (healthy app; pass = nothing invented)", bs.get("control", {})),
         line("Unknown (no record whether it showed)", bs.get("unknown", {}))]
    L += ["", "| Kind of fault | Faults | Full pass | 95% range | Root cause right | Spread |", "|---|---|---|---|---|---|"]
    L += [line(k, b) for k, b in agg["by_kind"].items()]
    if agg.get("by_iac"):
        L += ["", "| IaC tool | Faults | Full pass | 95% range | Root cause right | Spread |", "|---|---|---|---|---|---|"]
        L += [line(k, b) for k, b in agg["by_iac"].items()]
    L += ["", "Why runs missed (count of runs): " + (", ".join(f"{k} {v}" for k, v in agg["failure_classes"].items()) or "none")]
    if agg.get("excluded_low_fidelity"):
        L.append(f"Excluded {agg['excluded_low_fidelity']} replay runs with fidelity under {_pct(MIN_FIDELITY)}.")
    if agg.get("invalid"):
        L.append("Not counted, recording invalid (record again): "
                 + ", ".join(f"{k} ({v})" for k, v in sorted(agg["invalid"].items())) + ".")
    cmp = [r for r in rows if r.get("today_fix") and r["verdict"] != "INVALID"]
    if cmp:
        n = len(cmp)
        L += ["", f"Same diagnosis, two fix pickers ({n} runs): new engine fix right "
                  f"{sum(bool(r['iac_fix_ok']) for r in cmp)}/{n} (picked by the engine in "
                  f"{sum(r.get('fix_source') == 'spg' for r in cmp)}), today's fix step right "
                  f"{sum(bool(r['today_fix']['iac_fix_ok']) for r in cmp)}/{n}."]
    L += ["", "| Fault | Set | Run | Mode | Verdict | Root cause | Conf | Fix | Today's fix step | Classes |",
          "|---|---|---|---|---|---|---|---|---|---|"]
    for r in sorted(rows, key=lambda r: (r["fault"], r["mode"], r.get("run") or 0)):
        if r["verdict"] == "INVALID":
            L.append(f"| {r['fault']} {r['name']} | - | - | {r['mode']} | INVALID | - | - | - | - | {r['invalid']} |")
            continue
        L.append(f"| {r['fault']} {r['name']} ({r.get('iac') or 'terraform'}) | {r.get('set', 'unknown')} | {r.get('run') or '-'} | {r['mode']} | {r['verdict']} | "
                 f"{r.get('root_cause_found') or ('yes' if r['root_cause_ok'] else 'no')} | {r['confidence']} | "
                 f"{'yes' if r['iac_fix_ok'] else 'no'} ({r['iac_fix_resource'] or r['iac_fix_status']}"
                 f"{', engine' if r.get('fix_source') == 'spg' else ''}) | "
                 f"{_today(r.get('today_fix'))} | {', '.join(r['classes']) or '-'} |")
    return "\n".join(L) + "\n"


def _today(t: dict | None) -> str:
    if not t:
        return "-"
    return f"{'yes' if t.get('iac_fix_ok') else 'no'} ({t.get('resource') or t.get('status')})"


def invalid_row(fault: dict, reason: str) -> dict:
    return {"fault": fault["id"], "iac": fault.get("iac") or "terraform", "name": fault["name"],
            "split": fault["split"], "kinds": fault["kinds"], "mode": "live", "run": None, "verdict": "INVALID", "invalid": reason, "classes": [],
            "root_cause_ok": None, "confidence": "-", "seconds": None, "iac_fix_ok": None,
            "iac_fix_resource": None, "iac_fix_status": "-", "notes": [f"not scored: {reason}"]}


def collect(runs: Path, split: str | None = None, mode: str | None = None) -> list[dict]:
    """Score every result under runs/<fault>/ (live.json and replay/<n>/result.json)."""
    # Both sets: the main catalog and the blind faults (their sealed answers are merged in here,
    # at scoring). A run is checked for blaming another planted fault of its own set only.
    faults = {f.id: f for f in catalog.load(split=split, raw=True, set="all")}
    peers = defaultdict(list)
    for f in faults.values():
        peers[(f.app, bool(f.data.get("blind")))].append(f.data)
    rows = []
    for fid, f in sorted(faults.items()):
        d = runs / fid
        live_meta = json.loads((d / "live.meta.json").read_text(encoding="utf-8")) if (d / "live.meta.json").exists() else {}
        bad = None
        if (d / "invalid.json").exists():
            bad = json.loads((d / "invalid.json").read_text(encoding="utf-8")).get("reason", "invalid")
        elif live_meta.get("baseline_healthy") is False:
            bad = "baseline_unhealthy"
        if bad:
            # Recorded on an app that was already broken: the answer is about that breakage,
            # not the fault, so it's listed but never counted (live or replay).
            rows.append(invalid_row(f.data, bad))
            continue
        cands = []
        if mode in (None, "live") and (d / "live.json").exists():
            cands.append((d / "live.json", d / "live.meta.json", "live", None))
        if mode in (None, "replay"):
            for rd in sorted((d / "replay").glob("*/")) if (d / "replay").exists() else []:
                if (rd / "result.json").exists():
                    cands.append((rd / "result.json", rd / "meta.json", "replay", int(rd.name) if rd.name.isdigit() else rd.name))
        for res, metap, m, run in cands:
            meta = json.loads(metap.read_text(encoding="utf-8")) if metap.exists() else {}
            meta.setdefault("prefix", live_meta.get("prefix"))
            meta.setdefault("iac", live_meta.get("iac") or "terraform")
            meta.setdefault("app", f.app)
            meta.setdefault("symptom_seen", live_meta.get("symptom_seen"))
            meta.update({"mode": m, "run": run})
            try:
                result = json.loads(res.read_text(encoding="utf-8"))
            except ValueError:
                result = {"error": "unreadable result"}
            rows.append(score_one(f.data, result, meta, peers[(f.app, bool(f.data.get("blind")))]))
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("runs", nargs="?", default=str(HERE / "runs"))
    ap.add_argument("--split", choices=["tune", "holdout"])
    ap.add_argument("--mode", choices=["live", "replay"])
    ap.add_argument("--result")
    ap.add_argument("--fault")
    ap.add_argument("--keep-low-fidelity", action="store_true")
    a = ap.parse_args()
    if a.result:
        f = {x.id: x for x in catalog.load(set="all")}.get(a.fault or "")
        if not f:
            sys.exit("--result needs --fault <id>")
        print(json.dumps(score_one(f.data, json.loads(Path(a.result).read_text(encoding="utf-8"))), indent=1))
        return 0
    runs = Path(a.runs)
    rows = collect(runs, a.split, a.mode)
    if not rows:
        sys.exit(f"no results under {runs}")
    agg = aggregate(rows, exclude_low_fidelity=not a.keep_low_fidelity)
    (runs / "scorecard.json").write_text(json.dumps({"aggregate": agg, "runs": rows}, indent=1))
    md = report_md(rows, agg)
    (runs / "scorecard.md").write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())

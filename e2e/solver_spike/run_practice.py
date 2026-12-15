"""Offline feasibility run of the solver spike on the orders app's practice faults.

    python e2e/solver_spike/run_practice.py            # writes results.json and results.md here

For each fault: copy the orders Terraform, apply the fault's edits (and its revert, if
any), turn it into a snapshot, apply out-of-band changes to the snapshot the way a live
read would see them, then diagnose twice:
  * solver only    - no change history;
  * with history   - the healthy snapshot stands in for the recorder's timeline.

This is feasibility on SEEN faults, not accuracy. No AWS call is made.
"""
from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from cloudctl.solver.diagnose import diagnose  # noqa: E402
from cloudctl.solver.hcl_snapshot import Snapshot, apply_tf_edits, snapshot_from_terraform  # noqa: E402

PREFIX = "cctl-ev-orders"
APP = HERE / "orders_app"


def apply_action(snap: Snapshot, act: dict) -> None:
    """Out-of-band changes (drift): what a live read would show after the driver's API call."""
    a, args = act["action"], act.get("args", {})
    if a == "disable_event_source_mapping":
        for m in snap.of_type("aws_lambda_event_source_mapping"):
            m.attrs["enabled"] = False
    elif a == "set_lambda_env":
        out = {"notifier_function": "notifier", "worker_function": "worker", "api_function": "api"}
        fn = snap.resources[f"aws_lambda_function.{out[args['function_output']]}"]
        fn.attrs["env"].update({k: v.replace("{prefix}", PREFIX) for k, v in args["vars"].items()})
    elif a == "set_stage_throttle":
        for s in snap.of_type("aws_apigatewayv2_stage"):
            s.attrs["rate_limit"], s.attrs["burst_limit"] = float(args["rate"]), int(args["burst"])
    else:
        raise ValueError(f"unknown action {a}")


def build(fault: dict) -> Snapshot:
    with tempfile.TemporaryDirectory() as td:
        work = Path(td) / "app"
        apply_tf_edits(APP, work, [])
        pending_actions = []
        for ph in fault["phases"]:
            if ph.get("revert"):
                apply_tf_edits(APP, work, [])   # back to the original files
                pending_actions = []
            if ph.get("edits"):
                apply_tf_edits(work, work, ph["edits"])
            pending_actions += ph.get("aws", [])
        snap = snapshot_from_terraform(work)
    for act in pending_actions:
        apply_action(snap, act)
    return snap


def metrics_for(load: dict) -> dict:
    """Incoming request rate per entry point, +/-10% (stand-in for the API's per-route Count metric)."""
    met = json.loads((HERE / "healthy_metrics.json").read_text())
    rps, get = float(load["rps"]), float(load.get("get_ratio", 0.2))
    rates = {"POST /orders": rps * (1 - get), "GET /orders/{id}": rps * get}
    met["route_rps"] = {k: [round(v * 0.9, 3), round(v * 1.1, 3)] for k, v in rates.items()}
    return met


def score(answer, ambiguous, healthy, expected, fixes=()) -> str:
    """right / right + extra / tied (right one among N) / wrong / no answer / false alarm."""
    if not expected:
        return "right (quiet)" if healthy else "false alarm"
    if healthy:
        return "no answer"
    if answer is None:
        return "no answer"
    same = [f for f in fixes if len(f) == len(answer)] or [answer]
    for exp in expected:
        if set(exp) == set(answer):
            return f"tied (right one among {len(same)})" if ambiguous else "right"
        if set(exp) < set(answer):
            return "right + extra"
    if ambiguous and any(set(e) == set(f) for e in expected for f in same):
        return f"tied (right one among {len(same)})"
    return "wrong"


def main() -> int:
    faults = json.loads((HERE / "practice_faults.json").read_text())["faults"]
    expected = json.loads((HERE / "expected.json").read_text())
    targets = json.loads((HERE / "targets.json").read_text())
    baseline = snapshot_from_terraform(APP)
    results = []
    t0 = time.perf_counter()
    for f in faults:
        snap = build(f)
        met = metrics_for(f["load"])
        plain = diagnose(snap, met, targets)
        hist = diagnose(snap, met, targets, baseline=baseline)
        exp = expected[f["id"]]
        results.append({
            "id": f["id"],
            "solver_only": {**plain.to_json(), "score": score(plain.answer, plain.ambiguous, plain.healthy, exp, plain.fixes)},
            "with_history": {**hist.to_json(), "score": score(hist.answer, hist.ambiguous, hist.healthy, exp, hist.fixes)},
        })
    wall = time.perf_counter() - t0
    (HERE / "results.json").write_text(json.dumps({"wall_seconds": round(wall, 2), "results": results}, indent=1))

    lines = ["| fault | solver only | with history | top fix (with history) | revert re-check | solve s |",
             "|---|---|---|---|---|---|"]
    for r in results:
        h, p = r["with_history"], r["solver_only"]
        fix = "; ".join(h["fix_detail"][h["fixes"].index(h["answer"])]) if h["answer"] else "(none)"
        lines.append(f"| {r['id']} | {p['score']} | {h['score']} | {fix} | {h['revert_check'] or '-'} "
                     f"| {h['seconds'].get('total', h['seconds'].get('solve'))} |")
    (HERE / "results.md").write_text("\n".join(lines) + f"\n\nWall time, {len(results)} faults x 2 modes: {wall:.1f} s\n")
    print("\n".join(lines))
    print(f"wall {wall:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Offline solver spike: smoke tests on the orders app (no AWS)."""
import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("z3")
pytest.importorskip("hcl2")

SPIKE = Path(__file__).resolve().parents[1] / "e2e" / "solver_spike"
sys.path.insert(0, str(SPIKE))

from cloudctl.solver.diagnose import diagnose  # noqa: E402
from cloudctl.solver.hcl_snapshot import snapshot_from_terraform  # noqa: E402
from run_practice import APP, build, metrics_for  # noqa: E402

TARGETS = json.loads((SPIKE / "targets.json").read_text())


def _fault(fid):
    return next(f for f in json.loads((SPIKE / "practice_faults.json").read_text())["faults"] if f["id"] == fid)


def test_healthy_app_is_quiet():
    rep = diagnose(snapshot_from_terraform(APP), metrics_for({"rps": 5, "get_ratio": 0.3}), TARGETS)
    assert rep.healthy and not rep.failing


def test_queue_delay_past_deadline_is_named():
    f = _fault("b01")
    rep = diagnose(build(f), metrics_for(f["load"]), TARGETS)
    assert rep.answer == ["aws_sqs_queue.orders.delay_seconds"]


def test_history_breaks_ties_and_revert_passes():
    f = _fault("o08")
    rep = diagnose(build(f), metrics_for(f["load"]), TARGETS, baseline=snapshot_from_terraform(APP))
    assert rep.answer == ["aws_apigatewayv2_route.get_order.route_key"]
    assert rep.revert_check == "passes"

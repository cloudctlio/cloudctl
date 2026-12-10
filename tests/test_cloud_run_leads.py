"""A call the cloud makes on its own (an event rule starting a run) is the
system working, not a configuration lead the diagnosis must answer for."""
from cloudctl.debug.diff_first.explain import build_candidates, explain_all
from cloudctl.debug.diff_first.model import Change, DriftItem
from cloudctl.debug.diff_first.topology import Topology


def _change(event, params, key, how, route="automation", t="2026-12-10T14:59:10Z"):
    return Change(time=t, event_name=event, resource_key=key, resource_name=key,
                  params=params, status="after_metrics", actor="role",
                  route=route, route_how=how)


def _leads(changes, drift=()):
    topo = Topology(resources={})
    cands, _ = build_candidates(list(drift), changes, None, topo)
    return [c["summary"] for c in explain_all([], cands, topo)["newer_than_metrics"]]


def test_a_rule_starting_a_run_is_not_a_lead():
    # p03: an EventBridge rule starts the state machine every 15 s.
    ch = _change("StartExecution", {"stateMachineArn": "arn:sm", "input": "{\"order\": 7}", "name": "x1"},
                 "pipeline", "cloud_service")
    assert _leads([ch]) == []


def test_the_same_call_by_a_person_is_still_a_lead():
    ch = _change("StartExecution", {"stateMachineArn": "arn:sm", "input": "{\"order\": 7}"},
                 "pipeline", "cli", route="manual")
    assert len(_leads([ch])) == 1


def test_a_cloud_call_that_left_live_off_declared_is_still_a_lead():
    ch = _change("UpdateFunctionConfiguration", {"functionName": "f", "timeout": 3}, "fn", "cloud_service")
    d = DriftItem(resource_key="fn", resource_type="aws_lambda_function", resource_name="fn",
                  fields=[{"field": "timeout", "expected": 30, "live": 3}])
    assert len(_leads([ch], [d])) == 1


def test_a_cloud_call_that_takes_something_away_is_still_a_lead():
    ch = _change("DeleteEventSourceMapping", {"uuid": "u", "functionName": "f"}, "fn", "cloud_service")
    assert len(_leads([ch])) == 1

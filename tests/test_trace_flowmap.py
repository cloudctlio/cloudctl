"""Flow maps and change binding across IaC tools (offline)."""
from pathlib import Path

import pytest

from cloudctl.debug.trace.flowmap import from_source
from cloudctl.debug.trace.ruleout import bind, declared_names

FIX = Path(__file__).parent / "fixtures" / "trace"
TOOLS = {"terraform": FIX / "apps", "cloudformation": FIX / "ports" / "cloudformation",
         "cdk": FIX / "ports" / "cdk", "pulumi": FIX / "ports" / "pulumi"}


def _flow_edges(fm):
    return sum(len(v) for v in fm.flow.values())


@pytest.mark.parametrize("tool", sorted(TOOLS))
@pytest.mark.parametrize("app", ["orders", "pipeline", "worker"])
def test_every_tool_maps_a_request_path(tool, app):
    fm = from_source(TOOLS[tool] / app)
    assert _flow_edges(fm) >= 2, f"{tool}/{app}: no request path"
    assert fm.hops(), f"{tool}/{app}: no hops"


@pytest.mark.parametrize("tool", sorted(TOOLS))
def test_worker_queue_feeds_the_worker_and_has_a_dead_letter_queue(tool):
    fm = from_source(TOOLS[tool] / "worker")
    queues = [n for n in fm.nodes if "queue" in fm.rtypes.get(n, "").lower() and n in fm.redrive]
    assert queues, f"{tool}: no queue with a redrive"
    q = queues[0]
    assert any(fm.nodes[d] == "compute" for d in fm.downstream(q)), f"{tool}: queue doesn't feed compute"


def test_orders_bus_does_not_feed_the_worker_by_a_short_name():
    fm = from_source(TOOLS["terraform"] / "orders")
    assert "aws_lambda_function.worker" not in fm.downstream("aws_cloudwatch_event_bus.orders")


@pytest.mark.parametrize("tool,live,event,want", [
    ("terraform", "cctl-ev-o01-867v-worker-role, cctl-ev-o01-867v-worker-policy", "PutRolePolicy", "worker"),
    ("cloudformation", "cctl-ev-o01-867v-worker-role, cctl-ev-o01-867v-worker-policy", "PutRolePolicy", "orker"),
    ("cdk", "cctl-ev-o01-867v-worker-role, cctl-ev-o01-867v-worker-policy", "PutRolePolicy", "orker"),
    ("pulumi", "cctl-ev-o01-867v-worker-role, cctl-ev-o01-867v-worker-policy", "PutRolePolicy", "orker"),
])
def test_a_live_change_binds_to_the_policy_in_every_tool(tool, live, event, want):
    fm = from_source(TOOLS[tool] / "orders")
    node = bind(live, fm, {}, event, declared_names(fm))
    assert want in node.lower() and "polic" in (node + fm.rtypes.get(node, "")).lower(), node


@pytest.mark.parametrize("tool", sorted(TOOLS))
def test_security_group_change_affects_the_worker_service(tool):
    fm = from_source(TOOLS[tool] / "worker")
    sg = [n for n in fm.nodes if "securitygroup" in fm.rtypes.get(n, "").lower().replace("_", "").replace(".", "")
          and "egress" not in fm.rtypes.get(n, "").lower()]
    assert sg, f"{tool}: no security group"
    hops = set().union(*(fm.affected_hops(s) for s in sg))
    assert any(fm.nodes.get(h) == "compute" for h in hops), f"{tool}: {hops}"


# ---- found live on Dec 10 (batch 1) ----------------------------------------

def test_another_deployments_copy_does_not_bind_when_the_live_name_is_known():
    """o07 blamed the DeleteFunction that tore down o01's stack: the name fits
    the notifier's naming pattern, but it isn't this deployment's notifier."""
    fm = from_source(TOOLS["terraform"] / "orders")
    fn = next(n for n in fm.nodes if n.endswith("lambda_function.notifier"))
    names = {"cctl-ev-o07-wq77-notifier": fn}
    assert bind("cctl-ev-o01-zq36-notifier", fm, names, "DeleteFunction20150331", declared_names(fm)) != fn
    assert bind("cctl-ev-o07-wq77-notifier", fm, names, "DeleteFunction20150331", declared_names(fm)) == fn


def test_a_call_naming_cluster_and_service_binds_to_the_service():
    """w05: UpdateService names both; the change is the service's desired count."""
    fm = from_source(TOOLS["terraform"] / "worker")
    svc = next(n for n in fm.nodes if n.endswith("ecs_service.worker"))
    cl = next(n for n in fm.nodes if "ecs_cluster" in n)
    names = {"cctl-ev-w05-x-cluster": cl, "cctl-ev-w05-x-worker": svc}
    assert bind("cctl-ev-w05-x-cluster, cctl-ev-w05-x-worker", fm, names, "UpdateService",
                declared_names(fm)) == svc


def test_creating_a_resource_with_settings_is_created_not_lowered():
    """p03 blamed CreateTable (the deploy itself) as a lowered capacity limit."""
    from cloudctl.debug.trace.model import ChangeRecord
    from cloudctl.debug.trace.ruleout import direction_of
    ch = ChangeRecord(resource="t", setting="provisionedThroughput.readCapacityUnits", after=5,
                      event="CreateTable", time="2026-12-10T18:34:47Z")
    assert direction_of(ch, "capacity") == "created"
    up = ChangeRecord(resource="f", setting="timeout", before=30, after=3, event="UpdateFunctionConfiguration")
    assert direction_of(up, "timeout") == "lowered"

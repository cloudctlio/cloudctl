"""Live progress while cctl analyzes: what step it is on, what it is checking,
what it found so far, and a plain reason whenever a step runs long.

No AWS and no model: the progress stream is driven with a fake clock, the
budgeted tool runner with stub fetches, and the whole graph with the same
offline stubs the time-budget tests use.
"""
from __future__ import annotations

import asyncio
import io
import json
import time

import pytest

import cloudctl.ai.budget as B
from cloudctl.ai import progress as P
from cloudctl.output.progress_view import ProgressView, resolve_mode


class _Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def _stream(clock=None, **kw):
    events: list[P.Event] = []
    prog = P.Progress(events.append, clock=clock or time.monotonic, **kw)
    return prog, events


def _kinds(events):
    return [e.kind for e in events]


# ── the stream ───────────────────────────────────────────────────────────────

def test_stage_events_carry_label_duration_and_note():
    clk = _Clock()
    prog, ev = _stream(clk)
    prog.stage_start("triage", deadline=clk.t + 30)
    clk.t += 12
    prog.stage_end("triage", "3 to test")
    assert _kinds(ev) == [P.STAGE_START, P.STAGE_END]
    assert ev[0].message == "Listing possible causes" and ev[0].data["planned_end_s"] == 30
    assert ev[1].message == "Listing possible causes (0:12): 3 to test"
    assert ev[1].data["seconds"] == 12 and prog.stage_seconds["triage"] == 12


def test_a_broken_sink_never_breaks_the_run():
    prog, ev = _stream()

    def boom(_e):
        raise RuntimeError("display gone")
    prog.add_sink(boom)
    prog.finding("x")
    assert _kinds(ev) == [P.FINDING]


def test_null_progress_does_nothing_and_never_fails():
    n = P.NULL
    assert not n.active
    tok = n.activity("x", emit=True)
    n.activity_done(tok, "ok", emit=True)
    n.finding("x")
    with n.stage("observe"):
        pass
    assert n.summary() == {} and n.inflight() == []
    assert P.of(object()) is P.NULL


def test_events_serialize_to_json_lines():
    prog, ev = _stream()
    prog.finding("found it", "investigate", branch="ecs")
    d = json.loads(ev[0].to_json())
    assert d["kind"] == "finding" and d["stage"] == "investigate"
    assert d["data"] == {"branch": "ecs"} and d["message"] == "found it"


# ── why it is taking longer ──────────────────────────────────────────────────

def _late_budget(clk, total=100.0, n_calls=5, est_call=6.0, est_tools=2.0):
    b = B.RunBudget(total, clock=clk)
    b._n_calls, b._est_call, b._est_tools = n_calls, est_call, est_tools
    return b


def test_slow_step_says_how_late_what_it_waits_on_and_when_it_ends():
    clk = _Clock()
    prog, ev = _stream(clk)
    b = _late_budget(clk)
    prog.bind_budget(b)
    prog.set_limit(clk.t + 200)
    prog.stage_start("observe", deadline=b.phase_end("observe"))      # 15 s share
    tok = prog.activity("model reply (observe)", "observe", kind="model")
    prog.activity("tail_logs orders-api", "observe", emit=True)
    clk.t += 10
    prog.tick()
    assert P.SLOW not in _kinds(ev)                                   # still inside its share
    clk.t += 8
    prog.tick()
    slow = [e for e in ev if e.kind == P.SLOW]
    assert len(slow) == 1
    msg = slow[0].message
    assert "Measuring the symptom is taking longer than planned: 0:18 so far, 0:03 past" in msg
    assert "model reply (observe) (18 s)" in msg and "tail_logs orders-api (18 s)" in msg
    assert "by 3:20 at the latest" in msg
    assert slow[0].data["late_by_s"] == 3
    # not repeated every tick
    clk.t += 10
    prog.tick()
    assert len([e for e in ev if e.kind == P.SLOW]) == 1
    prog.activity_done(tok)
    assert [a["label"] for a in prog.inflight()] == ["tail_logs orders-api"]


def test_slow_reasons_name_a_slow_model_slow_reads_and_a_spent_read_cap():
    clk = _Clock()
    prog, ev = _stream(clk)
    b = _late_budget(clk, est_call=21.0, est_tools=14.0)
    b._tool_calls = b.max_tool_calls
    prog.bind_budget(b)
    prog.stage_start("investigate", deadline=b.phase_end("investigate"))
    clk.t += 75
    prog.tick()
    msg = next(e.message for e in ev if e.kind == P.SLOW)
    assert "Model replies are slow right now (about 21 s each)" in msg
    assert "Cloud API reads are slow (about 14 s per round)" in msg
    assert f"all {b.max_tool_calls} cloud reads" in msg


def test_past_the_whole_budget_is_said_once_with_the_hard_stop():
    clk = _Clock()
    prog, ev = _stream(clk, heartbeat_s=1000)
    b = _late_budget(clk)
    prog.bind_budget(b)
    prog.set_limit(clk.t + 160)
    prog.stage_start("synthesize", deadline=b.phase_end("verdict"))
    clk.t += 101
    prog.tick()
    prog.tick()
    over = [e for e in ev if e.kind == P.SLOW and e.stage == "run"]
    assert len(over) == 1
    assert over[0].message.startswith("Past the 1:40 analysis budget while writing the root cause.")
    assert "stops by 2:40 at the latest" in over[0].message


def test_heartbeat_after_a_quiet_spell_names_the_step():
    clk = _Clock()
    prog, ev = _stream(clk, heartbeat_s=20)
    prog.stage_start("investigate")
    prog.activity("aws_read ecs.describe_services for ecs", "investigate", emit=True)
    clk.t += 19
    prog.tick()
    assert P.HEARTBEAT not in _kinds(ev)
    clk.t += 2
    prog.tick()
    hb = [e for e in ev if e.kind == P.HEARTBEAT]
    assert hb and hb[0].message.startswith("Still working: testing each possible cause, 0:21 into this step, "
                                           "waiting on aws_read ecs.describe_services for ecs (21 s)")


def test_time_spent_waiting_for_the_operator_is_not_called_slow():
    clk = _Clock()
    prog, ev = _stream(clk, heartbeat_s=5)
    prog.stage_start("clarify", deadline=clk.t + 1)
    with prog.waiting_for_user("Which service?"):
        clk.t += 60
        prog.tick()
    assert _kinds(ev) == [P.STAGE_START, P.WAITING]


def test_status_line_shows_clock_step_and_what_it_waits_on():
    clk = _Clock()
    prog, _ = _stream(clk)
    prog.bind_budget(_late_budget(clk, total=480))
    prog.stage_start("investigate")
    prog.activity("model reply for ecs", "investigate", kind="model")
    clk.t += 125
    assert prog.status_line() == ("2:05 / 8:00 budget · Testing each possible cause · "
                                  "waiting on model reply for ecs (2:05)")


def test_watchdog_thread_ticks_and_stops():
    prog, ev = _stream(heartbeat_s=0.05, tick_s=0.02)
    ticks = []
    prog.add_ticker(lambda p: ticks.append(1))
    prog.start_watchdog()
    time.sleep(0.2)
    prog.stop_watchdog()
    n = len(ticks)
    assert n >= 3 and P.HEARTBEAT in _kinds(ev)
    time.sleep(0.1)
    assert len(ticks) == n


# ── describing work and findings from data the run already has ───────────────

def test_describe_tool_and_result_are_generic():
    assert P.describe_tool("aws_read", {"service": "ecs", "operation": "describe_services",
                                        "params": {"cluster": "c"}}) == "aws_read ecs.describe_services"
    assert P.describe_tool("tail_logs", {"resource_hint": "orders-api", "minutes": 30}) == \
        "tail_logs orders-api"
    assert P.describe_tool("some_new_tool", {}) == "some_new_tool"
    assert P.describe_result('{"error": "AccessDenied: no"}') == "failed: AccessDenied: no"
    assert P.describe_result('{"timed_out": true, "error": "x"}') == "timed out"
    assert P.describe_result('{"events": [1, 2, 3]}') == "3 items"
    assert P.describe_result("not json") == "ok"


def test_node_findings_read_what_each_step_returned():
    note, items = P.node_findings("triage", {"hypotheses": [
        {"service": "dynamodb", "reason": "write throttling"}, {"service": "iam", "reason": ""}]})
    assert note == "2 to test"
    assert items == [(P.FINDING, "2 possible causes to test: dynamodb (write throttling); iam")]

    note, items = P.node_findings("investigate", {"branch_results": [
        {"hypothesis": {"service": "dynamodb"}, "confirmed": True, "conclusion": "WCU is 1"},
        {"hypothesis": {"service": "iam"}, "confirmed": False, "conclusion": "policy allows it",
         "predictions_tested": [{"verdict": "REFUTED"}]},
        {"hypothesis": {"service": "lambda"}, "confirmed": False, "conclusion": ""}]})
    assert note == "1 backed by the data, 1 ruled out, 1 not settled"
    assert items == [(P.FINDING, "Backed by the data: dynamodb: WCU is 1"),
                     (P.RULED_OUT, "Ruled out: iam: policy allows it"),
                     (P.FINDING, "Not settled yet: lambda, because no prediction was tested against "
                                 "the data yet. Its notes: no conclusion recorded")]

    note, items = P.node_findings("diff_first", {"diff_first": {
        "causes": [{"change": {"event_name": "UpdateTable", "resource_name": "orders",
                               "time": "19:14Z"}}],
        "not_causes": ["a", "b"], "unchecked_leads": []}})
    assert items[0] == (P.FINDING, "Change that lines up with the onset: UpdateTable on orders at 19:14Z")
    assert items[1] == (P.RULED_OUT, "2 recent changes ruled out (undone, re-applied or older "
                                     "than the incident)")

    note, items = P.node_findings("synthesize", {"final_report": {"root_cause": "WCU 1",
                                                                  "confidence": "HIGH"}})
    assert note == "HIGH confidence" and items == [(P.FINDING, "Draft root cause: WCU 1")]
    assert P.node_findings("falsify", {"final_report": {"_falsification": {"survived": True}}})[0] == \
        "the answer held up"


def test_a_branch_whose_words_say_confirmed_but_cctl_did_not_count_says_why():
    # Dec 4 live w02: the real cause read "The hypothesis is confirmed" under a
    # bare "Not settled" label. The label now gives cctl's own reason.
    note, items = P.node_findings("investigate", {"branch_results": [
        {"hypothesis": {"service": "ec2"}, "confirmed": False,
         "conclusion": "The hypothesis is confirmed. The SG egress rule allows TCP 80",
         "predictions_tested": [{"verdict": "UNTESTED", "_downgraded": "quote not found"}]},
        {"hypothesis": {"service": "ecs"}, "confirmed": False, "conclusion": "half fits",
         "predictions_tested": [{"verdict": "CONFIRMED"}, {"verdict": "REFUTED"}]},
        {"hypothesis": {"service": "s3"}, "confirmed": False,
         "conclusion": "investigation branch did not complete (time); never fully tested"}]})
    assert note == "0 backed by the data, 0 ruled out, 3 not settled"
    assert items[0] == (P.FINDING, "Not settled yet: ec2, because the test results it reported could not "
                                   "be matched to data cctl read. Its notes: The hypothesis is confirmed. "
                                   "The SG egress rule allows TCP 80")
    assert "because some of its checks fit the data and some did not" in items[1][1]
    assert "because its check did not finish in time" in items[2][1]


def test_synthesis_names_a_real_side_issue_as_not_the_cause():
    note, items = P.node_findings("synthesize", {"final_report": {
        "root_cause": "SG egress allows 80, not 443", "confidence": "HIGH",
        "alternatives_considered": [
            {"hypothesis": "Backlog alarm has no actions", "reason": "true, but it does not stop workers",
             "verdict": "partial"},
            {"hypothesis": "IAM lost sqs:ReceiveMessage", "reason": "policy allows it", "verdict": "ruled_out"}],
        "additional_causes": [{"root_cause": "queue visibility timeout too short"}]}})
    assert items == [
        (P.FINDING, "Draft root cause: SG egress allows 80, not 443"),
        (P.FINDING, "Also a cause: queue visibility timeout too short"),
        (P.FINDING, "Real but not the cause of this incident: Backlog alarm has no actions "
                    "(true, but it does not stop workers)")]


def _raw_diff_first(**kw):
    base = {"expected_kind": "terraform", "window": {}, "drift": [], "changes": [], "explanation": {},
            "notes": [], "symptoms": []}
    base.update(kw)
    return {"diff_first": base}


def test_diff_first_raw_result_shows_changes_it_could_not_place():
    # Dec 4 live w02: the step returns its raw result (explanation, changes),
    # not the report's compact form, so a security group change that happened
    # read as "no recent change found". Both shapes are read now.
    sg = {"time": "2026-12-04T17:51:27Z", "event_name": "ModifySecurityGroupRules",
          "resource_name": "w02-worker-sg", "status": "candidate"}
    old = {"time": "2026-12-04T17:40:00Z", "event_name": "CreateService", "resource_name": "worker",
           "status": "superseded"}
    noise = {"time": "2026-12-04T17:50:00Z", "event_name": "PutMetricData", "resource_name": "x",
             "status": "unmatched"}
    note, items = P.node_findings("diff_first", _raw_diff_first(changes=[sg, old, noise]))
    assert note == "0 likely, 0 to check, 1 not yet tied to the symptom, 1 ruled out"
    assert items[0] == (P.FINDING, "Recent change, not yet tied to the symptom: ModifySecurityGroupRules "
                                   "on w02-worker-sg at 2026-12-04T17:51:27Z")
    assert items[1][0] == P.RULED_OUT

    lead = {"summary": "ModifySecurityGroupRules on w02-worker-sg at 17:51:27Z by terraform",
            "resource_key": "aws_security_group.worker"}
    note, items = P.node_findings("diff_first", _raw_diff_first(
        changes=[sg], explanation={"newer_than_metrics": [lead]},
        notes=["stopped at the 40s budget; some reads were skipped"]))
    assert note == "0 likely, 1 to check, 0 ruled out"     # the SG change is listed once, as a lead
    assert items == [(P.FINDING, "Recent change to check: " + lead["summary"]),
                     (P.FINDING, "Not every change was read: stopped at the 40s budget; "
                                 "some reads were skipped")]


def test_diff_first_that_did_not_run_does_not_say_no_change():
    for d in ({"error": "diff-first checks did not finish within the time budget"},
              {"ran": False, "error": "skipped: turned off"}, {}):
        note, items = P.node_findings("diff_first", {"diff_first": d})
        assert note in ("not checked", "not run")
        assert items[0][0] == P.SKIPPED and "Recent changes were not checked" in items[0][1]
    note, _ = P.node_findings("diff_first", _raw_diff_first())
    assert note == "no recent change found"


def test_a_wait_that_just_began_does_not_read_as_zero_seconds():
    clk = _Clock()
    prog, _ = _stream(clk)
    prog.stage_start("iac_fix")
    clk.t += 28
    prog.activity("model reply (triage)", "iac_fix", kind="model")
    clk.t += 0.4
    line = prog.status_line()
    assert "model reply (triage) (just started)" in line and "(0 s)" not in line


def test_heartbeat_keeps_iac_capitalized():
    clk = _Clock()
    prog, ev = _stream(clk, heartbeat_s=20)
    prog.stage_start("iac_fix")
    clk.t += 21
    prog.tick()
    hb = [e for e in ev if e.kind == P.HEARTBEAT]
    assert hb and hb[0].message == "Still working: finding the fix in your IaC, 0:21 into this step."


@pytest.mark.parametrize("bad", [None, [], "x", {"hypotheses": "x"}, {"branch_results": [None, 3]},
                                 {"observation": {"measurements": 5}}, {"diff_first": {"causes": [7]}}])
@pytest.mark.parametrize("name", ["observe", "diff_first", "triage", "investigate", "log_intelligence",
                                  "discriminate", "synthesize", "critique", "falsify", "unknown"])
def test_node_findings_never_raise(name, bad):
    note, items = P.node_findings(name, bad)
    assert items is not None


# ── the budgeted runner and budget report into the stream ────────────────────

def test_run_tools_reports_each_read_and_its_outcome():
    b = B.RunBudget(60)
    prog, ev = _stream()
    prog.bind_budget(b)

    def fetch(name, inp):
        return json.dumps({"error": "AccessDenied"}) if name == "aws_read" else json.dumps({"events": [1]})
    B.run_tools(b, "investigate", [("aws_read", {"service": "iam", "operation": "get_role"}),
                                   ("tail_logs", {"resource_hint": "api"})], fetch, who="iam")
    checks = sorted(e.message for e in ev if e.kind == P.CHECK)
    done = sorted(e.message.rsplit(" (", 1)[0] for e in ev if e.kind == P.CHECK_DONE)
    assert checks == ["Checking aws_read iam.get_role for iam", "Checking tail_logs api for iam"]
    assert done == ["aws_read iam.get_role for iam: failed: AccessDenied",
                    "tail_logs api for iam: 1 item"]
    assert prog.inflight() == []


def test_a_read_that_hangs_is_reported_as_timed_out_with_a_reason():
    b = B.RunBudget(60, tool_timeout_s=0.3)
    prog, ev = _stream()
    prog.bind_budget(b)
    out = B.run_tools(b, "investigate", [("tail_logs", {"resource_hint": "flooded"})],
                      lambda n, i: (time.sleep(2), "{}")[1])
    assert json.loads(out[0])["timed_out"]
    assert any(e.kind == P.CHECK_DONE and "timed out" in e.message for e in ev)
    slow = [e for e in ev if e.kind == P.SLOW]
    assert slow and slow[0].message.startswith("A cloud read (tail_logs flooded) did not answer in 0 s")
    assert prog.inflight() == []          # not shown as still waited on


def test_unbounded_runs_report_reads_too():
    b = B.RunBudget.unbounded()
    prog, ev = _stream()
    prog.bind_budget(b)
    B.run_tools(b, "observe", [("list_resources", {"service_type": "ecs"})], lambda n, i: "[]")
    assert _kinds(ev) == [P.CHECK, P.CHECK_DONE]


def test_model_calls_are_tracked_while_they_run_and_cleared_after():
    b = B.RunBudget(60)
    prog, _ = _stream()
    prog.bind_budget(b)
    seen = []

    class Client:
        def converse(self, **kw):
            seen.append([a["label"] for a in prog.inflight()])
            assert "activity" not in kw                       # never sent to the model
            return {"ok": True}
    B.converse(b, Client(), "investigate", activity="model reply for ecs", modelId="m")
    assert seen == [["model reply for ecs"]] and prog.inflight() == []


def test_budget_skips_and_branch_notes_reach_the_stream():
    b = B.RunBudget(60)
    prog, ev = _stream()
    prog.bind_budget(b)
    b.skip("critique: no time")
    b.skip("critique: no time")
    b.note_branch("ecs:x", {"hypothesis": {"service": "ecs"}, "phase": 1, "conclusion": "tasks healthy"})
    b.note_branch("ecs:x", {"hypothesis": {"service": "ecs"}, "phase": 2, "conclusion": "tasks healthy"})
    assert [(e.kind, e.message) for e in ev] == [
        (P.SKIPPED, "Skipped critique: no time to stay inside the time budget"),
        (P.FINDING, "So far on ecs: tasks healthy")]


# ── the whole investigation, offline ─────────────────────────────────────────

from tests.test_time_budget import _graph_env, _GreedyModel  # noqa: F401


def test_a_whole_run_streams_every_step_its_findings_and_stays_in_budget(monkeypatch, _graph_env):
    import cloudctl.ai.graph_agent as g
    monkeypatch.setenv("CLOUDCTL_TIME_BUDGET_S", "8")
    monkeypatch.setenv("CLOUDCTL_TOOL_TIMEOUT_S", "1.5")
    events: list[P.Event] = []
    prog = P.Progress(events.append, heartbeat_s=1000, tick_s=0.2)
    prog.start_watchdog()
    t0 = time.monotonic()
    try:
        raw, _ = g.debug_incident_graph("orders API returns 500s", profile=None, progress=prog)
    finally:
        prog.stop_watchdog()
    took = time.monotonic() - t0
    rep = json.loads(raw)
    assert took < 8 + 1.0 and "throttling" in rep["root_cause"]

    started = [e.stage for e in events if e.kind == P.STAGE_START]
    for step in ("observe", "diff_first", "triage", "investigate", "log_intelligence",
                 "synthesize", "grounding"):
        assert step in started, (step, started)
    ended = {e.stage for e in events if e.kind == P.STAGE_END}
    assert set(started) <= ended                             # every step closed
    assert any(e.kind == P.CHECK for e in events)
    assert any(e.kind == P.FINDING and e.message.startswith("Draft root cause:") for e in events)
    assert any(e.kind == P.FINDING and "possible cause" in e.message for e in events)
    # the hung log read was named, with why the run went on without it
    assert any(e.kind == P.SLOW and "tail_logs" in e.message for e in events)
    assert [e.seq for e in events] == sorted(e.seq for e in events)
    assert rep["_progress"]["stage_seconds"]["observe"] > 0
    assert rep["_progress"]["slow_notices"]


def test_without_a_caller_stream_the_run_keeps_its_own_summary(monkeypatch, _graph_env):
    import threading

    import cloudctl.ai.graph_agent as g
    monkeypatch.setenv("CLOUDCTL_TIME_BUDGET_S", "8")
    monkeypatch.setenv("CLOUDCTL_TOOL_TIMEOUT_S", "1.5")
    raw, _ = g.debug_incident_graph("orders API returns 500s", profile=None)
    rep = json.loads(raw)
    assert rep["_progress"]["events"] > 0
    assert not any(t.name == "cctl-progress" for t in threading.enumerate())


def test_default_limits_end_the_analysis_inside_ten_minutes(monkeypatch):
    """Budget + grace + the steps after the graph (deployment probe, IaC fix,
    claim checks) must stay under the 10-minute limit with the defaults."""
    import cloudctl.ai.graph_agent as g
    for k in ("CLOUDCTL_TIME_BUDGET_S", "CLOUDCTL_TIME_GRACE_S", "CLOUDCTL_INVESTIGATION_CEILING_S"):
        monkeypatch.delenv(k, raising=False)
    ceiling = B.ceiling_s(B.RunBudget.from_env())
    post = 45.0      # cloudctl.commands.debug_cmd.DEFAULT_POST_BUDGET_S (needs typer to import)
    # the command deadline is the later of ceiling+post and (graph end + probe + 20 s floor)
    assert max(ceiling + post, ceiling + g._POST_PROBE_S + 20) <= 600


# ── claim-check reads held to the deadline ───────────────────────────────────

def test_claim_check_reads_stop_at_the_deadline_and_show_in_progress():
    from cloudctl.debug.claims.aws import AwsReader
    from cloudctl.debug.claims.bounded import bounded_reader
    prog, ev = _stream()
    calls = []

    def read(svc, op, params):
        calls.append(op)
        if op == "describe_services":
            time.sleep(2)
        return {"clusterArns": ["c1"]} if op == "list_clusters" else {}
    r = bounded_reader(AwsReader(read), time.monotonic() + 0.5, prog)
    assert r._r("ecs", "list_clusters", {}) == {"clusterArns": ["c1"]}
    t0 = time.monotonic()
    out = r._r("ecs", "describe_services", {})
    assert time.monotonic() - t0 < 1.0 and out.get("error")       # cut at the deadline
    time.sleep(0.6)
    assert r._r("ecs", "list_services", {}).get("error", "").startswith("the analysis time limit")
    assert "list_services" not in calls                            # never started
    assert [e.message for e in ev if e.kind == P.CHECK] == [
        "Checking aws_read ecs.list_clusters", "Checking aws_read ecs.describe_services"]


# ── the terminal view ────────────────────────────────────────────────────────

class _Console:
    def __init__(self, tty):
        self.is_terminal = tty
        self.lines: list[str] = []
        self.statuses: list[str] = []
        outer = self

        class _S:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                outer.statuses.append("<stopped>")

            def update(self, t):
                outer.statuses.append(t)
        self._S = _S

    def print(self, text="", **_k):
        self.lines.append(text)

    def status(self, text):
        self.statuses.append(text)
        return self._S()


def _feed(view, prog):
    prog.stage_start("observe")
    prog.activity("aws_read ecs.list_clusters", "observe", emit=True)
    prog.finding("The symptom is visible in the data now", "observe")
    prog.emit(P.SLOW, "Measuring the symptom is taking longer than planned", "observe")
    prog.emit(P.HEARTBEAT, "Still working", "observe")
    prog.stage_end("observe", "2 measurements")


def test_terminal_view_prints_milestones_and_keeps_a_live_line():
    c = _Console(tty=True)
    view = ProgressView(c, "lines")
    clk = _Clock()
    prog, _ = _stream(clk)
    view.attach(prog)
    with view:
        _feed(view, prog)
        clk.t += 3
        prog.tick()
    text = "\n".join(c.lines)
    assert "Measuring the symptom (0:00): 2 measurements" in text
    assert "The symptom is visible" in text and "taking longer than planned" in text
    assert "Checking aws_read" not in text and "Still working" not in text   # on the live line instead
    assert any("0:03" in s for s in c.statuses) and c.statuses[-1] == "<stopped>"


def test_piped_output_prints_step_starts_and_heartbeats_verbose_adds_reads_off_prints_none():
    piped = _Console(tty=False)
    v = ProgressView(piped, "lines")
    prog, _ = _stream()
    v.attach(prog)
    with v:
        _feed(v, prog)
    assert any("Measuring the symptom" in ln and "→" in ln for ln in piped.lines)
    assert any("Still working" in ln for ln in piped.lines)
    assert piped.statuses == []                                     # no live display when piped

    verbose = _Console(tty=False)
    v = ProgressView(verbose, "verbose")
    prog, _ = _stream()
    v.attach(prog)
    _feed(v, prog)
    assert any("Checking aws_read ecs.list_clusters" in ln for ln in verbose.lines)

    off = _Console(tty=False)
    v = ProgressView(off, "off")
    prog, _ = _stream()
    v.attach(prog)
    _feed(v, prog)
    assert off.lines == []


def test_json_lines_get_every_event(tmp_path):
    path = tmp_path / "progress.jsonl"
    v = ProgressView(_Console(tty=False), "off", str(path))
    prog, _ = _stream()
    v.attach(prog)
    with v:
        _feed(v, prog)
    rows = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]
    assert [r["kind"] for r in rows] == [P.STAGE_START, P.CHECK, P.FINDING, P.SLOW,
                                         P.HEARTBEAT, P.STAGE_END]


def test_a_question_to_the_operator_stops_the_live_line():
    c = _Console(tty=True)
    v = ProgressView(c, "lines")
    prog, _ = _stream()
    v.attach(prog)
    with v:
        with prog.waiting_for_user("Which service?"):
            assert c.statuses[-1] == "<stopped>"
        prog.finding("after")
    assert any("after" in ln for ln in c.lines)


def test_mode_from_flag_or_env(monkeypatch):
    monkeypatch.setenv("CLOUDCTL_PROGRESS", "verbose")
    assert resolve_mode(None) == "verbose"
    assert resolve_mode("off") == "off"
    assert resolve_mode("nonsense") == "lines"


# ── MCP: progress notifications ──────────────────────────────────────────────

def test_mcp_debug_streams_progress_notifications(monkeypatch):
    from cloudctl.mcp import server

    def fake_dispatch(name, args, progress=None):
        progress.set_limit(progress.t0 + 585)
        progress.stage_start("observe")
        progress.activity("aws_read ecs.list_clusters", "observe", emit=True)
        progress.finding("The symptom is visible in the data now", "observe")
        progress.stage_end("observe")
        return json.dumps({"root_cause": "x"})
    monkeypatch.setattr(server, "_dispatch", fake_dispatch)
    sent = []

    async def report(p, total, message):
        sent.append((p, total, message))

    async def go():
        text = await server._call_with_progress("cloudctl_debug_incident", {"symptom": "s"}, report)
        await asyncio.sleep(0.05)                 # let the scheduled sends run
        return text
    text = asyncio.run(go())
    assert json.loads(text) == {"root_cause": "x"}
    msgs = [m for _, _, m in sent]
    assert "Measuring the symptom" in msgs and "The symptom is visible in the data now" in msgs
    assert not any(m.startswith("Checking") for m in msgs)      # reads only in verbose mode
    ps = [p for p, _, _ in sent]
    assert ps == sorted(ps) and len(set(ps)) == len(ps)         # strictly increasing
    assert all(t == 585 for _, t, _ in sent)


def test_mcp_progress_without_a_token_still_returns_the_result(monkeypatch):
    from cloudctl.mcp import server
    monkeypatch.setattr(server, "_dispatch", lambda n, a, progress=None: '{"ok": 1}')
    assert asyncio.run(server._call_with_progress("cloudctl_debug_incident", {}, None)) == '{"ok": 1}'


# ── the offline replay of a saved run ────────────────────────────────────────

def test_replay_of_a_saved_run_uses_its_real_timings(tmp_path):
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location(
        "progress_replay", Path(__file__).resolve().parents[1] / "e2e" / "evalset" / "progress_replay.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    run = {
        "root_cause": "SG egress allows 80 not 443", "confidence": "HIGH",
        "_timing": {"budget_s": 480.0, "elapsed_s": 200.0, "est_model_call_s": 7.0,
                    "model_calls_timed": 38, "est_tool_round_s": 2.0,
                    "phase_seconds": {"observe": 75.0, "triage": 22.0, "log_intelligence": 6.0,
                                      "investigate": 61.0, "discriminate": 18.0,
                                      "synthesize": 11.0, "critique": 3.0, "falsify": 5.0}},
        "_verdict_layers": {"observation": {"symptom_observable_now": False,
                                            "measurements": ["queue depth 27"]},
                            "log_insights": {}, "discrimination": {}},
        "diff_first": {"not_causes": ["a"], "unchecked_leads": ["ModifySecurityGroupRules"]},
        "_guardrails": {"branch_verdicts": [{"service": "ecs", "n_refuted": 2}]},
        "alternatives_considered": [{"hypothesis": "ecs env vars", "reason": "REFUTED: env ok"}],
        "_falsification": {"survived": True},
    }
    p = tmp_path / "live.json"
    p.write_text(json.dumps(run), encoding="utf-8")
    res = mod.replay(str(p), tty=True, out=io.StringIO())
    lines = res["lines"]
    assert lines[0].strip().startswith("1:13 ! Measuring the symptom is taking longer than planned")
    assert any("Ruled out: ecs: REFUTED: env ok" in ln for ln in lines)
    assert lines[-1].strip().startswith("3:20 ■ Investigation finished in 3:20")
    assert res["elapsed_s"] == 200.0

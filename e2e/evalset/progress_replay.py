"""Replay a saved run's timing through cctl's live progress, offline.

    python e2e/evalset/progress_replay.py <run>/live.json [--tty] [--json]

What it uses from the run file: each step's measured seconds (_timing
.phase_seconds), the budget, the model/tool pace estimates, and what each step
produced that the report kept (_verdict_layers, diff_first, branch verdicts,
alternatives, falsification, root cause). Those go through the real
cloudctl.ai.progress code and the real terminal view on a simulated clock, so
the output is exactly what a person would have seen at those timings.

What it does not have: the individual cloud reads and model calls (the report
keeps only counts), branch conclusions the report did not keep, and how long
the steps after the graph took. Those lines are left out or marked, never
invented. No AWS, no model.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cloudctl.ai import budget as B
from cloudctl.ai import progress as P
from cloudctl.output.progress_view import ProgressView


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


class PlainConsole:
    """Prints what the terminal view prints, with Rich markup removed."""

    def __init__(self, tty: bool, out=sys.stdout) -> None:
        self.is_terminal = tty
        self.out = out
        self.lines: list[str] = []

    def print(self, text: str = "", **_k) -> None:
        plain = re.sub(r"\[/?(dim|green|cyan|yellow|bold)\]", "", text).replace("\\[", "[")
        self.lines.append(plain)
        print(plain, file=self.out)

    def status(self, text: str):
        console = self

        class _S:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def update(self, t):
                console.last_status = t
        return _S()


def _hypotheses(rep: dict) -> list[dict]:
    alts = rep.get("alternatives_considered") or []
    out = []
    for bv in (rep.get("_guardrails") or {}).get("branch_verdicts") or []:
        svc = bv.get("service", "?")
        reason = ""
        for a in alts:
            if svc.lower() in str(a.get("hypothesis", "")).lower():
                reason = a.get("hypothesis", "")
        out.append({"service": svc, "reason": reason})
    return out


def _branches(rep: dict) -> list[dict]:
    alts = rep.get("alternatives_considered") or []
    out = []
    for bv in (rep.get("_guardrails") or {}).get("branch_verdicts") or []:
        svc = bv.get("service", "?")
        concl = ""
        for a in alts:
            if svc.lower() in str(a.get("hypothesis", "")).lower():
                concl = a.get("reason", "")
        if not concl:
            concl = "(the run file did not keep this branch's conclusion)"
        n_ref, n_conf = int(bv.get("n_refuted") or 0), int(bv.get("n_confirmed") or 0)
        downs = [str(x) for x in bv.get("downgrades") or []]
        n_untested = max(0, int(bv.get("n_predictions") or 0) - n_ref - n_conf)
        preds = ([{"verdict": "REFUTED"} for _ in range(n_ref)]
                 + [{"verdict": "CONFIRMED"} for _ in range(n_conf)]
                 + [{"verdict": "UNTESTED", **({"_downgraded": downs[i]} if i < len(downs) else {})}
                    for i in range(n_untested)])
        out.append({"hypothesis": {"service": svc}, "confirmed": bool(bv.get("confirmed")),
                    "conclusion": concl, "predictions_tested": preds})
    return out


def replay(path: str, tty: bool = False, json_out: bool = False, out=sys.stdout) -> dict:
    rep = json.loads(Path(path).read_text(encoding="utf-8"))
    tm = rep.get("_timing") or {}
    ps = tm.get("phase_seconds") or {}
    layers = rep.get("_verdict_layers") or {}
    clk = Clock()
    budget = B.RunBudget(float(tm.get("budget_s") or 480.0), clock=clk)
    budget._est_call = float(tm.get("est_model_call_s") or budget._est_call)
    budget._n_calls = int(tm.get("model_calls_timed") or 0)
    budget._est_tools = float(tm.get("est_tool_round_s") or 0.0)
    prog = P.Progress(clock=clk)
    prog.bind_budget(budget)
    prog.set_limit(clk.t + B.ceiling_s(budget) + 45.0)
    console = PlainConsole(tty, out)
    view = ProgressView(console, "lines", "-" if json_out else None)
    view.attach(prog)

    def run_for(seconds: float) -> None:
        end = clk.t + seconds
        while clk.t < end:
            clk.t = min(end, clk.t + 1.0)
            prog.tick()

    def step(name: str, seconds: float, out_: dict, phase: str = "verdict") -> None:
        prog.stage_start(name, deadline=budget.phase_end(phase))
        run_for(seconds)
        note, items = P.node_findings(name, out_)
        prog.stage_end(name, note)
        for kind, msg in items:
            prog.emit(kind, msg, name)

    with view:
        # prefetch runs inside observe and is already in its seconds.
        step("observe", ps.get("observe", 0),
             {"observation": layers.get("observation") or {}}, "observe")
        step("diff_first", ps.get("diff_first_wait", 0), {"diff_first": rep.get("diff_first") or {}},
             "triage")
        step("triage", ps.get("triage", 0), {"hypotheses": _hypotheses(rep)}, "triage")
        # investigate and log_intelligence run side by side
        prog.stage_start("investigate", deadline=budget.phase_end("investigate"))
        prog.stage_start("log_intelligence", deadline=budget.phase_end("log_intelligence"))
        li_s, inv_s = ps.get("log_intelligence", 0), ps.get("investigate", 0)
        run_for(min(li_s, inv_s))
        first, second = (("log_intelligence", {"log_insights": layers.get("log_insights") or {}}),
                         ("investigate", {"branch_results": _branches(rep)}))
        if li_s > inv_s:
            first, second = second, first
        for name, o in (first,):
            note, items = P.node_findings(name, o)
            prog.stage_end(name, note)
            for kind, msg in items:
                prog.emit(kind, msg, name)
        run_for(abs(inv_s - li_s))
        note, items = P.node_findings(second[0], second[1])
        prog.stage_end(second[0], note)
        for kind, msg in items:
            prog.emit(kind, msg, second[0])
        step("discriminate", ps.get("discriminate", 0),
             {"discrimination": layers.get("discrimination") or {}})
        step("synthesize", ps.get("synthesize", 0), {"final_report": rep})
        if "critique" in ps:
            step("critique", ps["critique"], {"final_report": rep})
        if "falsify" in ps:
            step("falsify", ps["falsify"], {"final_report": rep})
        # Graph overhead the phase timings do not cover (state passing, checks).
        gap = float(tm.get("elapsed_s") or 0) - prog.elapsed()
        if gap > 0:
            run_for(gap)
        prog.done(f"Investigation finished in {P.fmt_s(prog.elapsed())}, "
                  f"confidence {rep.get('confidence', '?')}")
    return {"elapsed_s": round(prog.elapsed(), 1), "summary": prog.summary(),
            "lines": console.lines}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("run", help="a saved run's live.json")
    ap.add_argument("--tty", action="store_true", help="as in a terminal (live line, fewer printed lines)")
    ap.add_argument("--json", action="store_true", help="also print every event as JSON lines on stderr")
    a = ap.parse_args()
    res = replay(a.run, a.tty, a.json)
    print(f"\n[replay] {len(res['lines'])} lines, {res['summary']['events']} events, "
          f"{len(res['summary']['slow_notices'])} slow notice(s), simulated {P.fmt_s(res['elapsed_s'])}",
          file=sys.stderr)


if __name__ == "__main__":
    main()

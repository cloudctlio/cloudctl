"""progress.py — live status for one investigation.

Why this exists: an agent-mode investigation takes several minutes, and until
now the person running it saw one spinner line ("Claude is driving the
investigation...") until the answer appeared. They could not tell whether cctl
was working, what it had found, or why it was taking longer than usual.

A Progress object is the run's event stream. The graph, the budgeted tool
runner and the steps after the graph report into it:

  * stages: when each step starts and ends, with how long it took;
  * checks: each cloud read as it starts and ends (what it is reading);
  * findings: what each step found (possible causes, supported or ruled-out
    causes, changes that line up with the onset, the draft root cause);
  * slow notices: a plain reason whenever a step runs past its share of the
    time budget, or the run passes its overall budget, naming what it is
    still waiting on (a cloud read, a model reply) and when cctl will cut it
    off;
  * skips: work the budget dropped to finish on time.

Nothing here calls a model. Every message is built from data the run already
has (node outputs, the budget's clock and estimates, tool names and inputs),
so it costs no tokens and reads the same for any model, cloud or IaC tool.

Consumers subscribe with add_sink(fn); fn gets each Event. The CLI prints
milestones and keeps a live status line, the MCP server turns events into
progress notifications, and anything else can write them as JSON lines
(Event.to_dict()). A sink that raises is ignored: progress must never break
an investigation.

NULL is a do-nothing stand-in for code that runs outside an investigation
(unit tests, ad-hoc use), so callers never need to check for None.
"""
from __future__ import annotations

import collections
import itertools
import json
import os
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

# Event kinds. Stable strings: JSON consumers key on them.
STAGE_START = "stage_start"
STAGE_END = "stage_end"
CHECK = "check"              # a cloud read started
CHECK_DONE = "check_done"    # a cloud read finished (or failed / timed out)
FINDING = "finding"          # something the run found so far
RULED_OUT = "ruled_out"      # a cause the run tested and set aside
SLOW = "slow"                # a step or the run is past its share of the budget, and why
SKIPPED = "skipped"          # work the budget dropped to finish in time
HEARTBEAT = "heartbeat"      # still working, nothing new for a while
WAITING = "waiting_for_user"  # paused on a question to the operator
DONE = "done"

KINDS = (STAGE_START, STAGE_END, CHECK, CHECK_DONE, FINDING, RULED_OUT, SLOW,
         SKIPPED, HEARTBEAT, WAITING, DONE)

DEFAULT_TICK_S = 1.0          # watchdog / status-line refresh
DEFAULT_HEARTBEAT_S = 20.0    # "still working" after this long with no event
SLOW_REPEAT_S = 45.0          # repeat a slow notice for a stage at most this often
SLOW_MODEL_CALL_S = 12.0      # a model reply slower than this is worth naming
SLOW_TOOL_ROUND_S = 10.0      # a round of cloud reads slower than this too


def fmt_s(seconds: float | None) -> str:
    """0:42, 3:05, 12:00 — minutes:seconds, the way people read a clock."""
    if seconds is None:
        return "?"
    s = max(0, int(round(seconds)))
    return f"{s // 60}:{s % 60:02d}"


def _env_float(name: str, default: float) -> float:
    try:
        v = float(os.environ.get(name, "") or default)
        return v if v > 0 else default
    except (TypeError, ValueError):
        return default


def _short(text: Any, n: int = 140) -> str:
    s = " ".join(str(text or "").split())
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


@dataclass
class Event:
    seq: int
    t: float                  # seconds since the run started
    kind: str
    message: str              # one plain line a person can read
    stage: str | None = None
    data: dict = field(default_factory=dict)
    budget_s: float | None = None   # the analysis budget, when there is one

    def to_dict(self) -> dict:
        return {"seq": self.seq, "t": round(self.t, 1), "kind": self.kind,
                "stage": self.stage, "message": self.message,
                "budget_s": self.budget_s, "data": self.data}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), default=str)


# Plain labels for the investigation's steps (graph node names).
STAGE_LABELS = {
    "observe": "Measuring the symptom",
    "diff_first": "Comparing live state with your IaC and recent changes",
    "triage": "Listing possible causes",
    "investigate": "Testing each possible cause",
    "log_intelligence": "Scanning logs for patterns",
    "discriminate": "Weighing the causes against each other",
    "clarify": "Checking whether it needs to ask you anything",
    "synthesize": "Writing the root cause",
    "critique": "Reviewing the answer",
    "falsify": "Trying to disprove the answer",
    "reinvestigate": "Taking a second look",
    "iac_fix": "Finding the fix in your IaC",
    "claim_checks": "Checking each claim against what cctl read",
    "remediation_check": "Checking the fix steps",
}


class Progress:
    def __init__(self, sink: Callable[[Event], None] | None = None, *,
                 clock: Callable[[], float] = time.monotonic,
                 heartbeat_s: float | None = None,
                 tick_s: float | None = None,
                 keep: int = 400):
        self._clock = clock
        self.t0 = clock()
        self._lock = threading.RLock()
        self._seq = itertools.count(1)
        self._sinks: list[Callable[[Event], None]] = []
        self._tickers: list[Callable[["Progress"], None]] = []
        if sink is not None:
            self._sinks.append(sink)
        self.heartbeat_s = heartbeat_s or _env_float("CLOUDCTL_PROGRESS_HEARTBEAT_S",
                                                     DEFAULT_HEARTBEAT_S)
        self.tick_s = tick_s or _env_float("CLOUDCTL_PROGRESS_TICK_S", DEFAULT_TICK_S)
        self.events: collections.deque[Event] = collections.deque(maxlen=keep)
        self.budget = None                    # a cloudctl.ai.budget.RunBudget, when bound
        self.limit_at: float | None = None    # absolute clock time of the hard stop
        self._stages: dict[str, dict] = {}    # active stages
        self.stage_seconds: dict[str, float] = {}
        self._inflight: dict[int, dict] = {}
        self._ids = itertools.count(1)
        self._last_emit = self.t0
        self._over_budget_noted = False
        self._limit_noted = False
        self._slow: list[str] = []
        self._findings: list[str] = []
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.paused = False

    # ── wiring ───────────────────────────────────────────────────────────────
    @property
    def active(self) -> bool:
        return True

    def add_sink(self, fn: Callable[[Event], None]) -> None:
        with self._lock:
            self._sinks.append(fn)

    def add_ticker(self, fn: Callable[["Progress"], None]) -> None:
        """fn(progress) runs on every watchdog tick (a live status line)."""
        with self._lock:
            self._tickers.append(fn)

    def bind_budget(self, budget) -> None:
        """The run's RunBudget: its phase plan says when a step is late, its
        estimates say whether the model or the cloud reads are slow."""
        with self._lock:
            self.budget = budget
        try:
            budget.progress = self
        except Exception:  # noqa: BLE001
            pass

    def set_limit(self, at: float | None) -> None:
        """Absolute clock time by which the whole command stops."""
        with self._lock:
            self.limit_at = at

    # ── clock ────────────────────────────────────────────────────────────────
    def elapsed(self) -> float:
        return self._clock() - self.t0

    def _budget_total(self) -> float | None:
        b = self.budget
        if b is not None and getattr(b, "bounded", False):
            return b.total
        return None

    def _budget_elapsed(self) -> float | None:
        b = self.budget
        if b is not None and getattr(b, "bounded", False):
            return b.elapsed()
        return None

    # ── emitting ─────────────────────────────────────────────────────────────
    def emit(self, kind: str, message: str, stage: str | None = None, **data) -> Event:
        with self._lock:
            ev = Event(next(self._seq), self.elapsed(), kind, message, stage,
                       {k: v for k, v in data.items() if v is not None},
                       self._budget_total())
            self.events.append(ev)
            self._last_emit = self._clock()
            if kind == SLOW:
                self._slow.append(message)
            elif kind in (FINDING, RULED_OUT):
                self._findings.append(message)
            sinks = list(self._sinks)
        for fn in sinks:
            try:
                fn(ev)
            except Exception:  # noqa: BLE001 — progress never breaks a run
                pass
        return ev

    def finding(self, message: str, stage: str | None = None, **data) -> Event:
        return self.emit(FINDING, message, stage, **data)

    def ruled_out(self, message: str, stage: str | None = None, **data) -> Event:
        return self.emit(RULED_OUT, message, stage, **data)

    def skipped(self, what: str, stage: str | None = None) -> Event:
        return self.emit(SKIPPED, f"Skipped {what} to stay inside the time budget", stage,
                         what=what)

    # ── stages ───────────────────────────────────────────────────────────────
    def stage_start(self, name: str, label: str | None = None,
                    deadline: float | None = None) -> None:
        label = label or STAGE_LABELS.get(name, name)
        with self._lock:
            self._stages[name] = {"label": label, "started": self._clock(),
                                  "deadline": deadline, "last_slow": None}
        planned = None
        if deadline is not None and deadline != float("inf"):
            planned = round(deadline - self.t0, 1)
        self.emit(STAGE_START, label, name, planned_end_s=planned)

    def stage_end(self, name: str, note: str | None = None, **data) -> float:
        with self._lock:
            st = self._stages.pop(name, None)
        took = (self._clock() - st["started"]) if st else 0.0
        with self._lock:
            self.stage_seconds[name] = round(self.stage_seconds.get(name, 0.0) + took, 2)
        label = (st or {}).get("label") or STAGE_LABELS.get(name, name)
        msg = f"{label} ({fmt_s(took)})" + (f": {note}" if note else "")
        self.emit(STAGE_END, msg, name, seconds=round(took, 1), **data)
        return took

    @contextmanager
    def stage(self, name: str, label: str | None = None,
              deadline: float | None = None) -> Iterator["Progress"]:
        self.stage_start(name, label, deadline)
        try:
            yield self
        finally:
            self.stage_end(name)

    def active_stages(self) -> list[tuple[str, dict]]:
        with self._lock:
            return sorted(self._stages.items(), key=lambda kv: kv[1]["started"])

    # ── in-flight work ───────────────────────────────────────────────────────
    def activity(self, label: str, stage: str | None = None, *, emit: bool = False,
                 kind: str = "tool", **data) -> int:
        """Something the run is waiting on (a cloud read, a model reply).
        Returns a token for activity_done. With emit=True a CHECK event goes
        out (cloud reads); model calls are tracked silently."""
        tok = next(self._ids)
        with self._lock:
            self._inflight[tok] = {"label": label, "stage": stage, "kind": kind,
                                   "started": self._clock()}
        if emit:
            self.emit(CHECK, f"Checking {label}", stage, **data)
        return tok

    def activity_done(self, token: int, outcome: str | None = None, *,
                      emit: bool = False, **data) -> None:
        with self._lock:
            a = self._inflight.pop(token, None)
        if a is None or not emit:
            return
        took = self._clock() - a["started"]
        msg = f"{a['label']}: {outcome or 'done'} ({took:.1f} s)"
        self.emit(CHECK_DONE, msg, a["stage"], seconds=round(took, 1), outcome=outcome, **data)

    def inflight(self) -> list[dict]:
        """What the run is waiting on now, longest-running first."""
        now = self._clock()
        with self._lock:
            items = [dict(v, age=now - v["started"]) for v in self._inflight.values()]
        return sorted(items, key=lambda a: -a["age"])

    def _waiting_on(self, n: int = 3) -> str:
        items = self.inflight()
        if not items:
            return ""
        parts = [f"{a['label']} ({a['age']:.0f} s)" for a in items[:n]]
        more = len(items) - n
        if more > 0:
            parts.append(f"{more} more")
        return ", ".join(parts)

    # ── status line ──────────────────────────────────────────────────────────
    def status_line(self) -> str:
        """One line for a live display: clock against the budget, the step,
        and what it is waiting on."""
        el = self.elapsed()
        total = self._budget_total()
        clock = f"{fmt_s(el)} / {fmt_s(total)} budget" if total else fmt_s(el)
        stages = self.active_stages()
        step = " + ".join(s["label"] for _, s in stages) if stages else "Working"
        wait = self._waiting_on(2)
        line = f"{clock} · {step}"
        if wait:
            line += f" · waiting on {wait}"
        if self.paused:
            line += " · paused for your answer"
        return line

    # ── watchdog ─────────────────────────────────────────────────────────────
    def _pace_reasons(self) -> list[str]:
        """Why things are slow, from the budget's own measurements."""
        out: list[str] = []
        b = self.budget
        if b is None or not getattr(b, "bounded", False):
            return out
        try:
            est_call = float(b.est_call_s())
            n_calls = int(getattr(b, "_n_calls", 0) or 0)
            est_tools = float(b.est_tool_round_s())
            if n_calls and est_call >= SLOW_MODEL_CALL_S:
                out.append(f"model replies are slow right now (about {est_call:.0f} s each)")
            if est_tools >= SLOW_TOOL_ROUND_S:
                out.append(f"cloud API reads are slow (about {est_tools:.0f} s per round)")
            if b.tool_calls >= b.max_tool_calls:
                out.append(f"it has used all {b.max_tool_calls} cloud reads one run may make")
        except Exception:  # noqa: BLE001
            pass
        return out

    def _slow_message(self, name: str, st: dict, now: float) -> str:
        label = st["label"]
        ran = now - st["started"]
        late_by = now - st["deadline"]
        msg = (f"{label} is taking longer than planned: {fmt_s(ran)} so far, "
               f"{fmt_s(late_by)} past its share of the time budget.")
        wait = self._waiting_on(3)
        if wait:
            msg += f" Still waiting on {wait}."
        reasons = self._pace_reasons()
        if reasons:
            msg += " " + "; ".join(r[0].upper() + r[1:] for r in reasons) + "."
        if self.limit_at is not None:
            msg += (f" cctl stops waiting soon and goes on with what it has;"
                    f" the analysis ends by {fmt_s(self.limit_at - self.t0)} at the latest.")
        else:
            msg += " cctl stops waiting soon and goes on with what it has."
        return msg

    def tick(self) -> None:
        """One watchdog pass: slow notices, the over-budget notice, the
        heartbeat, and the status-line tickers. Called every tick_s by the
        watchdog thread; tests call it directly with a fake clock."""
        now = self._clock()
        if not self.paused:
            for name, st in self.active_stages():
                dl = st.get("deadline")
                if dl is None or dl == float("inf") or now <= dl:
                    continue
                last = st.get("last_slow")
                if last is not None and now - last < SLOW_REPEAT_S:
                    continue
                with self._lock:
                    if name in self._stages:
                        self._stages[name]["last_slow"] = now
                self.emit(SLOW, self._slow_message(name, st, now), name,
                          late_by_s=round(now - dl, 1),
                          waiting_on=[a["label"] for a in self.inflight()[:5]])

            total, b_el = self._budget_total(), self._budget_elapsed()
            if total and b_el is not None and b_el > total and not self._over_budget_noted:
                self._over_budget_noted = True
                stages = self.active_stages()
                doing = stages[0][1]["label"].lower() if stages else "wrapping up"
                msg = (f"Past the {fmt_s(total)} analysis budget while {doing}. ")
                reasons = self._pace_reasons()
                if reasons:
                    msg += "; ".join(r[0].upper() + r[1:] for r in reasons) + ". "
                if self.limit_at is not None:
                    msg += (f"cctl keeps the best answer it has and stops by "
                            f"{fmt_s(self.limit_at - self.t0)} at the latest.")
                else:
                    msg += "cctl keeps the best answer it has and finishes up."
                self.emit(SLOW, msg, "run", over_budget_s=round(b_el - total, 1))

            if self.limit_at is not None and now > self.limit_at and not self._limit_noted:
                self._limit_noted = True
                self.emit(SLOW, "Hit the hard time limit: reporting the best answer found so far.",
                          "run")

            if now - self._last_emit >= self.heartbeat_s:
                stages = self.active_stages()
                step = stages[0][1]["label"] if stages else "Working"
                msg = f"Still working: {step.lower()}"
                wait = self._waiting_on(3)
                if wait:
                    msg += f", waiting on {wait}"
                self.emit(HEARTBEAT, msg + ".", stages[0][0] if stages else None)

        with self._lock:
            tickers = list(self._tickers)
        for fn in tickers:
            try:
                fn(self)
            except Exception:  # noqa: BLE001
                pass

    def start_watchdog(self) -> None:
        with self._lock:
            if self._thread is not None:
                return
            self._stop.clear()

            def _run():
                while not self._stop.wait(self.tick_s):
                    try:
                        self.tick()
                    except Exception:  # noqa: BLE001
                        pass

            self._thread = threading.Thread(target=_run, daemon=True, name="cctl-progress")
            self._thread.start()

    def stop_watchdog(self) -> None:
        with self._lock:
            t, self._thread = self._thread, None
        self._stop.set()
        if t is not None and t is not threading.current_thread():
            t.join(timeout=2)

    # ── pause for an operator question ───────────────────────────────────────
    @contextmanager
    def waiting_for_user(self, question: str) -> Iterator[None]:
        self.paused = True
        self.emit(WAITING, f"Waiting for your answer: {_short(question, 200)}", None)
        try:
            yield
        finally:
            self.paused = False
            self._last_emit = self._clock()

    # ── end ──────────────────────────────────────────────────────────────────
    def done(self, message: str | None = None, **data) -> Event:
        el = self.elapsed()
        total = self._budget_total()
        msg = message or f"Analysis finished in {fmt_s(el)}"
        if total and message is None:
            msg += f" (budget {fmt_s(total)})"
        return self.emit(DONE, msg, None, elapsed_s=round(el, 1), **data)

    def summary(self) -> dict:
        """Kept in the report (_progress): where the time went and every slow
        notice the person saw."""
        with self._lock:
            return {"elapsed_s": round(self.elapsed(), 1),
                    "stage_seconds": dict(self.stage_seconds),
                    "events": len(self.events),
                    "slow_notices": list(self._slow),
                    "findings": list(self._findings[-30:])}


class _NullProgress:
    """Same interface, does nothing: what code outside an investigation gets."""

    active = False
    paused = False
    budget = None

    def __getattr__(self, name):
        def _noop(*_a, **_k):
            return None
        return _noop

    def activity(self, *_a, **_k) -> int:
        return 0

    @contextmanager
    def stage(self, *_a, **_k):
        yield self

    @contextmanager
    def waiting_for_user(self, *_a, **_k):
        yield

    def inflight(self) -> list:
        return []

    def summary(self) -> dict:
        return {}

    def status_line(self) -> str:
        return ""


NULL = _NullProgress()


def of(budget) -> Progress | _NullProgress:
    """The progress stream bound to a RunBudget, or NULL."""
    p = getattr(budget, "progress", None)
    return p if p is not None else NULL


# ── describing work, from data the run already has ───────────────────────────

_ARG_KEYS = ("resource_hint", "resource_name", "service_type", "service", "operation",
             "metric_name", "namespace", "log_group", "pattern", "query", "event_name",
             "function_name", "cluster", "name")


def describe_tool(name: str, inp: dict | None) -> str:
    """'aws_read ecs.describe_services' / 'tail_logs cctl-worker' — the tool's
    own name plus its most telling arguments. Generic: no per-tool table."""
    inp = inp if isinstance(inp, dict) else {}
    svc, op = inp.get("service"), inp.get("operation")
    if isinstance(svc, str) and isinstance(op, str):
        return _short(f"{name} {svc}.{op}", 80)
    bits = []
    for k in _ARG_KEYS:
        v = inp.get(k)
        if isinstance(v, (str, int, float)) and str(v).strip() and str(v) not in bits:
            bits.append(str(v))
        if len(bits) >= 2:
            break
    return _short(f"{name} {' '.join(bits)}".strip(), 80)


def describe_result(raw: Any) -> str:
    """'ok', 'failed: AccessDenied…', 'timed out', '12 items' from a tool's raw
    JSON output, without interpreting what it means."""
    try:
        d = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return "ok"
    if isinstance(d, dict):
        if d.get("timed_out"):
            return "timed out"
        if d.get("error"):
            return "failed: " + _short(d["error"], 80)
        for v in d.values():
            if isinstance(v, list):
                return f"{len(v)} item{'s' if len(v) != 1 else ''}"
    if isinstance(d, list):
        return f"{len(d)} item{'s' if len(d) != 1 else ''}"
    return "ok"


def _cause_text(c: Any) -> str:
    if isinstance(c, str):
        return c
    if isinstance(c, dict):
        ch = c.get("change") if isinstance(c.get("change"), dict) else c
        who = ch.get("resource_name") or ch.get("resource_key") or ""
        what = ch.get("event_name") or ch.get("summary") or ch.get("what") or ""
        when = ch.get("time") or ""
        s = " ".join(x for x in (what, "on " + who if who else "", "at " + when if when else "") if x)
        return s or json.dumps(c, default=str)
    return str(c)


def node_findings(name: str, out: dict | None) -> tuple[str | None, list[tuple[str, str]]]:
    """What a graph step found, read from what it returned: (a short note for
    its 'done' line, [(kind, message), ...]). Never raises."""
    try:
        return _node_findings(name, out if isinstance(out, dict) else {})
    except Exception:  # noqa: BLE001
        return None, []


def _node_findings(name: str, out: dict) -> tuple[str | None, list[tuple[str, str]]]:
    items: list[tuple[str, str]] = []
    note = None
    if name == "observe":
        obs = out.get("observation") or {}
        if isinstance(obs, dict) and obs:
            now = obs.get("symptom_observable_now")
            if now is True:
                items.append((FINDING, "The symptom is visible in the data now"))
            elif now is False:
                items.append((FINDING, "The symptom is not visible in the metrics right now"))
            onset = obs.get("onset_estimate")
            if onset and str(onset).lower() not in ("unknown", "untested", "none"):
                items.append((FINDING, f"Started around {_short(onset, 60)}"))
            meas = obs.get("measurements") or []
            if isinstance(meas, list) and meas:
                note = f"{len(meas)} measurement{'s' if len(meas) != 1 else ''}"
                items.append((FINDING, f"Measured: {_short(meas[0], 160)}"))
        fmap = out.get("failure_map") or []
        if isinstance(fmap, list) and fmap:
            names = [str(f.get("component") if isinstance(f, dict) else f) for f in fmap[:4]]
            items.append((FINDING, "Failing now: " + ", ".join(names)))
    elif name == "diff_first":
        df = out.get("diff_first") or {}
        if isinstance(df, dict) and df.get("ran") is not False:
            causes = df.get("causes") or []
            for c in causes[:3]:
                items.append((FINDING, f"Change that lines up with the onset: {_short(_cause_text(c), 160)}"))
            leads = df.get("unchecked_leads") or []
            for c in leads[:2]:
                items.append((FINDING, f"Recent change to check: {_short(_cause_text(c), 160)}"))
            nots = df.get("not_causes") or []
            if nots:
                items.append((RULED_OUT, f"{len(nots)} recent change{'s' if len(nots) != 1 else ''} "
                                         "ruled out (undone or re-applied since)"))
            drift = df.get("drift") or []
            if drift:
                items.append((FINDING, f"{len(drift)} setting{'s' if len(drift) != 1 else ''} "
                                       "differ from your IaC"))
            note = (f"{len(causes)} likely, {len(leads)} to check, {len(nots)} ruled out"
                    if (causes or leads or nots) else "no recent change found")
    elif name == "triage":
        hyps = out.get("hypotheses") or []
        if hyps:
            names = []
            for h in hyps:
                if isinstance(h, dict):
                    why = _short(h.get("reason", ""), 70)
                    names.append(f"{h.get('service', '?')} ({why})" if why else str(h.get("service", "?")))
            note = f"{len(hyps)} to test"
            items.append((FINDING, f"{len(hyps)} possible cause{'s' if len(hyps) != 1 else ''} "
                                   "to test: " + "; ".join(names)))
    elif name in ("investigate", "reinvestigate"):
        brs = out.get("branch_results") or []
        sup = 0
        for br in brs:
            if not isinstance(br, dict):
                continue
            svc = (br.get("hypothesis") or {}).get("service", "?")
            concl = _short(br.get("conclusion", ""), 160) or "no conclusion recorded"
            preds = [p for p in (br.get("predictions_tested") or []) if isinstance(p, dict)]
            refuted = sum(1 for p in preds if p.get("verdict") == "REFUTED")
            if br.get("confirmed"):
                sup += 1
                items.append((FINDING, f"Supported: {svc}: {concl}"))
            elif refuted:
                items.append((RULED_OUT, f"Ruled out: {svc}: {concl}"))
            else:
                items.append((FINDING, f"Not settled: {svc}: {concl}"))
        if brs:
            note = f"{sup} of {len(brs)} supported"
    elif name == "log_intelligence":
        li = out.get("log_insights") or {}
        if isinstance(li, dict) and not li.get("_error"):
            obs = li.get("key_observations") or []
            if obs:
                items.append((FINDING, f"Logs: {_short(obs[0], 160)}"))
            cat = li.get("cause_category")
            if cat and cat != "unclear":
                note = f"points to {cat}"
    elif name == "discriminate":
        d = out.get("discrimination") or {}
        if isinstance(d, dict) and d.get("cause_category") and not d.get("_error"):
            note = f"most likely a {d['cause_category']} problem"
            items.append((FINDING, f"Most likely a {d['cause_category']} problem "
                                   f"({d.get('cause_category_confidence', '?')} confidence)"))
    elif name == "synthesize":
        r = out.get("final_report") or {}
        if isinstance(r, dict) and r.get("root_cause"):
            note = f"{r.get('confidence', '?')} confidence"
            items.append((FINDING, f"Draft root cause: {_short(r['root_cause'], 200)}"))
    elif name == "critique":
        if out.get("critique_feedback"):
            note = "asked for a second look"
            items.append((FINDING, f"Review wants a second look at: {_short(out['critique_feedback'], 160)}"))
        elif out.get("final_report"):
            note = "answer kept"
    elif name == "falsify":
        r = out.get("final_report") or {}
        f = r.get("_falsification") if isinstance(r, dict) else None
        if isinstance(f, dict):
            if f.get("survived"):
                note = "the answer held up"
            elif f.get("resolved") == "pending_reinvestigation":
                note = "found a doubt; taking a second look"
                items.append((FINDING, f"Possible hole in the answer: {_short(f.get('reasoning'), 160)}"))
            else:
                note = "found a doubt; confidence lowered"
                items.append((FINDING, f"Doubt kept on record: {_short(f.get('reasoning'), 160)}"))
    return note, items

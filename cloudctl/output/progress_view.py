"""Terminal view of an investigation's live progress (cloudctl.ai.progress).

In a terminal: one live status line (clock against the budget, the step,
what it is waiting on) plus a printed line for each milestone: a step
finished, something found, a cause ruled out, a slow step and why, work
skipped to stay on time. Piped or in CI: the same milestone lines, with step
starts and periodic "still working" lines, and no live display.

Modes (``--progress`` / CLOUDCTL_PROGRESS):
  lines    the default described above
  verbose  also a line for every cloud read and its outcome
  off      only the old one-line spinner, no milestone lines

JSON lines (``--progress-json PATH`` / CLOUDCTL_PROGRESS_JSON): every event,
one JSON object per line, for a wrapper, a service or a dashboard. "-" means
stderr. Works with any mode, "off" included.

Rich is imported lazily so this module loads without it (tests use a stand-in
console with print/status/is_terminal).
"""
from __future__ import annotations

import sys
import threading
from typing import IO, Any

from cloudctl.ai import progress as P

MODES = ("lines", "verbose", "off")

_SYMBOL = {
    P.STAGE_START: ("→", "dim"),
    P.STAGE_END: ("✓", "green"),
    P.FINDING: ("•", "cyan"),
    P.RULED_OUT: ("✗", "dim"),
    P.SLOW: ("!", "yellow"),
    P.SKIPPED: ("–", "dim"),
    P.HEARTBEAT: ("…", "dim"),
    P.WAITING: ("?", "bold"),
    P.CHECK: ("·", "dim"),
    P.CHECK_DONE: ("·", "dim"),
    P.DONE: ("■", "bold"),
}


def _escape(text: str) -> str:
    try:
        from rich.markup import escape
        return escape(text)
    except Exception:  # noqa: BLE001
        return text.replace("[", "\\[")


class ProgressView:
    """Subscribe it to a Progress with attach(); use it as a context manager
    around the work so the live line starts and stops cleanly."""

    def __init__(self, console: Any, mode: str = "lines", json_path: str | None = None,
                 live: bool = True, initial: str = "Starting the investigation"):
        self.console = console
        self.mode = mode if mode in MODES else "lines"
        self.tty = bool(getattr(console, "is_terminal", False))
        self.live = live and self.tty
        self.initial = initial
        self._status = None
        self._lock = threading.Lock()
        self._json: IO[str] | None = None
        self._own_json = False
        if json_path:
            if json_path == "-":
                self._json = sys.stderr
            else:
                self._json = open(json_path, "a", encoding="utf-8")  # noqa: SIM115
                self._own_json = True

    # ── wiring ───────────────────────────────────────────────────────────────
    def attach(self, progress: P.Progress) -> P.Progress:
        progress.add_sink(self.on_event)
        progress.add_ticker(self.on_tick)
        return progress

    def __enter__(self) -> ProgressView:
        if self.live:
            try:
                self._status = self.console.status(f"[dim]{_escape(self.initial)}...[/dim]")
                self._status.__enter__()
            except Exception:  # noqa: BLE001 — another live display is running
                self._status = None
        return self

    def __exit__(self, *exc) -> None:
        self._stop_live()
        if self._json is not None:
            try:
                self._json.flush()
                if self._own_json:
                    self._json.close()
            except Exception:  # noqa: BLE001
                pass
            self._json = None

    def _stop_live(self) -> None:
        with self._lock:
            st, self._status = self._status, None
        if st is not None:
            try:
                st.__exit__(None, None, None)
            except Exception:  # noqa: BLE001
                pass

    # ── events ───────────────────────────────────────────────────────────────
    def wants_line(self, ev: P.Event) -> bool:
        if self.mode == "off":
            return False
        if ev.kind in (P.CHECK, P.CHECK_DONE):
            return self.mode == "verbose"
        if ev.kind in (P.STAGE_START, P.HEARTBEAT):
            # The live line already shows the current step and that it is
            # alive; without one (piped, CI, a log file) print them.
            return self._status is None
        return True

    def line(self, ev: P.Event) -> str:
        sym, style = _SYMBOL.get(ev.kind, ("•", ""))
        text = f"[{style}]{sym}[/{style}] " if style else f"{sym} "
        body = _escape(ev.message)
        if ev.kind == P.SLOW:
            body = f"[yellow]{body}[/yellow]"
        elif ev.kind in (P.RULED_OUT, P.SKIPPED, P.HEARTBEAT, P.STAGE_START,
                         P.CHECK, P.CHECK_DONE):
            body = f"[dim]{body}[/dim]"
        return f"  [dim]{P.fmt_s(ev.t):>5}[/dim] {text}{body}"

    def on_event(self, ev: P.Event) -> None:
        if self._json is not None:
            try:
                with self._lock:
                    self._json.write(ev.to_json() + "\n")
                    self._json.flush()
            except Exception:  # noqa: BLE001
                pass
        if ev.kind == P.WAITING:
            # A question to the operator: the live line would draw over the
            # prompt, so it stops for the rest of the run (lines go on).
            self._stop_live()
        if self.wants_line(ev):
            try:
                self.console.print(self.line(ev), highlight=False, soft_wrap=True)
            except TypeError:
                self.console.print(self.line(ev))

    def on_tick(self, progress: P.Progress) -> None:
        st = self._status
        if st is None or progress.paused:
            return
        try:
            st.update(f"[dim]{_escape(progress.status_line())}[/dim]")
        except Exception:  # noqa: BLE001
            pass


def resolve_mode(flag: str | None) -> str:
    import os
    raw = (flag or os.environ.get("CLOUDCTL_PROGRESS", "") or "lines").strip().lower()
    return raw if raw in MODES else "lines"


def resolve_json_path(flag: str | None) -> str | None:
    import os
    return flag or os.environ.get("CLOUDCTL_PROGRESS_JSON") or None

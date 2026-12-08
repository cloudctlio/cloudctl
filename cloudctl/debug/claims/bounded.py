"""Hold the claim checks' extra cloud reads to the command's time limit.

The claim checks run after the investigation and may read more (how many
tasks are running, whether a log line exists). Without a deadline those reads
could push a run past its time limit; with one, a read that would start too
late, or would run past it, comes back as an error, which the checks already
treat as "not read". Each read also shows in the live progress.
"""
from __future__ import annotations

import time

from cloudctl.ai import progress as _p
from cloudctl.ai.budget import run_with_timeout


def bounded_reader(reader, deadline: float | None, progress=None):
    """Hold the claim checks' extra cloud reads to the command's deadline (so
    they cannot push the run past its time limit) and show each read in the
    live progress. A read past the deadline comes back as an error, which the
    checks already treat as "not read"."""
    if reader is None:
        return reader
    prog = progress if progress is not None else _p.NULL
    read0, tail0 = getattr(reader, "_read", None), getattr(reader, "_tail", None)

    def _call(label: str, fn):
        left = None if deadline is None else deadline - time.monotonic()
        if left is not None and left <= 0:
            return {"error": "the analysis time limit was reached; not read"}
        tok = prog.activity(label, "claim_checks", emit=True)
        out = None
        try:
            out = fn() if left is None else run_with_timeout(fn, left)
            return out
        finally:
            prog.activity_done(tok, _p.describe_result(out) if out is not None else "not read",
                               emit=True)

    if read0 is not None:
        reader._read = lambda svc, op, params: _call(f"aws_read {svc}.{op}",
                                                     lambda: read0(svc, op, params))
    if tail0 is not None:
        reader._tail = lambda hint, minutes, pattern: _call(f"tail_logs {hint}",
                                                            lambda: tail0(hint, minutes, pattern))
    return reader

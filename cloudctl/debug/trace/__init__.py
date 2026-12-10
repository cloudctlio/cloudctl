"""Trace, rule out, prove: an investigation that measures instead of guessing.

  1. map      the app's flow map from its IaC source (any tool, no state
              needed) or, with no IaC, from the live resources
  2. trace    each hop's own health from data every service has by default
              (queue depth, dead letters, errors, timeouts, task counts, log
              lines); the first hop that is broken while what feeds it is not
  3. rule out every setting that changed since the app was healthy (audit
              log, IaC history, drift) gets a predicted footprint from its
              kind and direction; candidates whose footprint contradicts what
              the broken hop shows are crossed off, with the reason
  4. prove    the survivor is checked by cctl's own evaluators over the live
              config (IAM policy evaluation, security-group rules, limits
              against measured durations, on/off state); cloud checkers such
              as the IAM simulator are an optional second opinion
  5. verdict  a structured answer (broken hop, causing change, evidence,
              proof, fix, what data was missing) worded without a model

Nothing here needs tracing, flow logs, a config recorder or Logs Insights.
Where data is thin the verdict says exactly what was missing and lowers its
confidence instead of guessing."""

__all__ = ["run_trace"]


def run_trace(*a, **kw):  # noqa: ANN002, ANN003, ANN201
    from cloudctl.debug.trace.engine import run_trace as _run  # noqa: PLC0415
    return _run(*a, **kw)

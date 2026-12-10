"""The combined investigation: the symptom's request path first, then every
change (IaC vs its previous version, live config vs the IaC), each checked
against what the path needs, and a fix chosen by rule. See engine.py."""

from cloudctl.debug.combined.engine import Verdict, investigate  # noqa: F401
from cloudctl.debug.combined.report import to_result


def run(iac_root, symptom: str, **kw) -> dict:
    """investigate() + to_result() in one call."""
    from cloudctl.debug.trace.flowmap import from_source
    v = investigate(iac_root, symptom, **kw)
    return to_result(v, from_source(iac_root).rtypes)

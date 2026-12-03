"""Setting Provenance Graph (SPG): cctl's own engine for turning a diagnosis
into a verified cause and a fix at the owning source line.

The unit of analysis is one *setting* on one resource (a timeout, an env var,
a policy statement, an enabled flag), with where it is declared and how its
value got there. Three parts:

  graph   ``build``: every setting that changed since the last healthy state,
          from IaC source history (any tool), live drift and change events,
          each with an owner (IaC address, file, line) and provenance.
  ledger  ``ledger``: the model (or a text linker) proposes claims that point
          at changes in the graph; cctl's verifier kernel proves or refutes
          each one. Only proven claims reach a fix.
  fix     ``fixgen``: compiles a proven claim into a fix: revert or patch the
          changed source line, or reapply the IaC for drift.

Model-agnostic and IaC-agnostic by construction: nothing here calls a model,
and Terraform, OpenTofu, CDK, CloudFormation and Pulumi map into one shape.
"""

from cloudctl.debug.spg.model import Claim, Delta, FixPlan, Owner, SPGResult, Verdict

__all__ = ["analyze", "Claim", "Delta", "FixPlan", "Owner", "SPGResult", "Verdict"]


def analyze(*args, **kwargs):  # noqa: ANN002, ANN003, ANN201
    from cloudctl.debug.spg.engine import analyze as _analyze  # noqa: PLC0415
    return _analyze(*args, **kwargs)

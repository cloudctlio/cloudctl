# Solver spike (offline, practice faults only)

First step of the "solver plus recorder" design. Reads the orders app's Terraform and
handler code, turns ~50 settings into facts, and asks Z3 for the smallest set of settings
whose change would let every request path and capacity check pass again.

Code: `cloudctl/solver/` (hcl_snapshot, code_calls, model, aws_types, diagnose).
Install: `pip install -e ".[solver]"`. Run: `python e2e/solver_spike/run_practice.py`
and `python e2e/solver_spike/run_benign.py`. No AWS calls.

## What this does and does not show
* Feasibility on SEEN faults, not accuracy. The model was written by someone who had read
  these faults' definitions. Blind faults b02-b10 were not opened.
* Metrics are stand-ins: request rates come from each fault's load profile (+/-10%), and
  durations come from one fixed healthy file (`healthy_metrics.json`). Live runs will use
  CloudWatch and will be noisier.
* The 60 s "order finishes within" target (`targets.json`) is an assumption the owner
  must declare; b01 depends on it.
* "With history" uses the healthy snapshot as a stand-in for the change recorder. It
  misses a change that was made and undone between snapshots.

## Known modelling errors found
* Worker timeout raised above the queue's visibility timeout is reported as a broken
  order path. In AWS this risks duplicate processing, it does not stop orders. The rule
  should compare visibility to the measured run time, and report timeout > visibility as
  a warning. Left as is so the benign check stays honest.
* The proof (minimal conflicting facts) can include facts that only rule out imagined
  rewirings, e.g. other IAM statements. The fix list is the useful output.

Results: `results.md`, `results.json`, `benign_results.json`.

# Claim checks

`cctl debug --agent` writes its root cause in prose. Before this, a clause
like "silently killing workers" reached the user unchecked; on the w02 fault
all four worker tasks were in fact still running. Claim checks look at every
claim in the report against what cctl read, read more where a claim needs
it, and take out what the data contradicts.

## How a report is checked

1. **Split** (`extract.py`). Each root-cause clause and each evidence item is
   a claim. Splitting respects parentheses, quotes and dotted names.
2. **Kind.** English patterns only, no cloud or service vocabulary:

   | kind      | example                                    | backed by |
   |-----------|--------------------------------------------|-----------|
   | workload  | workers killed, tasks exit, pods crash     | running and desired counts, and stops in the window |
   | absence   | zero 'processed job' lines after 19:14:39Z | a log search for exactly that, over that window |
   | change    | timeout reduced from 30s to 3s             | the IaC history (SPG deltas), else the fetched data |
   | fact      | sg-069b… allows port 80                    | its identifiers, times or quotes in the fetched data |
   | inference | this blocks all HTTPS calls                | nothing can show it directly: labelled, not checked |

3. **Check** (`check.py`). Verdicts: supported, refuted, unbacked,
   not checkable. A workload claim with no long-running workload of that name
   (a Lambda "crash") is checked against its log lines as a fact. An absence
   scoped to a baseline window or a metric is not checkable. A change is
   judged by an IaC delta only when the claim names the changed resource.
4. **Act** (`apply.py`, `check_report`):
   - a refuted root-cause clause is removed (a sentence that opens with it
     goes with it); a refuted opening claim keeps its text and sets LOW;
   - a refuted evidence item moves to `refuted_claims`;
   - an unbacked workload or absence evidence item moves to
     `unverified_claims`; an unbacked root-cause one is listed there too;
   - confidence drops one step when anything was refuted, and one step for
     unbacked workload or absence claims in the root cause, unless the
     untraced-claims rule already took that step. Unbacked facts are left to
     that rule, so nothing is counted twice.
   - everything goes in `report["claim_checks"]`, and every read a check
     made is added to the fetched data under a `claim_check:` key.

## Reads

`reader.py` is the interface; `aws.py` reads ECS services and their stopped
tasks, Auto Scaling groups and their terminations, and CloudWatch Logs,
through cctl's read-only `aws_read` and `tail_logs`. A cloud without a reader
leaves workload and absence claims as not checkable and says so.

## Switches

`CLOUDCTL_CLAIM_CHECKS=0` turns the checks off; `=offline` checks against the
fetched data only and makes no new reads. The checks run after the SPG
confidence step, so a raise from the engine's proof cannot undo a drop here.

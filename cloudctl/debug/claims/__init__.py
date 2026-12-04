"""Claim checks: nothing reaches the root cause that cctl's own data does not
back.

The investigator writes the root cause in prose. Some of it is fact with a
value in it (an ARN, a port, a time) that the provenance pass can look up in
what cctl fetched. Some of it is not: "silently killing workers", "no jobs
were processed after 19:14", "the timeout was reduced from 30 to 3". Prose
like that went straight to the user unchecked, and on w02 it was wrong (the
four worker tasks kept running).

This package splits the report into claims, gives each a kind, and checks
each kind against the data that would show it, fetching that data when cctl
has not already:

  fact        a value that must appear in fetched data
  workload    something stopped, crashed, exited, was killed or is not
              running: checked against the running and desired counts and
              the recent stops of that workload
  absence     "no X", "zero X", "never X": backed only by a search for X that
              covered the window and came back empty
  change      "changed/reduced/set from A to B": backed by the IaC history
              (the Setting Provenance Graph) or by both values in fetched data
  inference   a consequence the data cannot show directly ("this blocks all
              HTTPS calls"): kept, and labelled as reasoning, not observed

A claim the data contradicts is removed from the report; one nothing backs
is flagged; confidence moves with both. See check.py for the checks and
apply.py for what happens to the report.

Kinds and verdicts are cloud-neutral. The reads that back a workload or an
absence claim go through a Reader; aws.py is the AWS reader. A cloud without
a reader leaves those claims as not checkable, and says so.
"""

from cloudctl.debug.claims.apply import check_report  # noqa: F401

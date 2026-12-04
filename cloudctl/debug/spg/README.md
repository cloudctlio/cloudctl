# Setting Provenance Graph (SPG)

cctl's own engine for turning a diagnosis into the right IaC fix, for any IaC
tool on AWS, Azure and GCP. It works on settings, not prose:

1. **Graph.** Every setting that changed since the last healthy state: IaC
   source changes (diff against a baseline directory or git revision), live
   drift, and who made each change (cloud change history).
2. **Claims.** The diagnosis is linked to changes in the graph. A claim must
   point at a change that exists; prose alone can't become a fix.
3. **Kernel.** Each claim is checked: the change exists, the diagnosis doesn't
   call it harmless, it landed before the symptom, it sits on the path from
   what failed, and (when a model is learned) the error text fits its kind.
4. **Fix compiler.** A verified claim gets a fix at the exact owning line: a
   revert patch for an IaC change, or "re-apply the IaC" for out-of-band drift.

## IaC tools

| Tool | Clouds | Tested |
|---|---|---|
| Terraform, OpenTofu, GCP Infrastructure Manager (runs Terraform) | all | bench on 3 apps, 30 faults |
| CDK for Terraform | all | fixtures |
| Pulumi (code and YAML, stack config) | all | parity app (10 faults), fixtures |
| CloudFormation, SAM | AWS | fixtures |
| CDK (code, cdk.json context) | AWS | parity app (10 faults), fixtures |
| Bicep, ARM | Azure | fixtures only |
| Deployment Manager | GCP | fixtures only |
| Config Connector, Azure Service Operator, ACK, Crossplane | GCP, Azure, AWS | fixtures only |

## Change history

One shape (`history.ChangeEvent`) for every cloud: AWS CloudTrail (and AWS
Config) records, Azure Activity Log (deployment correlation ids mark a change
as made by an IaC deployment), GCP Cloud Audit Logs. The agent that made a
change (Terraform, CDK, Pulumi, console, CLI, SDK, ...) is read from the user
agent and caller fields. Azure and GCP parsers are tested on fixtures only.

## Try it

    # in a debug run: the healthy baseline is a directory or git revision
    CLOUDCTL_SPG_BASELINE=<rev-or-dir> cctl debug ...
    # optional learned signatures
    CLOUDCTL_SPG_SIGNATURES=signatures.json

With a baseline set, the engine picks the fix: its patch becomes `iac_fix`
(`"source": "spg"`) and its steps replace the model's, and the edit is
checked with `terraform validate` / `cdk synth` like today's. When it proves
no fix, today's model-proposed edit is used (`"source": "today"`).

    CLOUDCTL_SPG_PICK=0      # keep today's pick; the engine's result still goes in "spg"
    CLOUDCTL_SPG_COMPARE=1   # also run today's step; kept in "iac_fix_today"

    # before a deploy: exit code 2 when a change would break a request path
    python -m cloudctl.debug.spg.predeploy --iac . --plan plan.json
    python -m cloudctl.debug.spg.predeploy --iac . --baseline origin/main

Plans it reads: `terraform show -json` (also tofu, CDKTF, Infrastructure
Manager), `aws cloudformation describe-change-set`, two CDK synth templates,
`pulumi preview --json`, `az deployment ... what-if`. Any tool can use the
source diff against the last deployed revision instead.

## Offline results

See `e2e/evalset/SPG_RESULTS.md`, `SPG_PARITY.md` and `SPG_PREDEPLOY.md`,
including what each number does not show.

## Confidence: when the proof settles a contest

`confidence.py` runs after the engine in `cctl debug`. When a proven change
is the change the root cause names (same resource, the bad value the root
cause cites, and the old value or the setting's name), it gives back the
steps the investigator's contest rules took off ("two hypotheses retain
support", "winning hypothesis has no confirmed prediction"). It never undoes
a falsification doubt, a refuted prediction, or the penalty for claims that
could not be traced to fetched data. What it did is in `spg_confidence`.

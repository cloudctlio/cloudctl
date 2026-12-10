# cctl evaluation set

A fixed set of 30 faults on three small AWS apps, recorded once against real AWS
and replayed offline as many times as needed. It measures how often cctl finds the
right root cause **and** the right IaC fix, with a range instead of a single
number, and says *why* runs miss so fixes can target a kind of failure rather than
one scenario.

## What's here

| App | Shape | Split | Faults |
|---|---|---|---|
| `orders` | API Gateway → Lambda → DynamoDB + SQS → Lambda → S3 + EventBridge → Lambda | tune | o00-o10 |
| `worker` | SQS → ECS Fargate service (own VPC, public subnets) → DynamoDB, config in SSM | tune | w00-w08 |
| `pipeline` | S3 → EventBridge → Step Functions (Lambda, Lambda, DynamoDB, SNS) | **held out** | p00-p09 |

Kinds of failure covered: IAM, config/env, network, drift (out-of-band changes),
timeouts, limits/concurrency, throttling, two faults at once, red herrings
(a harmless change shipped with the fault), stale incidents (an earlier, fixed
incident still in the logs), delayed telemetry (cctl runs minutes after the
change), silent failures (nothing logs an error), and a healthy control per app.
`python evalset.py list` shows every fault.

**Held-out rule:** don't look at `pipeline` results while changing cctl. Tune on
`orders` and `worker`; check `pipeline` only to see whether a change generalizes.
If tune accuracy goes up and held-out doesn't, the change was fitted to the
scenarios. The held-out app has no network fault (it has no VPC).

## Four IaC tools

Each app is written four times, with the same resources and the same deployed names:
Terraform (`apps/<app>`), CloudFormation (`ports/cloudformation/<app>/template.yaml`),
CDK in Python (`ports/cdk/<app>`) and Pulumi in Python (`ports/pulumi/<app>`). The
Lambda and ECS code in `apps/<app>/src` is shared; the CloudFormation template inlines
it (`# @inline src/x.py` lines, rendered when the app is copied for a run).

Each fault runs on one tool, spread so every tool gets faults on at least two apps and
on the held-out app:

| Tool | Faults |
|---|---|
| Terraform | o01 o07 o08 w02 w05 p03 p08 |
| CloudFormation | o00 o04 o10 w03 w06 p02 p05 p09 |
| CDK (Python) | o02 o06 o09 w01 w08 p00 p04 p07 |
| Pulumi (Python) | o03 o05 w00 w04 w07 p01 p06 |

A fault's catalog entry carries `"iac"` and a `"ports"` block per tool: that tool's
edits and its ground-truth addresses and fix regexes (`WorkerFunction`, `worker-fn`,
`grant_write_data(task_role)`). AWS actions, reverts, waits, symptoms and the root
cause stay the same on every tool. The Terraform addresses are kept as `tf_resources`
so the scorer still accepts the deployed names, and the scorer accepts any tool's
address form (`WorkerFunction (AWS::Lambda::Function)`, CDK's hashed logical id, a
Pulumi URN). `--iac <tool>` runs every fault that has a port on that tool instead.

cctl gets the IaC root of whatever tool deployed the app. Its fix step
(`cloudctl/debug/iac_fix.py`) finds the blamed resource in CloudFormation (a property,
or a `!Sub ${Prefix}-x` pattern, or the deployed stack's resource list when
`CLOUDCTL_CFN_STACK` is set, which the harness does), CDK and Pulumi (keyword strings
and f-string name patterns; Pulumi's local state) as well as Terraform, and checks a
suggested edit with cfn-lint, a CDK synth or the Pulumi program under Pulumi's mocks.

Differences that remain: CloudFormation has no table-item resource, so the CFN and CDK
pipeline ports seed the catalog table with a small custom-resource Lambda
(`<prefix>-seed`); no fault touches it. CDK and CloudFormation deploy through a stack, so
a failed deploy rolls back; Terraform and Pulumi leave what was created.

## How a fault is recorded (live, on a machine with AWS access)

For each fault, `record`:

1. deploys a **fresh stack** for that fault only (names `cctl-ev-<fault>-<random>`,
   tags `project=cctl-evalset`, `eval_run=<prefix>`), in a working copy of the app
   under `runs/<fault>/iac` (the repo's files are never edited);
2. runs healthy traffic for 4 minutes and checks the app is healthy. If it still isn't
   after 2 more minutes, the fault is **not injected and cctl doesn't run**: the stack
   is destroyed and `runs/<fault>/invalid.json` says why. Whatever cctl found on an app
   that was already broken would be about that breakage, not the fault, so invalid
   recordings are listed in the scorecard and never counted (live or replay);
3. injects the fault: a "bad commit" (Terraform edits + apply) and/or an
   out-of-band change made with the AWS API, as written in `catalog/<app>.json`;
4. waits until the symptom shows (queue backlog, 5xx, failed executions...);
5. runs `cloudctl debug --agent --iac-root runs/<fault>/iac` with
   `CLOUDCTL_RECORD` (every read cctl makes) and `CLOUDCTL_DIFF_FIRST_RECORD`.
   With `--engine spg` (the default) cctl also gets the untouched app as its healthy
   baseline (`runs/<fault>/baseline`), so the Setting Provenance Graph picks the fix,
   and today's fix step runs on the same diagnosis for comparison (`iac_fix_today`;
   the scorecard shows both). `--engine today` runs the old fix step alone;
6. runs a **coverage sweep** (`sweep.py`): cctl's own read tools on every resource
   in the state, so replays can answer reads the live run didn't make (no model cost);
7. saves the injected Terraform + state (`snapshot/`), then **destroys the stack**.

Because each fault has its own stack, one fault's errors can't leak into the next
one's logs or metrics (the cause of the s3/s4 "blames the previous scenario"
results on Dec 2). o08 and p09 leave an earlier incident in the logs on purpose.

Recording is resumable: a fault with `runs/<id>/done.json` is skipped (an invalid one
is recorded again).

Line endings: the apps deploy shell and Python files into Linux, so `.gitattributes`
keeps them LF and `copy_app` rewrites any CRLF to LF in the working copy. A Windows
checkout made with `core.autocrlf=true` before that (the first w02 recording) gave
the ECS worker a CRLF entrypoint, which crashed every task before the fault went in.

## How it's replayed (anywhere with a model key)

`replay --runs N` reruns cctl N times per recorded fault with `CLOUDCTL_REPLAY`
pointing at the recording. No deploy, no AWS reads: a local proxy (`leakguard.py`)
lets only model and sign-in endpoints through and refuses and counts anything else,
so a replay can't quietly read the live account. Each result records its replay
fidelity (share of reads served from the recording); runs under 80% are flagged
`low_fidelity` and left out of accuracy.

Replays still call the model, so they measure cctl's run-to-run variation, which
is the point of repeating them.

## Scoring

`score` gives, per split, per app and per kind of failure:

- full pass rate (root cause, resource named, IaC resource, IaC fix, drift-safe
  remediation, red herring avoided, under 10 minutes on live runs);
- root-cause-right rate;
- a 95% range (Wilson interval, each fault counted once);
- the spread across repeats (run 1 of every fault, run 2, ...);
- flaky faults (pass on some runs, fail on others);
- failure classes, counted over runs: `wrong_cause`, `fell_for_red_herring`,
  `blamed_stale_incident`, `missed_fault`, `not_localized`, `wrong_resource`,
  `wrong_fix`, `widened_permissions`, `iac_change_for_drift`, `direct_aws_change`,
  `false_alarm`, `overconfident`, `no_answer`, `too_slow`, `low_fidelity`.

With 30 faults the range is wide (about ±15 points at 80%). It's honest about
that instead of reporting one number.

## Emulator check (before any live recording)

`python evalset.py emulate` runs every fault against a local AWS emulator (moto's
server mode, in-process, no Docker, no AWS account): fresh empty account per fault,
deploy the app, inject the fault (edits, reverts and driver actions; waits are
skipped), check that the fault landed, destroy, and check nothing is left in state
or tagged with the run.

"Landed" means: a plan of the healthy files against the injected deployment changes
at least one of the IaC resources each ground-truth fault names (after ignoring
whatever a plan shows right after a clean deploy, which is the emulator's own
noise). A control must change nothing. Drift that a plan can't see is a warning,
not a failure.

The emulator deploys Terraform only. For a fault on another tool it does two things:
it builds what that tool would deploy for the healthy and the injected app (the
template, the CDK synth, or the resources the Pulumi program registers under mocks)
and checks the edits change the resources the ground truth names; then it runs the
fault's Terraform twin (same names, same AWS actions) through the emulator for
everything else. `validate` runs the first part too.

It checks the **harness only**. The emulator runs no Lambda or ECS code, enforces
no IAM and writes no CloudTrail, logs or metrics, so it sends no traffic, sees no
symptom and never runs cctl. A pass here says the fault deploys, injects and tears
down; only a live recording says what cctl makes of it. Needs
`pip install "moto[server]>=5"`. Results go to `runs/emulator/`.

## Commands

```
python evalset.py validate               # offline: edits apply/revert on each fault's tool, terraform
                                         # validate + fmt, cfn-lint, CDK synth, Pulumi mocks, the
                                         # edits land on the ground truth's resources, ports deploy
                                         # the same names (--skip-tool cdk to leave one out)
python evalset.py emulate                # offline: deploy/inject/teardown each fault in a local emulator
python evalset.py preflight              # AWS identity, Lambda headroom, cctl found
python evalset.py record --app orders    # live, about 20-30 min per fault
python evalset.py record o06 w02         # just these
python evalset.py record --iac terraform # every fault on Terraform (as before ports)
python evalset.py status
python evalset.py replay --runs 3        # offline, model cost only
python evalset.py replay --split tune --runs 3 --jobs 2
python evalset.py score                  # writes runs/scorecard.md and .json
python evalset.py teardown               # destroy anything a stopped recording left
```

Environment: `AWS_PROFILE`/`AWS_REGION` as usual, `TERRAFORM_BIN` if terraform
isn't on PATH (cctl's IaC fix check is given the same Terraform through
`CLOUDCTL_TERRAFORM_BIN`, so an older one first on PATH can't fail every fix
check; each run's meta records it as `fix_check_terraform`), `CCTL_BIN` if `cloudctl` isn't on PATH, `CCTL_PYTHON` for the
Python that has cctl (found next to `cloudctl` by default), `EVALSET_RUNS` to keep
results elsewhere, `CLOUDCTL_MODEL_PROVIDER` / `CLOUDCTL_MODEL` to replay with
another model.

### On the Windows laptop (Git Bash)

```
cd ~/cloudctl-e2e && git fetch origin && git checkout test/evalset
source .venv/Scripts/activate && pip install -e . "moto[server]>=5"
export PYTHONUTF8=1 AWS_PROFILE=AdministratorAccess-866018956458 AWS_REGION=us-east-1
export TERRAFORM_BIN=/c/Users/haris/bin/terraform1.exe
cd e2e/evalset && python evalset.py validate && python evalset.py emulate && python evalset.py preflight
python evalset.py record --app orders 2>&1 | tee -a record-orders.log
```

The ports need, on the laptop, beyond what Terraform needs (each needs a yes before
installing): `pip install aws-cdk-lib constructs pulumi pulumi-aws cfn-lint`, Node.js
(aws-cdk-lib runs on it) and the Pulumi CLI (`PULUMI_BIN` if not on PATH; state stays
in the app's own folder, no Pulumi account). `preflight` says what's missing; faults on
a tool that isn't ready are skipped, not failed. The CDK ports are deployed with
CloudFormation from the synthesized template, so the CDK CLI and `cdk bootstrap` are
not needed.

Run `record` in its own Git Bash window (it runs for hours). If it stops, run it
again: finished faults are skipped. Then `teardown` to make sure nothing is left.

## Cost and time

- **AWS**: cents per fault (Lambda, SQS, DynamoDB on demand, four small Fargate tasks for
  under an hour, two public IPv4 addresses, CloudWatch Logs). Well under $5 for all 30.
- **Model, live recording**: one cctl run per fault, about $0.60-1.50 each on
  Sonnet: roughly **$20-45** for all 30.
- **Model, replays**: about the same per run: 3 runs of all 30 is roughly
  **$55-135**. A cheaper model or provider cuts this.
- **Time**: deploy 2-4 min, baseline 4, symptom 1-8, cctl 5-10, sweep 1-3,
  destroy 2-5: about 20-30 min per fault, so **10-15 hours** for all 30 (o08 and
  p09 add 11 minutes each). One app at a time works. CloudFormation and CDK stacks
  deploy and delete a few minutes slower than Terraform (stack waiters poll every
  10 s, and a Lambda in a VPC takes longest to delete), so expect the high end.

## Limits

- `o02` needs 11 unreserved Lambda concurrency; on an account with the default
  10 it is skipped (asking AWS for a higher quota brings it back).
- Fuzzy replay matches can serve a near-but-not-identical read; fidelity shows
  how much of a run that was. Exact and "near" matches (same read, different time
  window) are counted as faithful; matches on the resource name alone are counted
  too, fallbacks are not.
- The ground truth is regexes over cctl's text. Each fault's written root cause
  and reverse edit are checked against them in `tests/test_evalset.py`, but a
  right answer worded very differently can still score as a miss: read the
  failing runs before trusting a drop.

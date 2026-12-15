# Blind fault set (b01-b10)

Ten faults written on Dec 15, 2026 without reading the combined engine's code, rules,
design docs, past results or miss analyses. They exist to give a hint-free accuracy number
for the engine frozen at `hintfree.FROZEN_ENGINE_COMMIT`.

**Keep engine work out of this folder.** Anyone tuning an engine (rules, prompts, needs,
symptom parsing) must not open anything under `blind/`: the catalog files show the edits,
and `sealed/answers.json` is the answer key. Once an engine change is made with these in
view, they stop being blind, the same as o00-w08.

- `catalog/<app>.json`: what the harness needs to run a fault (IaC tool, phases, load,
  symptom, symptom check). Same format as `../catalog/`, minus the answer: no `title`,
  `kinds`, `split` or `ground_truth`. Each edit phase is one deploy and one commit in the
  test repo's git history (the hint-free harness commits it as "Update infrastructure").
- `sealed/answers.json`: per fault the title, kinds, tags, ground truth (same keys as the
  catalog's), port ground truth, an `expected_fix` where undoing the edits isn't the right
  answer, and notes (setup, break, how the symptom shows, teardown, AWS cost, Lambda
  concurrency). Read it only to score.
- `check_blind.py`: offline checks (no AWS, Terraform, CDK or Pulumi). Loads the faults the
  way the harness does, checks the recording view holds nothing from the key, and runs the
  catalog's own checks, the hint-free symptom check, edit anchors and reverts on the fault's
  tool and its Terraform twin, Python compile / YAML parse of the injected ports, and the
  expected answer and the other fair fixes through `score.score_one`. It prints the sealed
  key's sha256. `tests/test_evalset_blind.py` covers the harness side.

Sealed key sha256 at commit time: see the commit message (`check_blind.py` prints the current one).

## The ten

| id | app | IaC | kind of outage | symptom (what on-call reports) |
|----|-----|-----|----------------|--------------------------------|
| b01 | orders | Terraform | change, plus an unrelated change in the same commit | orders stay PENDING a long time, no errors |
| b02 | orders | CDK | change | processing slow, some orders never complete, duplicate confirmations |
| b03 | orders | CloudFormation | change, plus an unrelated change in the same commit | orders complete but no confirmations |
| b04 | orders | Pulumi | **no change** (outside the app) | many POST /orders errors, slow completion |
| b05 | worker | Pulumi | change, plus an unrelated change in the same commit | jobs stopped completing, work piling up |
| b06 | worker | Terraform | change in an **older commit**, unrelated newest commit | workers keep restarting, queue backing up |
| b07 | worker | CloudFormation | **no change** (outside the app) | jobs take 10+ minutes, no errors |
| b08 | pipeline | Pulumi | change | every pipeline run fails |
| b09 | pipeline | CloudFormation | change in an **older commit**, unrelated newest commit | every run fails, no FAILED row |
| b10 | pipeline | CDK | **no change** (input data) | about a third of files fail |

Tools: Terraform 2, CloudFormation 3, CDK 2, Pulumi 3. No-change: 3. Older commit: 2.

AWS cost: about $0.75 for all ten (each $0.04-0.08, except b05 up to $0.30 for its KMS key),
on top of the usual model cost of each engine run.

Lambda concurrency: all fit the account limit of 10 except **b04, which uses the whole account
pool on purpose** for about 20 minutes. While it runs every Lambda in the account is throttled.
b02 peaks around 6-8.

## How the harness runs them

- **Loading.** `evalset.py <command> --set blind` (or `--set all`). Commands that run an
  engine (`record`, `replay`, `models`, `rescore-combined`) load these faults with no
  answers at all (`catalog.load(set="blind", answers=False)`: no title, kinds or ground
  truth). `catalog.answered()` merges `sealed/answers.json` in only when the run is scored,
  after every engine has finished. `list` shows them by name only. `score`, `engines` and
  `validate` read the key (they score or check; no engine runs). A blind run is checked for
  blaming another planted fault of the blind set only.
- **Older-commit faults (b06, b09).** `record --healthy-ref release` gives the engines the
  "Release" commit (the last deploy while the app was healthy) as the healthy IaC: exported
  from the run's own git history to `runs/<id>/healthy-release/`, passed to the SPG fix step
  as `CLOUDCTL_SPG_BASELINE` and to the combined engine as `--baseline`. Every change since
  then is in view, the bad one and the unrelated newer one alike, which is what a user who
  knows "it worked at the last release" would give. The default, `--healthy-ref prev`, keeps
  HEAD~1, so b06/b09 then test whether an engine looks past the newest commit on its own.
  Replays and offline re-scores reuse the commit the recording used (`harness.healthy_ref`
  in `live.meta.json`). The commits are minutes apart; nothing backdates them.
- **Driver actions.** orders `hog_account_concurrency` (a Lambda `reports-export-<rand>`
  with its own role, tagged `team=reporting` and `project=cctl-evalset` but not with the
  app's `eval_run`; invoked asynchronously `invocations_per_concurrency` x the account limit;
  queued runs expire after 30 minutes and are never retried), worker `send_job_burst`
  (SendMessageBatch, not in the driver's own sent list), pipeline `start_extra_uploads`
  (a second uploader thread that stops with the driver).
- **Cleanup.** What an action makes outside the stack (b04's function, role and log group) is
  listed in `state.json` before it is made, deleted when the recording ends (also with
  `--keep`, because it can hold the account's whole Lambda pool), and `teardown` deletes
  anything still listed.
- **Symptom checks.** orders `pending_min` (orders older than 20 s still PENDING in a sample
  of 40) and `post_non2xx_ratio_min` (POSTs since the fault that weren't 2xx: 429, 5xx or no
  answer).
- **b04's guard.** `requires.lambda_account_limit_max: 50` skips it on a bigger account, and
  `record` skips it unless `--allow-account-wide` is given: it throttles every Lambda in the
  account for about 20 minutes.
- **Scoring.** `fix_alternatives` (b05: grant kms:Decrypt, or take the key off the queue; a
  kms:* grant still fails). `iac_change_optional` with `optional_fix_any` (b07: more worker
  tasks or autoscaling; b10: sku-6 added to the catalog seed): no diff passes as before, and a
  diff passes only if it matches those, read from the whole diff and the fix's resource. This
  is loose on purpose: it can't tell more workers from fewer, so the cause must still be right.
- **Kinds**: `older-commit`, `no-change` and `data` stay as `tags`; b10 has no fitting kind.

## Laptop dry-run, before the first live record

1. `python e2e/evalset/blind/check_blind.py` (10/10, prints the key's sha256).
2. `python e2e/evalset/evalset.py validate --set blind` with Terraform, cfn-lint, Node/CDK and
   Pulumi on the PATH (not yet run anywhere).
3. `python e2e/evalset/evalset.py preflight --set blind`: shows the Lambda account limit
   (b04 needs 50 or less) and whether the frozen engine matches 627b595.
4. One cheap fault first, e.g. `record b08 --set blind --with-combined`, then
   `record b06 --set blind --with-combined --healthy-ref release`, and check
   `runs/<id>/live.meta.json` (`harness`, `phases`, `symptom_seen`) before the rest.
5. b04 last, only with `--allow-account-wide`, on an account where nothing else needs Lambda
   for 20 minutes.

## Not covered

- An expired certificate or secret: none of the three apps uses one, and adding one would
  change the base app every fault deploys from.
- `evalset.py validate` (terraform validate/fmt, cfn-lint, CDK synth, Pulumi mocks) has not
  been run on these: the tools aren't in the environment they were written in. Run it on the
  laptop before the first live record. Terraform edits were aligned by hand for `fmt`.
- The three driver actions and two checks are tested against fake AWS clients only; none has
  run against AWS. The emulator check (`evalset.py emulate`) doesn't model them.

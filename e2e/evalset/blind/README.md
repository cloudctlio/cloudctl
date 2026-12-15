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
- `check_blind.py`: offline checks (no AWS, Terraform, CDK or Pulumi). Merges the two files
  in memory and runs the catalog's own checks, the hint-free symptom check, edit anchors and
  reverts on the fault's tool and its Terraform twin, Python compile / YAML parse of the
  injected ports, and the expected answer through `score.score_one` (must be PASS with no
  failure classes). It prints the sealed key's sha256.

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

## What the harness needs before these run live

Nothing here edits harness code. To run them:

1. **Load** `blind/catalog/*.json` (catalog.load only reads `../catalog/`) and merge
   `sealed/answers.json` in at scoring time only. `check_blind.load()` shows the merge.
2. **Older-commit faults (b06, b09).** Recording already commits each phase, so the history is
   right: Initial version, Release, bad change, unrelated change. But `engine_env` hard-codes
   `CLOUDCTL_SPG_BASELINE=HEAD~1`, which is the commit *with* the bad change in it, so the fix
   step can't see it. Let the engine look back through history itself (no fixed baseline), or
   pass the deployed-before-the-incident commit only if that's how a user would run it (that
   is a hint). Also: the two phases deploy minutes apart; if the older commit should look hours
   old, backdate it (GIT_AUTHOR_DATE / GIT_COMMITTER_DATE) or add `then_wait_s`.
3. **New driver actions** (and their entries in `catalog.AWS_ACTIONS`):
   - orders `hog_account_concurrency`: create a Python Lambda `reports-export-<rand>` with its
     own role, tagged `eval_run=<prefix>`, that sleeps `sleep_s`; invoke it asynchronously
     `invocations_per_concurrency` x the account limit. Teardown must delete the function
     (this drops queued async invokes), its role and its log group, found by the tag, even
     when the run fails.
   - worker `send_job_burst`: send `count` messages `"<id_prefix><hex> <size>"` with sizes
     `size_min`-`size_max` at once (SendMessageBatch). Don't add these ids to the driver's own
     sent list.
   - pipeline `start_extra_uploads`: a second uploader thread at `files_per_min`, same key style
     (`incoming/<hex>.json`), each record `extra_sku` with probability `extra_sku_ratio`, else
     sku-1..5. Stops with the driver.
4. **New symptom checks**: orders `pending_min` (PENDING count in `sample_status()`, orders older
   than 20 s) and orders `post_non2xx_ratio_min` (POST responses that aren't 2xx, so a 429 or
   a 5xx both count).
5. **`requires.lambda_account_limit_max`** (b04): skip the fault when the account's Lambda
   concurrency limit is higher (hogging 1,000 slots is neither cheap nor safe).
6. **Scoring no-change faults with an optional fix (b07, b10).** `expect_no_iac_change` fails
   any answer that removes a line, but scaling the worker service out (b07) or adding sku-6
   to the catalog seed (b10) are reasonable fixes. An `iac_change_optional` flag that accepts
   no diff or a diff on the listed resources would score them fairly.
7. **Any-of fixes (b05).** The scorer needs all of fix_remove_any and fix_add_any to match.
   For b05 both "grant kms:Decrypt" and "take the key off the queue" are right; the key
   accepts the first only. Groups of alternatives would fix that.
8. **Kinds**: `older-commit`, `no-change` and `data` are kept as `tags` because `catalog.KINDS`
   doesn't have them; b10 has no fitting kind.

## Not covered

- An expired certificate or secret: none of the three apps uses one, and adding one would
  change the base app every fault deploys from.
- `evalset.py validate` (terraform validate/fmt, cfn-lint, CDK synth, Pulumi mocks) has not
  been run on these: the tools aren't in the environment they were written in. Run it on the
  laptop before the first live record. Terraform edits were aligned by hand for `fmt`.

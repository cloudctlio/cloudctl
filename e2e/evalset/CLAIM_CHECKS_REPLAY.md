# Claim checks on the 3 saved real runs (offline)

Dec 4, 2026. Saved runs: o01, p03, w02 from Dec 3 (`/mnt/project-files/cctl/evalset-runs`).
Starting confidence is what fix/confidence-grounding gives each run (the
contest rule and the SPG step replayed from `_guardrails.branch_verdicts`).

Limits of this replay:
- The saved runs hold no fetched data, only the provenance record, so fact
  claims are judged by that record (the saved unsourced list predates the
  time fix, so one w02 fact still reads unbacked) and absence claims are not
  checkable.
- No live reads. For w02 the ECS reader is seeded from what the run itself
  recorded: 4 running tasks at the symptom (harness), desired_count 4 (IaC
  default), and cctl's own ListTasks STOPPED call that returned empty.
  o01 and p03 have no reader, so their workload claims are not checkable.

| run | before | after | change |
|-----|--------|-------|--------|
| o01 | HIGH | HIGH | nothing refuted; "Worker crashes at worker.py line 39" not checkable offline (live: no ECS service of that name, so checked against the AccessDenied log lines) |
| p03 | HIGH | HIGH | the 30s -> 3s timeout change backed by the IaC history; nothing refuted |
| w02 | HIGH | MEDIUM | "silently killing workers after the last successful job at 19:14:34Z" removed: 4/4 running, none stopped |

w02 root cause after the checks:

> The worker security group sg-069b4eb336a37e7da has a single egress rule
> allowing TCP port 80 instead of TCP port 443. Deployed by Terraform
> (ModifySecurityGroupRules at 19:14:39Z), this blocks all HTTPS calls to
> SQS/DynamoDB/AWS APIs.

Full output:

```
===== o01: before claim checks HIGH -> after HIGH   {'supported': 7, 'refuted': 0, 'unbacked': 1, 'not_checkable': 4}
root cause: IAM inline policy on cctl-ev-o01-867v-worker-role grants s3:PutObject only on 'invoices/*' prefix instead of 'receipts/*'. Worker crashes at worker.py line 39 with AccessDenied before updating order status, leaving orders PENDING. Introduced by PutRolePolicy at 17:31:15Z deployed by Terraform.
  supported     change    'IAM inline policy on cctl-ev-o01-867v-worker-role grants s3:PutObject '  -- traced by the provenance pass
  not_checkable workload  'Worker crashes at worker.py line 39 with AccessDenied before updating '  -- no reader for this cloud to count what is running
  not_checkable inference 'leaving orders PENDING'  -- reasoning from the facts, not something the data shows directly
  unbacked      fact      'Introduced by PutRolePolicy at 17:31:15Z deployed by Terraform'  -- the provenance pass could not trace it to fetched data
  supported     fact      "24 AccessDenied errors in worker logs: 'not authorized to perform: s3:"  -- traced by the provenance pass
  supported     fact      'get_role_policy confirms WriteReceipts statement allows s3:PutObject o'  -- traced by the provenance pass
  supported     fact      'probe_permission returns implicitDeny for s3:PutObject on receipts/* —'  -- traced by the provenance pass
  supported     fact      'PutRolePolicy at 2026-12-03T17:31:15Z by Terraform introduced the invo'  -- traced by the provenance pass
  not_checkable absence   'Lambda Errors jumped from 0.0 to 468.0 coinciding with the 17:31:15Z p'  -- does not say specifically what is missing
  supported     fact      'E28: INFO logs show orders with receipt=False skip S3 write and comple'  -- traced by the provenance pass
  not_checkable absence   'DynamoDB WriteThrottleEvents = 0 datapoints; no ProvisionedThroughputE'  -- no fetched logs at hand to check it
  supported     fact      'Lambda Throttles present (16-35/min) but ConcurrentExecutions=10 confi'  -- traced by the provenance pass
===== p03: before claim checks HIGH -> after HIGH   {'supported': 10, 'refuted': 0, 'unbacked': 1, 'not_checkable': 2}
root cause: Terraform's UpdateFunctionConfiguration at 2026-12-03T17:47:24Z reduced cctl-ev-p03-mz13-enrich timeout from 30s to 3s. With PER_RECORD_MS=100, only ~30 records fit in 3s. Files with >30 records time out (Sandbox.Timedout); small files succeed. This was deployed by Terraform (IaC) and must be fixed in code.
  supported     change    "Terraform's UpdateFunctionConfiguration at 2026-12-03T17:47:24Z reduce"  -- the IaC history shows aws_lambda_function.enrich timeout: 30 -> 3
  supported     fact      'With PER_RECORD_MS=100'  -- traced by the provenance pass
  supported     fact      'only ~30 records fit in 3s'  -- traced by the provenance pass
  supported     fact      'Files with >30 records time out (Sandbox.Timedout)'  -- traced by the provenance pass
  not_checkable inference 'small files succeed'  -- reasoning from the facts, not something the data shows directly
  not_checkable inference 'This was deployed by Terraform (IaC) and must be fixed in code'  -- reasoning from the facts, not something the data shows directly
  supported     fact      'CloudTrail UpdateFunctionConfiguration at 17:47:24Z set timeout=3 (dow'  -- traced by the provenance pass
  supported     fact      'REPORT log at 17:50:24Z: Duration: 3000.00 ms, Billed Duration: 3000 m'  -- traced by the provenance pass
  supported     fact      'Step Functions cctl-ev-p03-mz13-pipeline: 9 FAILED executions with err'  -- traced by the provenance pass
  supported     fact      'enrich current config: timeout_s=3, PER_RECORD_MS=100 — ceiling of ~30'  -- traced by the provenance pass
  unbacked      fact      'Successful invocations: 5 records in 997ms, 13 records in 1364ms — bot'  -- the provenance pass could not trace it to fetched data
  supported     fact      'SSM /cctl-ev-p03-mz13/max-records=100 (modified 2026-12-03T11:42:19Z) '  -- traced by the provenance pass
  supported     fact      'cctl-ev-p03-mz13-validate Errors=0.0 across entire window; Duration p9'  -- traced by the provenance pass
===== w02: before claim checks HIGH -> after MEDIUM   {'supported': 6, 'refuted': 1, 'unbacked': 1, 'not_checkable': 2}
root cause: The worker security group sg-069b4eb336a37e7da has a single egress rule allowing TCP port 80 instead of TCP port 443. Deployed by Terraform (ModifySecurityGroupRules at 19:14:39Z), this blocks all HTTPS calls to SQS/DynamoDB/AWS APIs.
  REMOVED: {'text': 'silently killing workers after the last successful job at 19:14:34Z', 'why': 'cctl-ev-w02-oghe-worker: 4/4 running, none stopped in the window'}
  supported     change    'The worker security group sg-069b4eb336a37e7da has a single egress rul'  -- traced by the provenance pass
  supported     fact      'Deployed by Terraform (ModifySecurityGroupRules at 19:14:39Z)'  -- traced by the provenance pass
  supported     fact      'this blocks all HTTPS calls to SQS/DynamoDB/AWS APIs'  -- traced by the provenance pass
  refuted       workload  'silently killing workers after the last successful job at 19:14:34Z'  -- cctl-ev-w02-oghe-worker: 4/4 running, none stopped in the window
  supported     change    'sg-069b4eb336a37e7da has exactly ONE egress rule: TCP FromPort=80 ToPo'  -- the IaC history shows aws_vpc_security_group_egress_rule.worker_https from_port: 443 -> 80
  supported     fact      "Last 'processed job' log entry is at 19:14:34Z — five seconds BEFORE t"  -- traced by the provenance pass
  not_checkable absence   "Zero 'processed job' log entries exist after 19:14:39Z in the full 60-"  -- no fetched logs at hand to check it
  not_checkable inference 'CloudTrail CreateNetworkInterface events after the SG change confirm t'  -- reasoning from the facts, not something the data shows directly
  unbacked      fact      "CreateSecurityGroup description was 'Worker tasks: no inbound, HTTPS o"  -- the provenance pass could not trace it to fetched data
  supported     change    'NumberOfMessagesDeleted dropped from 49 to 0 after the SG change while'  -- traced by the provenance pass
   Lowered from HIGH to MEDIUM: 1 claim(s) contradicted by what cctl read were removed.
```

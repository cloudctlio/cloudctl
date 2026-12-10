# Trace, rule out, prove

`cloudctl debug "<symptom>" --engine trace --iac-root <dir>`

A second debug engine that makes no model calls. It works the same way on
every run, so its result doesn't depend on which model is configured.

1. **Map**: read the request path from the IaC (Terraform, CloudFormation,
   CDK, Pulumi): which resource hands work to which.
2. **Trace**: read each hop's state from what the cloud keeps by default
   (service state, default metrics, the service's own logs, execution
   history) and find the first hop that is broken.
3. **Rule out**: every recent change is checked against what it could affect
   (its kind and direction), not against timing. A change that can't reach
   the broken hop, or only loosened something, is ruled out with the reason.
4. **Prove**: cctl evaluates the surviving change itself: IAM policies
   (Allow/Deny, NotAction, wildcards; a Condition means "depends"),
   security group / NSG / firewall egress, and the timeout against measured
   run times. When the live setting can't be read it checks the IaC
   declaration instead and says so.
5. **Verdict**: the cause, a confidence that drops with every piece of
   missing data, the IaC fix (revert, the value from the IaC's git history,
   or a value worked out from what the hop needed), and what couldn't be read.

Nothing needs turning on in the account. Traces (X-Ray, App Insights, Cloud
Trace, OTel) are not needed; they would only add signal.

## Data each step uses, and what happens without it

| Data | Used by | Without it |
|---|---|---|
| IaC source | map, fix | No map, no fix: the engine stops and says so |
| Service state (queue depth, running tasks, rule enabled) | trace | Hops fall back to logs and metrics |
| Default metrics (errors, invocations, messages sent/deleted) | trace | Hops fall back to logs and state |
| Service logs (Lambda, ECS log groups; Step Functions history) | trace, prove | The refused action isn't known: a permission cause is named by its kind, at LOW confidence |
| Change history (CloudTrail, Activity Log, Admin Activity) | rule out | Standing-config check: the hop's settings as they are now are checked; confidence capped at MEDIUM |
| Values in the change records | fix | Fix comes from git history, from what the hop needed (the refused resource, the blocked port), or an estimate for a timeout, labelled as one |
| Live policies and settings | prove | The IaC declaration is checked instead; capped at MEDIUM when the change didn't go through the IaC |

`--record run.json` saves everything that was read; `--replay run.json`
runs the engine on it offline.

Cloud coverage: AWS probes cover Lambda, SQS, ECS, Step Functions,
EventBridge, DynamoDB, API Gateway (HTTP), security groups, IAM roles and
SSM parameters. Azure and GCP read change history and NSG / firewall rules;
their per-service hop probes are still to come, and every hop they can't
read is named in the result.

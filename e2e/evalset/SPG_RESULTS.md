# SPG offline comparison

Same diagnosis text for both sides (the catalog's written root cause), no model, no AWS, no Terraform.
Out-of-band faults use drift written out from the driver action (synthetic).

Both IaC roots get a terraform.tfstate naming each resource as the live deploy would, because today's locator reads it.
"today, named" also hands today's path the deployed name of the right resource as an affected resource,
which the live agent often supplies; it is an upper bound for today, not a fair fight.

| | today | today, named | SPG |
|---|---|---|---|
| right IaC resource (of 27 faults, multi-fault counted by share) | 3.0 | 17.5 | 27.0 |
| every fault's resource found | 2 | 16 | 27 |
| full pass (also right direction, no extra fix) | not measurable (model picks the edit) | same | 26 |
| right fix direction (revert the change vs re-apply the IaC) | model decides | model decides | 27 |
| ambiguous / extra fixes | 0 ambiguous | 0 ambiguous | 1 with an extra fix |
| controls with no fix (of 3) | 3 | - | 3 |
| source patches that apply with git apply, in turn | - | - | 20/20 |
| ... that leave the patched file as it was at the baseline | - | - | 13/20 |

Held-out app (pipeline) only:

- today 0.5/9, today named 6.5/9, SPG 9.0/9 right resource; SPG full pass 9

Symptom only (no diagnosis): rank of the right change among everything that changed:

- top 1: 25/27, top 3: 27/27
- learned signature (tune split only) agrees with the right setting kind on the held-out app: 2/9 where it could say

## Read this before trusting the numbers

- The diagnosis text is the catalog's written root cause. It names settings and values precisely; a model's
  diagnosis is vaguer. This measures localization and fix when the cause is right, not the whole pipeline.
- The first run of the linker passed 22 of 27; it was then adjusted after reading four misses (p01, p06, w02,
  w03). Two of those are on the held-out app, so the held-out score is no longer clean for the linker.
- Out-of-band drift is written out from the driver action, not read from a live account.
- Signatures are learned from the tune split's symptom text, standing in for captured error logs.
- What needs laptop recordings: the same comparison on real model diagnoses, real drift reads, and real error text.
- A patch that leaves the file unlike the baseline is not wrong by itself: the engine keeps unrelated changes on
  purpose (a red herring, a bigger memory size). But on the DynamoDB billing faults it reverts billing_mode and
  leaves read_capacity / write_capacity = 1 behind; whether Terraform accepts that is not checked here.
- Before Dec 3 two changed settings on one block got two patches that could not both apply (found on w02's
  live diagnosis); they now go in one patch, and the apply check above was added then.

| fault | right resource | today | today, named | SPG fix | SPG pass |
|---|---|---|---|---|---|
| o00 | control | not_localized: - | not_localized: - | none | yes |
| o01 | aws_iam_role.worker, aws_iam_role_policy.worker | localized: aws_dynamodb_table.orders | localized: aws_iam_role.worker | aws_iam_role_policy.worker (revert_change) | yes |
| o02 | aws_lambda_event_source_mapping.worker, aws_lambda_function.worker | not_localized: - | localized: aws_lambda_function.worker | aws_lambda_function.worker (revert_change) | yes |
| o03 | aws_lambda_function.api | not_localized: - | localized: aws_lambda_function.api | aws_lambda_function.api (revert_change) | yes |
| o04 | aws_cloudwatch_event_rule.order_processed, aws_lambda_function.worker | localized: aws_cloudwatch_event_rule.order_processed | localized: aws_lambda_function.worker | aws_cloudwatch_event_rule.order_processed (revert_change), aws_lambda_function.worker (revert_change) | yes |
| o05 | aws_lambda_event_source_mapping.worker | not_localized: - | not_localized: - | aws_lambda_event_source_mapping.worker (reapply_iac) | yes |
| o06 | aws_dynamodb_table.orders | not_localized: - | localized: aws_dynamodb_table.orders | aws_dynamodb_table.orders (revert_change) | yes |
| o07 | aws_lambda_function.notifier | not_localized: - | localized: aws_lambda_function.notifier | aws_lambda_function.notifier (reapply_iac) | yes |
| o08 | aws_apigatewayv2_route.get_order | not_localized: - | not_localized: - | aws_apigatewayv2_route.get_order (revert_change) | yes |
| o09 | aws_apigatewayv2_stage.default | not_localized: - | not_localized: - | aws_apigatewayv2_stage.default (reapply_iac), aws_apigatewayv2_stage.default (reapply_iac) | yes |
| o10 | aws_lambda_function.worker | localized: aws_lambda_function.worker | localized: aws_lambda_function.worker | aws_lambda_function.worker (revert_change) | yes |
| p00 | control | not_localized: - | not_localized: - | none | yes |
| p01 | aws_iam_role_policy.pipeline | not_localized: - | localized: aws_iam_role_policy.pipeline | aws_iam_role_policy.pipeline (revert_change) | yes |
| p02 | aws_lambda_function.validate | localized: aws_ssm_parameter.max_records | localized: aws_lambda_function.validate | aws_lambda_function.validate (revert_change) | yes |
| p03 | aws_lambda_function.enrich | not_localized: - | localized: aws_lambda_function.enrich | aws_lambda_function.enrich (revert_change) | yes |
| p04 | aws_cloudwatch_event_rule.uploads | not_localized: - | localized: aws_s3_bucket.uploads | aws_cloudwatch_event_rule.uploads (reapply_iac) | yes |
| p05 | aws_dynamodb_table.catalog | not_localized: - | localized: aws_dynamodb_table.catalog | aws_dynamodb_table.catalog (revert_change) | yes |
| p06 | aws_iam_role_policy.pipeline, aws_ssm_parameter.max_records | localized: aws_ssm_parameter.max_records | localized: aws_iam_role_policy.pipeline | aws_ssm_parameter.max_records (revert_change), aws_iam_role_policy.pipeline (revert_change) | yes |
| p07 | aws_lambda_function.enrich | not_localized: - | localized: aws_lambda_function.enrich | aws_lambda_function.enrich (revert_change) | yes |
| p08 | aws_lambda_function.validate | not_localized: - | localized: aws_lambda_function.validate | aws_lambda_function.validate (reapply_iac) | yes |
| p09 | aws_s3_bucket_notification.uploads | not_localized: - | not_localized: - | aws_s3_bucket_notification.uploads (revert_change) | yes |
| w00 | control | not_localized: - | not_localized: - | none | yes |
| w01 | aws_iam_role_policy.task | not_localized: - | localized: aws_iam_role_policy.task | aws_iam_role_policy.execution (revert_change), aws_iam_role_policy.task (revert_change) | no |
| w02 | aws_security_group.worker, aws_vpc_security_group_egress_rule.worker_https | not_localized: - | localized: aws_security_group.worker | aws_vpc_security_group_egress_rule.worker_https (revert_change) | yes |
| w03 | aws_route.internet, aws_route_table.public | not_localized: - | not_localized: - | aws_route.internet (reapply_iac) | yes |
| w04 | aws_ecs_task_definition.worker | localized: aws_ecs_task_definition.worker | localized: aws_cloudwatch_log_group.worker | aws_ecs_task_definition.worker (revert_change) | yes |
| w05 | aws_ecs_service.worker | not_localized: - | localized: aws_cloudwatch_log_group.worker | aws_ecs_service.worker (reapply_iac) | yes |
| w06 | aws_sqs_queue.jobs | not_localized: - | localized: aws_sqs_queue.jobs | aws_sqs_queue.jobs (revert_change) | yes |
| w07 | aws_dynamodb_table.results | not_localized: - | localized: aws_dynamodb_table.results | aws_dynamodb_table.results (revert_change) | yes |
| w08 | aws_cloudwatch_metric_alarm.jobs_age, aws_iam_role_policy.task | not_localized: - | localized: aws_cloudwatch_metric_alarm.jobs_age | aws_cloudwatch_metric_alarm.jobs_age (revert_change), aws_iam_role_policy.task (revert_change) | yes |

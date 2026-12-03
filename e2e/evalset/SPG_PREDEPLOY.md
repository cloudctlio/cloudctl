# Pre-deploy check, offline

Each catalog fault read as a planned change (IaC faults as the source diff; out-of-band faults as a
synthetic Terraform plan). A fault counts as caught when a high-risk warning lands on the fault's resource.

- caught with a high-risk warning: **27/27** (any warning on the right resource: 27)
- held-out app: 9/9
- the warning names the request or event path it breaks: 27
- faults that also raised a high-risk warning on another resource: 0
- everyday harmless changes rated high: **0/15** (medium: 0)
- controls (no change) with no warning: 3

## Read this before trusting the numbers

- The first run caught 17 of 27. The rules were then widened after reading the ten misses: a swapped
  permission or route value counts as narrowing, a value that stops pointing at a declared resource counts
  as re-pointing, a new limit where there was none counts as lowering, an input is judged by its own name,
  and paths may not pass through data stores or policies. The rules stay generic (setting kind, direction
  of change, reference path; no service names), but this is the set they were fitted on, held-out app included.
- Lowering any timeout is rated high on a path. That is right for these faults and will be noisy for teams
  that shorten timeouts on purpose.
- The harmless set is hand-written and small. Real false-positive rates need real plans from real repos.
- Out-of-band faults are turned into Terraform plans from the driver action, not from a real `terraform plan`.
- No CDK, Pulumi or what-if output from a real tool run here; those readers are tested on fixtures only.

## Per fault

| fault | via | caught | top warning |
|---|---|---|---|
| o00 | - | - |  |
| o01 | source diff | yes | [high] aws_iam_role_policy.worker policy.Statement.Resource: "${aws_s3_bucket.receipts.arn}/receip... -> "${aws_s3_bucket.receipts.arn}/invoic... (narrows a per |
| o02 | source diff | yes | [high] var.worker_reserved_concurrency default: -1 -> 1 (lowers a capacity limit (-1 -> 1); aws_apigatewayv2_integration.api -> aws_lambda_function.api -> aws_s |
| o03 | source diff | yes | [high] aws_lambda_function.api environment.variables.QUEUE_URL: aws_sqs_queue.orders.url -> "https://sqs.${var.region}.amazonaws.... (re-points it away from aws |
| o04 | source diff | yes | [high] aws_lambda_function.worker timeout: 10 -> 2 (lowers a timeout limit (10 -> 2); aws_apigatewayv2_integration.api -> aws_lambda_function.api -> aws_sqs_que |
| o05 | plan (synthetic) | yes | [high] aws_lambda_event_source_mapping.worker enabled: true -> false (turns it off; aws_apigatewayv2_integration.api -> aws_lambda_function.api -> aws_sqs_queue |
| o06 | source diff | yes | [high] aws_dynamodb_table.orders read_capacity: null -> 1 (sets a capacity limit of 1 where there was none; aws_apigatewayv2_integration.api -> aws_lambda_funct |
| o07 | plan (synthetic) | yes | [high] aws_lambda_function.notifier environment.variables.TABLE_NAME: aws_dynamodb_table.orders.name -> cctl-ev-o07-orders-archive (re-points it away from aws_d |
| o08 | source diff | yes | [high] aws_apigatewayv2_route.get_order route_key: "GET /orders/{id}" -> "GET /order/{id}" (narrows a event routing setting (something allowed or routed before  |
| o09 | plan (synthetic) | yes | [high] aws_apigatewayv2_stage.default default_route_settings.throttling_burst_limit: 60 -> 1 (lowers a throttling limit (60 -> 1); aws_apigatewayv2_stage.defaul |
| o10 | source diff | yes | [high] aws_lambda_function.worker environment.variables.BUS_NAME: aws_cloudwatch_event_bus.orders.name -> "default" (re-points it away from aws_cloudwatch_event |
| p00 | - | - |  |
| p01 | source diff | yes | [high] aws_iam_role_policy.pipeline policy.Statement.Resource: aws_dynamodb_table.results.arn -> aws_dynamodb_table.catalog.arn (re-points it from aws_dynamodb_ |
| p02 | source diff | yes | [high] aws_lambda_function.validate environment.variables.MAX_RECORDS_PARAM: aws_ssm_parameter.max_records.name -> "/${var.prefix}/max_records" (re-points it aw |
| p03 | source diff | yes | [high] aws_lambda_function.enrich timeout: 30 -> 3 (lowers a timeout limit (30 -> 3); aws_sns_topic.done -> aws_sfn_state_machine.pipeline -> aws_lambda_functio |
| p04 | plan (synthetic) | yes | [high] aws_cloudwatch_event_rule.uploads state: ENABLED -> DISABLED (turns it off; aws_cloudwatch_event_rule.uploads) |
| p05 | source diff | yes | [high] aws_dynamodb_table.catalog read_capacity: null -> 1 (sets a capacity limit of 1 where there was none; aws_sns_topic.done -> aws_sfn_state_machine.pipelin |
| p06 | source diff | yes | [high] aws_iam_role_policy.pipeline policy.Statement: Sid      = "Notify"
        Effect   ... -> null (re-points it away from aws_sns_topic.done to something t |
| p07 | source diff | yes | [high] aws_lambda_function.enrich environment.variables.CATALOG_TABLE: aws_dynamodb_table.catalog.name -> "${var.prefix}-catalog-v2" (re-points it away from aws |
| p08 | plan (synthetic) | yes | [high] aws_lambda_function.validate reserved_concurrent_executions: null -> 0 (turns it off; aws_sns_topic.done -> aws_sfn_state_machine.pipeline -> aws_lambda_ |
| p09 | source diff | yes | [high] aws_s3_bucket_notification.uploads eventbridge: true -> false (turns it off; aws_s3_bucket.uploads -> aws_s3_bucket_notification.uploads) |
| w00 | - | - |  |
| w01 | source diff | yes | [high] aws_iam_role_policy.task policy.Statement: Sid      = "SaveResults"
        Effe... -> null (re-points it away from aws_dynamodb_table.results to somethi |
| w02 | source diff | yes | [high] aws_vpc_security_group_egress_rule.worker_https from_port: 443 -> 80 (narrows a network setting (something allowed or routed before is not now); aws_sqs_ |
| w03 | plan (synthetic) | yes | [high] aws_route.internet (resource): exists -> null (removes it; aws_sqs_queue.jobs -> aws_ecs_task_definition.worker -> aws_ecs_service.worker -> aws_route.in |
| w04 | source diff | yes | [high] aws_ecs_task_definition.worker container_definitions.environment: { name = "CONFIG_PARAM", value = aws_... -> { name = "CONFIG_PARAM", value = "/${... (r |
| w05 | plan (synthetic) | yes | [high] aws_ecs_service.worker desired_count: var.worker_count -> 0 (turns it off; aws_sqs_queue.jobs -> aws_ecs_task_definition.worker -> aws_ecs_service.worker |
| w06 | source diff | yes | [high] aws_sqs_queue.jobs visibility_timeout_seconds: 60 -> 5 (lowers a timeout limit (60 -> 5); aws_sqs_queue.jobs) |
| w07 | source diff | yes | [high] aws_dynamodb_table.results read_capacity: null -> 1 (sets a capacity limit of 1 where there was none; aws_sqs_queue.jobs -> aws_ecs_task_definition.worke |
| w08 | source diff | yes | [high] aws_iam_role_policy.task policy.Statement.Action: ["sqs:ReceiveMessage", "sqs:DeleteMes... -> ["sqs:ReceiveMessage", "sqs:GetQueueA... (narrows a permiss |

## Harmless changes

| app | change | worst warning |
|---|---|---|
| orders | more memory for every function | low |
| orders | longer function timeout | low |
| orders | longer log retention | low |
| orders | a new default tag | none |
| orders | reworded variable description | none |
| worker | longer log retention | low |
| worker | a new default tag | none |
| worker | reworded variable description | none |
| worker | bigger ECS task | low |
| worker | more ECS memory | low |
| pipeline | more memory for every function | low |
| pipeline | longer function timeout | low |
| pipeline | longer log retention | low |
| pipeline | a new default tag | none |
| pipeline | reworded variable description | none |

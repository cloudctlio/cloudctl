| fault | solver only | with history | top fix (with history) | revert re-check | solve s |
|---|---|---|---|---|---|
| o00 | right (quiet) | right (quiet) | (none) | - | 0.012 |
| o01 | tied (right one among 5) | right | aws_iam_role_policy.worker.statement[WriteReceipts] = Allow ['s3:PutObject'] on arn:aws:s3:::cctl-ev-orders-receipts-123456789012/invoices/*  [changed] | passes | 0.197 |
| o02 | right | right | aws_lambda_function.worker.reserved_concurrency = 1  [changed] | passes | 0.098 |
| o03 | right | right | aws_lambda_function.api.env.QUEUE_URL = 'https://sqs.us-east-1.amazonaws.com/123456789012/cctl-ev-orders-orders-v2'  [changed] | passes | 0.098 |
| o04 | right | right | aws_cloudwatch_event_rule.order_processed.event_pattern = {'source': ['cctl.orders'], 'detail-type': ['OrderCompleted']}  [changed]; aws_lambda_function.worker.timeout = 2  [changed] | passes | 0.101 |
| o05 | right | right | aws_lambda_event_source_mapping.worker.enabled = False  [changed] | passes | 0.093 |
| o06 | right | right | aws_dynamodb_table.orders.on_demand = False  [changed] | passes | 0.124 |
| o07 | right | right | aws_lambda_function.notifier.env.TABLE_NAME = 'cctl-ev-orders-orders-archive'  [changed] | passes | 0.1 |
| o08 | tied (right one among 2) | right | aws_apigatewayv2_route.get_order.route_key = GET /order/{id}  [changed] | passes | 0.108 |
| o09 | right | right | aws_apigatewayv2_stage.default.throttle_rate = 1.0  [changed] | passes | 0.103 |
| o10 | right | right | aws_lambda_function.worker.env.BUS_NAME = 'default'  [changed] | passes | 0.235 |
| b01 | right | right | aws_sqs_queue.orders.delay_seconds = 900  [changed] | passes | 0.112 |

Wall time, 12 faults x 2 modes: 3.3 s

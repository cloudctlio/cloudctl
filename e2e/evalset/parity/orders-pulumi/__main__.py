"""The orders app (e2e/evalset/apps/orders) in Pulumi, Python: the same
resources and settings, so the same fault can be injected in either tool."""
import json

import pulumi
import pulumi_aws as aws

cfg = pulumi.Config()
prefix = cfg.get("prefix") or "cctl-ev-orders"
worker_reserved_concurrency = cfg.get_int("worker_reserved_concurrency") or -1
log_retention_days = cfg.get_int("log_retention_days") or 1
account_id = aws.get_caller_identity().account_id
assume = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "lambda.amazonaws.com"}}]})
code = pulumi.AssetArchive({".": pulumi.FileArchive("../../apps/orders/src")})

orders_table = aws.dynamodb.Table("orders",
    name=f"{prefix}-orders",
    billing_mode="PAY_PER_REQUEST",
    hash_key="order_id",
    attributes=[{"name": "order_id", "type": "S"}],
)
receipts = aws.s3.BucketV2("receipts",
    bucket=f"{prefix}-receipts-{account_id}",
    force_destroy=True,
)
orders_dlq = aws.sqs.Queue("orders_dlq",
    name=f"{prefix}-orders-dlq",
    message_retention_seconds=86400,
)
orders_queue = aws.sqs.Queue("orders_queue",
    name=f"{prefix}-orders",
    visibility_timeout_seconds=30,
    message_retention_seconds=86400,
    redrive_policy=orders_dlq.arn.apply(lambda arn: json.dumps({"deadLetterTargetArn": arn, "maxReceiveCount": 3})),
)
bus = aws.cloudwatch.EventBus("orders_bus",
    name=f"{prefix}-bus",
)
log_groups = {n: aws.cloudwatch.LogGroup(f"{n}_logs",
    name=f"/aws/lambda/{prefix}-{n}",
    retention_in_days=log_retention_days,
) for n in ("api", "worker", "notifier")}

api_role = aws.iam.Role("api_role", name=f"{prefix}-api-role", assume_role_policy=assume)
aws.iam.RolePolicy("api_policy",
    role=api_role.id,
    policy=pulumi.Output.all(orders_table.arn, orders_queue.arn).apply(lambda a: json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "Orders",
                "Effect": "Allow",
                "Action": ["dynamodb:PutItem", "dynamodb:GetItem"],
                "Resource": a[0],
            },
            {
                "Sid": "Enqueue",
                "Effect": "Allow",
                "Action": ["sqs:SendMessage"],
                "Resource": a[1],
            },
        ],
    })),
)
api = aws.lambda_.Function("api",
    name=f"{prefix}-api",
    role=api_role.arn,
    runtime="python3.12",
    handler="api.handler",
    code=code,
    timeout=10,
    memory_size=256,
    environment={
        "variables": {
            "TABLE_NAME": orders_table.name,
            "QUEUE_URL": orders_queue.url,
        },
    },
    opts=pulumi.ResourceOptions(depends_on=[log_groups["api"]]),
)

worker_role = aws.iam.Role("worker_role", name=f"{prefix}-worker-role", assume_role_policy=assume)
aws.iam.RolePolicy("worker_policy",
    role=worker_role.id,
    policy=pulumi.Output.all(orders_table.arn, receipts.arn, bus.arn, orders_queue.arn).apply(lambda a: json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "Orders",
                "Effect": "Allow",
                "Action": ["dynamodb:UpdateItem", "dynamodb:GetItem"],
                "Resource": a[0],
            },
            {
                "Sid": "Receipts",
                "Effect": "Allow",
                "Action": ["s3:PutObject"],
                "Resource": f"{a[1]}/receipts/*",
            },
            {
                "Sid": "Publish",
                "Effect": "Allow",
                "Action": ["events:PutEvents"],
                "Resource": a[2],
            },
            {
                "Sid": "Consume",
                "Effect": "Allow",
                "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
                "Resource": a[3],
            },
        ],
    })),
)
worker = aws.lambda_.Function("worker",
    name=f"{prefix}-worker",
    role=worker_role.arn,
    runtime="python3.12",
    handler="worker.handler",
    code=code,
    timeout=10,
    memory_size=256,
    reserved_concurrent_executions=worker_reserved_concurrency,
    environment={
        "variables": {
            "TABLE_NAME": orders_table.name,
            "RECEIPT_BUCKET": receipts.id,
            "BUS_NAME": bus.name,
            "BASE_MS": "200",
            "ITEM_MS": "300",
        },
    },
    opts=pulumi.ResourceOptions(depends_on=[log_groups["worker"]]),
)
aws.lambda_.EventSourceMapping("worker_trigger",
    event_source_arn=orders_queue.arn,
    function_name=worker.arn,
    batch_size=1,
)

notifier_role = aws.iam.Role("notifier_role", name=f"{prefix}-notifier-role", assume_role_policy=assume)
aws.iam.RolePolicy("notifier_policy",
    role=notifier_role.id,
    policy=orders_table.arn.apply(lambda arn: json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Sid": "Orders", "Effect": "Allow", "Action": ["dynamodb:UpdateItem"], "Resource": arn}],
    })),
)
notifier = aws.lambda_.Function("notifier",
    name=f"{prefix}-notifier",
    role=notifier_role.arn,
    runtime="python3.12",
    handler="notifier.handler",
    code=code,
    timeout=10,
    memory_size=128,
    environment={
        "variables": {
            "TABLE_NAME": orders_table.name,
        },
    },
    opts=pulumi.ResourceOptions(depends_on=[log_groups["notifier"]]),
)
order_processed = aws.cloudwatch.EventRule("order_processed",
    name=f"{prefix}-order-processed",
    event_bus_name=bus.name,
    event_pattern=json.dumps({
        "source": ["cctl.orders"],
        "detail-type": ["OrderProcessed"],
    }),
)
aws.cloudwatch.EventTarget("notifier_target",
    rule=order_processed.name,
    event_bus_name=bus.name,
    arn=notifier.arn,
)
aws.lambda_.Permission("notifier_events",
    action="lambda:InvokeFunction",
    function=notifier.name,
    principal="events.amazonaws.com",
    source_arn=order_processed.arn,
)

http = aws.apigatewayv2.Api("orders_api",
    name=f"{prefix}-api",
    protocol_type="HTTP",
)
integration = aws.apigatewayv2.Integration("api_integration",
    api_id=http.id,
    integration_type="AWS_PROXY",
    integration_uri=api.invoke_arn,
    payload_format_version="2.0",
)
aws.apigatewayv2.Route("create_order",
    api_id=http.id,
    route_key="POST /orders",
    target=integration.id.apply(lambda i: f"integrations/{i}"),
)
aws.apigatewayv2.Route("get_order",
    api_id=http.id,
    route_key="GET /orders/{id}",
    target=integration.id.apply(lambda i: f"integrations/{i}"),
)
aws.apigatewayv2.Stage("default",
    api_id=http.id,
    name="$default",
    auto_deploy=True,
    default_route_settings={
        "throttling_rate_limit": 30,
        "throttling_burst_limit": 60,
    },
)
aws.lambda_.Permission("api_gateway",
    action="lambda:InvokeFunction",
    function=api.name,
    principal="apigateway.amazonaws.com",
    source_arn=http.execution_arn.apply(lambda a: f"{a}/*/*"),
)

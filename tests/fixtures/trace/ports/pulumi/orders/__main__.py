"""Orders app (cctl eval set) in Pulumi, Python.

HTTP API -> api Lambda -> DynamoDB + SQS -> worker Lambda -> receipts in S3 and
OrderProcessed on a custom EventBridge bus -> notifier Lambda. Same resources and
names as e2e/evalset/apps/orders (Terraform). Settings are in Pulumi.yaml.
"""
import json
from pathlib import Path

import pulumi
import pulumi_aws as aws

cfg = pulumi.Config()
prefix = cfg.require("prefix")
worker_reserved_concurrency = cfg.require_int("worker_reserved_concurrency")
log_retention_days = cfg.require_int("log_retention_days")

SRC = Path(__file__).resolve().parent / "src"
account_id = aws.get_caller_identity().account_id
region = aws.get_region().name


def code(name: str) -> pulumi.AssetArchive:
    return pulumi.AssetArchive({"index.py": pulumi.FileAsset(str(SRC / name))})


def policy(statements: list) -> pulumi.Output:
    return pulumi.Output.json_dumps({"Version": "2012-10-17", "Statement": statements})


LAMBDA_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "lambda.amazonaws.com"}}],
})

# ── Storage and messaging ─────────────────────────────────────────────────────
# Orders table: one item per order, status moves PENDING -> PROCESSED.
orders_table = aws.dynamodb.Table("orders-table",
    name=f"{prefix}-orders",
    billing_mode="PAY_PER_REQUEST",
    hash_key="order_id",
    attributes=[{"name": "order_id", "type": "S"}],
)

# Receipts bucket: the worker writes receipts/<order_id>.json for orders that ask for one.
receipts_bucket = aws.s3.BucketV2("receipts-bucket",
    bucket=f"{prefix}-receipts-{account_id}",
    force_destroy=True,
)
aws.s3.BucketPublicAccessBlock("receipts-public-access-block",
    bucket=receipts_bucket.id,
    block_public_acls=True,
    block_public_policy=True,
    ignore_public_acls=True,
    restrict_public_buckets=True,
)

orders_dlq = aws.sqs.Queue("orders-dlq",
    name=f"{prefix}-orders-dlq",
    message_retention_seconds=86400,
)
orders_queue = aws.sqs.Queue("orders-queue",
    name=f"{prefix}-orders",
    visibility_timeout_seconds=30,
    message_retention_seconds=86400,
    redrive_policy=pulumi.Output.json_dumps({"deadLetterTargetArn": orders_dlq.arn, "maxReceiveCount": 3}),
)

# Custom bus: the worker publishes OrderProcessed, the notifier consumes it.
orders_bus = aws.cloudwatch.EventBus("orders-bus", name=f"{prefix}-bus")

order_processed_rule = aws.cloudwatch.EventRule("order-processed-rule",
    name=f"{prefix}-order-processed",
    event_bus_name=orders_bus.name,
    event_pattern=json.dumps({
        "source": ["cctl.orders"],
        "detail-type": ["OrderProcessed"],
    }),
)

# ── Lambda ────────────────────────────────────────────────────────────────────
# Log groups are created here (not by Lambda) so `pulumi destroy` removes them.
api_logs = aws.cloudwatch.LogGroup("api-logs", name=f"/aws/lambda/{prefix}-api",
                                   retention_in_days=log_retention_days)
worker_logs = aws.cloudwatch.LogGroup("worker-logs", name=f"/aws/lambda/{prefix}-worker",
                                      retention_in_days=log_retention_days)
notifier_logs = aws.cloudwatch.LogGroup("notifier-logs", name=f"/aws/lambda/{prefix}-notifier",
                                        retention_in_days=log_retention_days)

api_role = aws.iam.Role("api-role", name=f"{prefix}-api-role", assume_role_policy=LAMBDA_ASSUME)
api_policy = aws.iam.RolePolicy("api-policy",
    name=f"{prefix}-api-policy",
    role=api_role.id,
    policy=policy([
        {"Sid": "Logs", "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": api_logs.arn.apply(lambda a: f"{a}:*")},
        {"Sid": "Orders", "Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:GetItem"],
         "Resource": orders_table.arn},
        {"Sid": "Enqueue", "Effect": "Allow", "Action": ["sqs:SendMessage"],
         "Resource": orders_queue.arn},
    ]),
)

worker_role = aws.iam.Role("worker-role", name=f"{prefix}-worker-role", assume_role_policy=LAMBDA_ASSUME)
worker_policy = aws.iam.RolePolicy("worker-policy",
    name=f"{prefix}-worker-policy",
    role=worker_role.id,
    policy=policy([
        {"Sid": "Logs", "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": worker_logs.arn.apply(lambda a: f"{a}:*")},
        {"Sid": "Consume", "Effect": "Allow",
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
         "Resource": orders_queue.arn},
        {"Sid": "Orders", "Effect": "Allow", "Action": ["dynamodb:UpdateItem"],
         "Resource": orders_table.arn},
        {"Sid": "WriteReceipts", "Effect": "Allow", "Action": ["s3:PutObject"],
         "Resource": receipts_bucket.arn.apply(lambda a: f"{a}/receipts/*")},
        {"Sid": "Publish", "Effect": "Allow", "Action": ["events:PutEvents"],
         "Resource": orders_bus.arn},
    ]),
)

notifier_role = aws.iam.Role("notifier-role", name=f"{prefix}-notifier-role", assume_role_policy=LAMBDA_ASSUME)
notifier_policy = aws.iam.RolePolicy("notifier-policy",
    name=f"{prefix}-notifier-policy",
    role=notifier_role.id,
    policy=policy([
        {"Sid": "Logs", "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": notifier_logs.arn.apply(lambda a: f"{a}:*")},
        {"Sid": "MarkNotified", "Effect": "Allow", "Action": ["dynamodb:UpdateItem"],
         "Resource": orders_table.arn},
    ]),
)

# api: POST /orders and GET /orders/{id}
api_fn = aws.lambda_.Function("api-fn",
    name=f"{prefix}-api",
    role=api_role.arn,
    runtime="python3.12",
    handler="index.handler",
    code=code("api.py"),
    timeout=10,
    memory_size=256,
    environment={"variables": {
        "TABLE_NAME": orders_table.name,
        "QUEUE_URL": orders_queue.url,
    }},
    opts=pulumi.ResourceOptions(depends_on=[api_logs, api_policy]),
)

# worker: consumes the orders queue
worker_fn = aws.lambda_.Function("worker-fn",
    name=f"{prefix}-worker",
    role=worker_role.arn,
    runtime="python3.12",
    handler="index.handler",
    code=code("worker.py"),
    timeout=10,
    memory_size=256,
    reserved_concurrent_executions=worker_reserved_concurrency,
    environment={"variables": {
        "TABLE_NAME": orders_table.name,
        "RECEIPT_BUCKET": receipts_bucket.id,
        "BUS_NAME": orders_bus.name,
        "BASE_MS": "200",
        "ITEM_MS": "300",
    }},
    opts=pulumi.ResourceOptions(depends_on=[worker_logs, worker_policy]),
)

worker_event_source_mapping = aws.lambda_.EventSourceMapping("worker-event-source-mapping",
    event_source_arn=orders_queue.arn,
    function_name=worker_fn.arn,
    batch_size=1,
)

# notifier: EventBridge OrderProcessed -> marks the order notified
notifier_fn = aws.lambda_.Function("notifier-fn",
    name=f"{prefix}-notifier",
    role=notifier_role.arn,
    runtime="python3.12",
    handler="index.handler",
    code=code("notifier.py"),
    timeout=10,
    memory_size=128,
    environment={"variables": {
        "TABLE_NAME": orders_table.name,
    }},
    opts=pulumi.ResourceOptions(depends_on=[notifier_logs, notifier_policy]),
)

aws.cloudwatch.EventTarget("notifier-target",
    rule=order_processed_rule.name,
    event_bus_name=orders_bus.name,
    arn=notifier_fn.arn,
)
aws.lambda_.Permission("notifier-events-permission",
    statement_id="AllowEventBridge",
    action="lambda:InvokeFunction",
    function=notifier_fn.name,
    principal="events.amazonaws.com",
    source_arn=order_processed_rule.arn,
)

# ── HTTP API ──────────────────────────────────────────────────────────────────
orders_api = aws.apigatewayv2.Api("orders-api", name=f"{prefix}-api", protocol_type="HTTP")
api_integration = aws.apigatewayv2.Integration("api-integration",
    api_id=orders_api.id,
    integration_type="AWS_PROXY",
    integration_uri=api_fn.invoke_arn,
    payload_format_version="2.0",
)
aws.apigatewayv2.Route("create-order-route",
    api_id=orders_api.id,
    route_key="POST /orders",
    target=api_integration.id.apply(lambda i: f"integrations/{i}"),
)
aws.apigatewayv2.Route("get-order-route",
    api_id=orders_api.id,
    route_key="GET /orders/{id}",
    target=api_integration.id.apply(lambda i: f"integrations/{i}"),
)
# Throttled so a public test endpoint can't run up a bill.
default_stage = aws.apigatewayv2.Stage("default-stage",
    api_id=orders_api.id,
    name="$default",
    auto_deploy=True,
    default_route_settings={
        "throttling_rate_limit": 30,
        "throttling_burst_limit": 60,
    },
)
aws.lambda_.Permission("api-gateway-permission",
    statement_id="AllowApiGateway",
    action="lambda:InvokeFunction",
    function=api_fn.name,
    principal="apigateway.amazonaws.com",
    source_arn=orders_api.execution_arn.apply(lambda a: f"{a}/*/*"),
)

# ── Alarms ────────────────────────────────────────────────────────────────────
aws.cloudwatch.MetricAlarm("dlq-depth-alarm",
    name=f"{prefix}-orders-dlq-not-empty",
    namespace="AWS/SQS",
    metric_name="ApproximateNumberOfMessagesVisible",
    dimensions={"QueueName": orders_dlq.name},
    statistic="Maximum",
    period=60,
    evaluation_periods=1,
    threshold=0,
    comparison_operator="GreaterThanThreshold",
    treat_missing_data="notBreaching",
)
aws.cloudwatch.MetricAlarm("api-5xx-alarm",
    name=f"{prefix}-api-5xx",
    namespace="AWS/ApiGateway",
    metric_name="5xx",
    dimensions={"ApiId": orders_api.id, "Stage": "$default"},
    statistic="Sum",
    period=60,
    evaluation_periods=1,
    threshold=5,
    comparison_operator="GreaterThanThreshold",
    treat_missing_data="notBreaching",
)

# ── Outputs (the same names as the Terraform outputs) ─────────────────────────
pulumi.export("api_url", default_stage.invoke_url)
pulumi.export("orders_table", orders_table.name)
pulumi.export("orders_queue_url", orders_queue.url)
pulumi.export("orders_dlq_url", orders_dlq.url)
pulumi.export("worker_function", worker_fn.name)
pulumi.export("worker_event_source_mapping", worker_event_source_mapping.uuid)
pulumi.export("receipts_bucket", receipts_bucket.id)
pulumi.export("event_bus", orders_bus.name)
pulumi.export("api_id", orders_api.id)
pulumi.export("api_function", api_fn.name)
pulumi.export("notifier_function", notifier_fn.name)
pulumi.export("order_processed_rule", order_processed_rule.name)

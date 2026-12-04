"""Orders app (cctl eval set) in AWS CDK, Python.

HTTP API -> api Lambda -> DynamoDB + SQS -> worker Lambda -> receipts in S3 and
OrderProcessed on a custom EventBridge bus -> notifier Lambda. Same resources and
names as e2e/evalset/apps/orders (Terraform).
"""
from pathlib import Path

from aws_cdk import Duration, RemovalPolicy, Stack, CfnOutput
from aws_cdk import aws_apigatewayv2 as apigw
from aws_cdk import aws_cloudwatch as cloudwatch
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_events as events
from aws_cdk import aws_events_targets as targets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_sqs as sqs
from constructs import Construct

import config

SRC = Path(__file__).resolve().parent / "src"


def inline(name: str) -> lambda_.Code:
    return lambda_.Code.from_inline((SRC / name).read_text(encoding="utf-8"))


def log_group(scope: Construct, cid: str, name: str) -> logs.LogGroup:
    # Made here (not by Lambda) so deleting the stack removes it.
    return logs.LogGroup(scope, cid, log_group_name=name,
                         retention=config.LOG_RETENTION,
                         removal_policy=RemovalPolicy.DESTROY)


def lambda_role(scope: Construct, cid: str, name: str) -> iam.Role:
    return iam.Role(scope, cid, role_name=name, assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"))


def log_statement(group: logs.LogGroup) -> iam.PolicyStatement:
    return iam.PolicyStatement(sid="Logs", actions=["logs:CreateLogStream", "logs:PutLogEvents"],
                               resources=[group.log_group_arn])


class OrdersStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, *, prefix: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # ── Storage and messaging ───────────────────────────────────────────
        # Orders table: one item per order, status moves PENDING -> PROCESSED.
        orders_table = dynamodb.Table(self, "OrdersTable",
            table_name=f"{prefix}-orders",
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            partition_key=dynamodb.Attribute(name="order_id", type=dynamodb.AttributeType.STRING),
            removal_policy=RemovalPolicy.DESTROY,
        )

        # Receipts bucket: the worker writes receipts/<order_id>.json for orders that ask for one.
        receipts_bucket = s3.Bucket(self, "ReceiptsBucket",
            bucket_name=f"{prefix}-receipts-{self.account}",
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            removal_policy=RemovalPolicy.DESTROY,
        )

        orders_dlq = sqs.Queue(self, "OrdersDlq",
            queue_name=f"{prefix}-orders-dlq",
            retention_period=Duration.seconds(86400),
            removal_policy=RemovalPolicy.DESTROY,
        )
        orders_queue = sqs.Queue(self, "OrdersQueue",
            queue_name=f"{prefix}-orders",
            visibility_timeout=Duration.seconds(30),
            retention_period=Duration.seconds(86400),
            dead_letter_queue=sqs.DeadLetterQueue(queue=orders_dlq, max_receive_count=3),
            removal_policy=RemovalPolicy.DESTROY,
        )

        # Custom bus: the worker publishes OrderProcessed, the notifier consumes it.
        orders_bus = events.EventBus(self, "OrdersBus", event_bus_name=f"{prefix}-bus")

        # ── Lambda ──────────────────────────────────────────────────────────
        api_logs = log_group(self, "ApiLogGroup", f"/aws/lambda/{prefix}-api")
        worker_logs = log_group(self, "WorkerLogGroup", f"/aws/lambda/{prefix}-worker")
        notifier_logs = log_group(self, "NotifierLogGroup", f"/aws/lambda/{prefix}-notifier")

        api_role = lambda_role(self, "ApiRole", f"{prefix}-api-role")
        api_policy = iam.Policy(self, "ApiPolicy",
            policy_name=f"{prefix}-api-policy",
            roles=[api_role],
            statements=[
                log_statement(api_logs),
                iam.PolicyStatement(sid="Orders", actions=["dynamodb:PutItem", "dynamodb:GetItem"],
                                    resources=[orders_table.table_arn]),
                iam.PolicyStatement(sid="Enqueue", actions=["sqs:SendMessage"],
                                    resources=[orders_queue.queue_arn]),
            ],
        )

        worker_role = lambda_role(self, "WorkerRole", f"{prefix}-worker-role")
        worker_policy = iam.Policy(self, "WorkerPolicy",
            policy_name=f"{prefix}-worker-policy",
            roles=[worker_role],
            statements=[
                log_statement(worker_logs),
                iam.PolicyStatement(sid="Consume",
                                    actions=["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
                                    resources=[orders_queue.queue_arn]),
                iam.PolicyStatement(sid="Orders", actions=["dynamodb:UpdateItem"],
                                    resources=[orders_table.table_arn]),
                iam.PolicyStatement(sid="WriteReceipts", actions=["s3:PutObject"],
                                    resources=[receipts_bucket.arn_for_objects("receipts/*")]),
                iam.PolicyStatement(sid="Publish", actions=["events:PutEvents"],
                                    resources=[orders_bus.event_bus_arn]),
            ],
        )

        notifier_role = lambda_role(self, "NotifierRole", f"{prefix}-notifier-role")
        notifier_policy = iam.Policy(self, "NotifierPolicy",
            policy_name=f"{prefix}-notifier-policy",
            roles=[notifier_role],
            statements=[
                log_statement(notifier_logs),
                iam.PolicyStatement(sid="MarkNotified", actions=["dynamodb:UpdateItem"],
                                    resources=[orders_table.table_arn]),
            ],
        )

        # api: POST /orders and GET /orders/{id}
        api_function = lambda_.Function(self, "ApiFunction",
            function_name=f"{prefix}-api",
            role=api_role,
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="index.handler",
            code=inline("api.py"),
            timeout=Duration.seconds(10),
            memory_size=256,
            log_group=api_logs,
            environment={
                "TABLE_NAME": orders_table.table_name,
                "QUEUE_URL": orders_queue.queue_url,
            },
        )
        api_function.node.add_dependency(api_policy)

        # worker: consumes the orders queue
        worker_function = lambda_.Function(self, "WorkerFunction",
            function_name=f"{prefix}-worker",
            role=worker_role,
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="index.handler",
            code=inline("worker.py"),
            timeout=Duration.seconds(10),
            memory_size=256,
            reserved_concurrent_executions=(None if config.WORKER_RESERVED_CONCURRENCY < 0
                                            else config.WORKER_RESERVED_CONCURRENCY),
            log_group=worker_logs,
            environment={
                "TABLE_NAME": orders_table.table_name,
                "RECEIPT_BUCKET": receipts_bucket.bucket_name,
                "BUS_NAME": orders_bus.event_bus_name,
                "BASE_MS": "200",
                "ITEM_MS": "300",
            },
        )
        worker_function.node.add_dependency(worker_policy)

        worker_event_source_mapping = lambda_.EventSourceMapping(self, "WorkerEventSourceMapping",
            target=worker_function,
            event_source_arn=orders_queue.queue_arn,
            batch_size=1,
        )

        # notifier: EventBridge OrderProcessed -> marks the order notified
        notifier_function = lambda_.Function(self, "NotifierFunction",
            function_name=f"{prefix}-notifier",
            role=notifier_role,
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="index.handler",
            code=inline("notifier.py"),
            timeout=Duration.seconds(10),
            memory_size=128,
            log_group=notifier_logs,
            environment={
                "TABLE_NAME": orders_table.table_name,
            },
        )
        notifier_function.node.add_dependency(notifier_policy)

        # The Lambda target adds the events.amazonaws.com invoke permission.
        events.Rule(self, "OrderProcessedRule",
            rule_name=f"{prefix}-order-processed",
            event_bus=orders_bus,
            event_pattern=events.EventPattern(
                source=["cctl.orders"],
                detail_type=["OrderProcessed"],
            ),
            targets=[targets.LambdaFunction(notifier_function)],
        )

        # ── HTTP API ────────────────────────────────────────────────────────
        orders_api = apigw.CfnApi(self, "OrdersApi", name=f"{prefix}-api", protocol_type="HTTP")
        api_integration = apigw.CfnIntegration(self, "ApiIntegration",
            api_id=orders_api.ref,
            integration_type="AWS_PROXY",
            integration_uri=api_function.function_arn,
            payload_format_version="2.0",
        )
        apigw.CfnRoute(self, "CreateOrderRoute",
            api_id=orders_api.ref,
            route_key="POST /orders",
            target=f"integrations/{api_integration.ref}",
        )
        apigw.CfnRoute(self, "GetOrderRoute",
            api_id=orders_api.ref,
            route_key="GET /orders/{id}",
            target=f"integrations/{api_integration.ref}",
        )
        # Throttled so a public test endpoint can't run up a bill.
        apigw.CfnStage(self, "DefaultStage",
            api_id=orders_api.ref,
            stage_name="$default",
            auto_deploy=True,
            default_route_settings=apigw.CfnStage.RouteSettingsProperty(
                throttling_rate_limit=30,
                throttling_burst_limit=60,
            ),
        )
        api_function.add_permission("ApiGatewayPermission",
            principal=iam.ServicePrincipal("apigateway.amazonaws.com"),
            source_arn=f"arn:{self.partition}:execute-api:{self.region}:{self.account}:{orders_api.ref}/*/*",
        )

        # ── Alarms ──────────────────────────────────────────────────────────
        cloudwatch.CfnAlarm(self, "DlqDepthAlarm",
            alarm_name=f"{prefix}-orders-dlq-not-empty",
            namespace="AWS/SQS",
            metric_name="ApproximateNumberOfMessagesVisible",
            dimensions=[cloudwatch.CfnAlarm.DimensionProperty(name="QueueName", value=orders_dlq.queue_name)],
            statistic="Maximum",
            period=60,
            evaluation_periods=1,
            threshold=0,
            comparison_operator="GreaterThanThreshold",
            treat_missing_data="notBreaching",
        )
        cloudwatch.CfnAlarm(self, "Api5xxAlarm",
            alarm_name=f"{prefix}-api-5xx",
            namespace="AWS/ApiGateway",
            metric_name="5xx",
            dimensions=[cloudwatch.CfnAlarm.DimensionProperty(name="ApiId", value=orders_api.ref),
                        cloudwatch.CfnAlarm.DimensionProperty(name="Stage", value="$default")],
            statistic="Sum",
            period=60,
            evaluation_periods=1,
            threshold=5,
            comparison_operator="GreaterThanThreshold",
            treat_missing_data="notBreaching",
        )

        # ── Outputs (same names as the Terraform outputs, in PascalCase) ────
        for key, value in {
            "ApiUrl": f"https://{orders_api.ref}.execute-api.{self.region}.{self.url_suffix}/",
            "OrdersTable": orders_table.table_name,
            "OrdersQueueUrl": orders_queue.queue_url,
            "OrdersDlqUrl": orders_dlq.queue_url,
            "WorkerFunction": worker_function.function_name,
            "WorkerEventSourceMapping": worker_event_source_mapping.event_source_mapping_id,
            "ReceiptsBucket": receipts_bucket.bucket_name,
            "EventBus": orders_bus.event_bus_name,
            "ApiId": orders_api.ref,
            "ApiFunction": api_function.function_name,
            "NotifierFunction": notifier_function.function_name,
            "OrderProcessedRule": f"{prefix}-order-processed",
        }.items():
            CfnOutput(self, f"{key}Output", key=key, value=value)

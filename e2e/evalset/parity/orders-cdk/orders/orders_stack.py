"""The orders app (e2e/evalset/apps/orders) in AWS CDK, Python: the same
resources and settings, so the same fault can be injected in either tool."""
from aws_cdk import Duration, RemovalPolicy, Stack
from aws_cdk import aws_apigatewayv2 as apigw
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_events as events
from aws_cdk import aws_events_targets as targets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_lambda_event_sources as sources
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_sqs as sqs
from constructs import Construct


class OrdersStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        prefix = self.node.try_get_context("prefix")
        worker_reserved_concurrency = self.node.try_get_context("worker_reserved_concurrency")
        log_retention_days = self.node.try_get_context("log_retention_days")

        table = dynamodb.Table(self, "OrdersTable",
            table_name=f"{prefix}-orders",
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            partition_key=dynamodb.Attribute(name="order_id", type=dynamodb.AttributeType.STRING),
            removal_policy=RemovalPolicy.DESTROY,
        )
        receipts = s3.Bucket(self, "Receipts",
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            auto_delete_objects=True,
            removal_policy=RemovalPolicy.DESTROY,
        )
        dlq = sqs.Queue(self, "OrdersDlq",
            queue_name=f"{prefix}-orders-dlq",
            retention_period=Duration.days(1),
        )
        queue = sqs.Queue(self, "OrdersQueue",
            queue_name=f"{prefix}-orders",
            visibility_timeout=Duration.seconds(30),
            retention_period=Duration.days(1),
            dead_letter_queue=sqs.DeadLetterQueue(queue=dlq, max_receive_count=3),
        )
        bus = events.EventBus(self, "OrdersBus",
            event_bus_name=f"{prefix}-bus",
        )

        api_role = iam.Role(self, "ApiRole",
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
        )
        iam.Policy(self, "ApiPolicy",
            roles=[api_role],
            statements=[
                iam.PolicyStatement(
                    sid="Orders",
                    actions=["dynamodb:PutItem", "dynamodb:GetItem"],
                    resources=[table.table_arn],
                ),
                iam.PolicyStatement(
                    sid="Enqueue",
                    actions=["sqs:SendMessage"],
                    resources=[queue.queue_arn],
                ),
            ],
        )
        api = lambda_.Function(self, "Api",
            function_name=f"{prefix}-api",
            role=api_role,
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="api.handler",
            code=lambda_.Code.from_asset("../../apps/orders/src"),
            timeout=Duration.seconds(10),
            memory_size=256,
            log_retention=logs.RetentionDays(log_retention_days),
            environment={
                "TABLE_NAME": table.table_name,
                "QUEUE_URL": queue.queue_url,
            },
        )

        worker_role = iam.Role(self, "WorkerRole",
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
        )
        iam.Policy(self, "WorkerPolicy",
            roles=[worker_role],
            statements=[
                iam.PolicyStatement(
                    sid="Orders",
                    actions=["dynamodb:UpdateItem", "dynamodb:GetItem"],
                    resources=[table.table_arn],
                ),
                iam.PolicyStatement(
                    sid="Receipts",
                    actions=["s3:PutObject"],
                    resources=[receipts.arn_for_objects("receipts/*")],
                ),
                iam.PolicyStatement(
                    sid="Publish",
                    actions=["events:PutEvents"],
                    resources=[bus.event_bus_arn],
                ),
            ],
        )
        worker = lambda_.Function(self, "Worker",
            function_name=f"{prefix}-worker",
            role=worker_role,
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="worker.handler",
            code=lambda_.Code.from_asset("../../apps/orders/src"),
            timeout=Duration.seconds(10),
            memory_size=256,
            reserved_concurrent_executions=None if worker_reserved_concurrency < 0 else worker_reserved_concurrency,
            log_retention=logs.RetentionDays(log_retention_days),
            environment={
                "TABLE_NAME": table.table_name,
                "RECEIPT_BUCKET": receipts.bucket_name,
                "BUS_NAME": bus.event_bus_name,
                "BASE_MS": "200",
                "ITEM_MS": "300",
            },
        )
        lambda_.EventSourceMapping(self, "WorkerTrigger",
            target=worker,
            event_source_arn=queue.queue_arn,
            batch_size=1,
        )
        queue.grant_consume_messages(worker)

        notifier = lambda_.Function(self, "Notifier",
            function_name=f"{prefix}-notifier",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="notifier.handler",
            code=lambda_.Code.from_asset("../../apps/orders/src"),
            timeout=Duration.seconds(10),
            memory_size=128,
            log_retention=logs.RetentionDays(log_retention_days),
            environment={
                "TABLE_NAME": table.table_name,
            },
        )
        table.grant_read_write_data(notifier)
        events.Rule(self, "OrderProcessed",
            rule_name=f"{prefix}-order-processed",
            event_bus=bus,
            event_pattern=events.EventPattern(
                source=["cctl.orders"],
                detail_type=["OrderProcessed"],
            ),
            targets=[targets.LambdaFunction(notifier)],
        )

        http = apigw.CfnApi(self, "HttpApi",
            name=f"{prefix}-api",
            protocol_type="HTTP",
        )
        integration = apigw.CfnIntegration(self, "ApiIntegration",
            api_id=http.ref,
            integration_type="AWS_PROXY",
            integration_uri=api.function_arn,
            payload_format_version="2.0",
        )
        apigw.CfnRoute(self, "CreateOrder",
            api_id=http.ref,
            route_key="POST /orders",
            target=f"integrations/{integration.ref}",
        )
        apigw.CfnRoute(self, "GetOrder",
            api_id=http.ref,
            route_key="GET /orders/{id}",
            target=f"integrations/{integration.ref}",
        )
        apigw.CfnStage(self, "DefaultStage",
            api_id=http.ref,
            stage_name="$default",
            auto_deploy=True,
            default_route_settings=apigw.CfnStage.RouteSettingsProperty(
                throttling_rate_limit=30,
                throttling_burst_limit=60,
            ),
        )
        api.add_permission("ApiGateway",
            principal=iam.ServicePrincipal("apigateway.amazonaws.com"),
            source_arn=f"arn:aws:execute-api:{self.region}:{self.account}:{http.ref}/*/*",
        )

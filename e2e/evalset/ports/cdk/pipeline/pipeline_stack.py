"""Pipeline app (cctl eval set) in AWS CDK, Python.

An upload under incoming/ in S3 -> EventBridge -> Step Functions (validate Lambda ->
enrich Lambda -> save to DynamoDB -> SNS). Same resources and names as
e2e/evalset/apps/pipeline (Terraform).
"""
import json
from pathlib import Path

from aws_cdk import CfnOutput, CustomResource, Duration, RemovalPolicy, Stack
from aws_cdk import aws_cloudwatch as cloudwatch
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_events as events
from aws_cdk import aws_iam as iam
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_sns as sns
from aws_cdk import aws_ssm as ssm
from aws_cdk import aws_stepfunctions as sfn
from constructs import Construct

import config

SRC = Path(__file__).resolve().parent / "src"

SEED_CODE = '''
import json
import boto3
import cfnresponse


def handler(event, context):
    try:
        if event["RequestType"] in ("Create", "Update"):
            p = event["ResourceProperties"]
            table = boto3.resource("dynamodb").Table(p["TableName"])
            for sku, price in json.loads(p["Items"]).items():
                table.put_item(Item={"sku": sku, "price": int(price)})
        cfnresponse.send(event, context, cfnresponse.SUCCESS, {}, "catalog-seed")
    except Exception as exc:  # report the failure instead of hanging the stack
        print(f"seed failed: {exc}")
        cfnresponse.send(event, context, cfnresponse.FAILED, {}, "catalog-seed")
'''

LAMBDA_RETRY = [{
    "ErrorEquals": ["Lambda.TooManyRequestsException", "Lambda.ServiceException"],
    "IntervalSeconds": 2,
    "MaxAttempts": 2,
    "BackoffRate": 2,
}]
TO_FAILED = [{"ErrorEquals": ["States.ALL"], "ResultPath": "$.error", "Next": "MarkFailed"}]


def log_group(scope: Construct, cid: str, name: str) -> logs.LogGroup:
    return logs.LogGroup(scope, cid, log_group_name=name, retention=config.LOG_RETENTION,
                         removal_policy=RemovalPolicy.DESTROY)


def role(scope: Construct, cid: str, name: str, service: str) -> iam.Role:
    return iam.Role(scope, cid, role_name=name, assumed_by=iam.ServicePrincipal(service))


class PipelineStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, *, prefix: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # ── Storage ─────────────────────────────────────────────────────────
        # EventBridge notifications on: S3 sends Object Created to the default bus.
        uploads_bucket = s3.CfnBucket(self, "UploadsBucket",
            bucket_name=f"{prefix}-uploads-{self.account}",
            public_access_block_configuration=s3.CfnBucket.PublicAccessBlockConfigurationProperty(
                block_public_acls=True,
                block_public_policy=True,
                ignore_public_acls=True,
                restrict_public_buckets=True,
            ),
            notification_configuration=s3.CfnBucket.NotificationConfigurationProperty(
                event_bridge_configuration=s3.CfnBucket.EventBridgeConfigurationProperty(
                    event_bridge_enabled=True,
                ),
            ),
        )
        uploads_bucket.apply_removal_policy(RemovalPolicy.DESTROY)

        results_table = dynamodb.Table(self, "ResultsTable",
            table_name=f"{prefix}-results",
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            partition_key=dynamodb.Attribute(name="file_key", type=dynamodb.AttributeType.STRING),
            removal_policy=RemovalPolicy.DESTROY,
        )
        catalog_table = dynamodb.Table(self, "CatalogTable",
            table_name=f"{prefix}-catalog",
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            partition_key=dynamodb.Attribute(name="sku", type=dynamodb.AttributeType.STRING),
            removal_policy=RemovalPolicy.DESTROY,
        )
        max_records_parameter = ssm.StringParameter(self, "MaxRecordsParameter",
            parameter_name=f"/{prefix}/max-records",
            string_value="100",
        )
        done_topic = sns.Topic(self, "DoneTopic", topic_name=f"{prefix}-done")

        # CloudFormation has no DynamoDB item resource, so a small custom resource puts
        # the catalog prices in.
        seed_logs = log_group(self, "CatalogSeedLogGroup", f"/aws/lambda/{prefix}-seed")
        seed_role = role(self, "CatalogSeedRole", f"{prefix}-seed-role", "lambda.amazonaws.com")
        seed_policy = iam.Policy(self, "CatalogSeedPolicy",
            policy_name=f"{prefix}-seed-policy",
            roles=[seed_role],
            statements=[
                iam.PolicyStatement(sid="Logs", actions=["logs:CreateLogStream", "logs:PutLogEvents"],
                                    resources=[seed_logs.log_group_arn]),
                iam.PolicyStatement(sid="SeedCatalog", actions=["dynamodb:PutItem"],
                                    resources=[catalog_table.table_arn]),
            ],
        )
        seed_function = lambda_.Function(self, "CatalogSeedFunction",
            function_name=f"{prefix}-seed",
            role=seed_role,
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="index.handler",
            code=lambda_.Code.from_inline(SEED_CODE),
            timeout=Duration.seconds(30),
            log_group=seed_logs,
        )
        seed_function.node.add_dependency(seed_policy)
        CustomResource(self, "CatalogSeed",
            service_token=seed_function.function_arn,
            resource_type="Custom::CatalogSeed",
            properties={"TableName": catalog_table.table_name, "Items": json.dumps(config.CATALOG_PRICES)},
            removal_policy=RemovalPolicy.DESTROY,
        )

        # ── Lambda ──────────────────────────────────────────────────────────
        validate_logs = log_group(self, "ValidateLogGroup", f"/aws/lambda/{prefix}-validate")
        enrich_logs = log_group(self, "EnrichLogGroup", f"/aws/lambda/{prefix}-enrich")

        validate_role = role(self, "ValidateRole", f"{prefix}-validate-role", "lambda.amazonaws.com")
        validate_policy = iam.Policy(self, "ValidatePolicy",
            policy_name=f"{prefix}-validate-policy",
            roles=[validate_role],
            statements=[
                iam.PolicyStatement(sid="Logs", actions=["logs:CreateLogStream", "logs:PutLogEvents"],
                                    resources=[validate_logs.log_group_arn]),
                iam.PolicyStatement(sid="ReadUploads", actions=["s3:GetObject"],
                                    resources=[f"{uploads_bucket.attr_arn}/incoming/*"]),
                iam.PolicyStatement(sid="ReadLimit", actions=["ssm:GetParameter"],
                                    resources=[f"arn:{self.partition}:ssm:{self.region}:{self.account}:parameter/{prefix}/*"]),
            ],
        )

        enrich_role = role(self, "EnrichRole", f"{prefix}-enrich-role", "lambda.amazonaws.com")
        enrich_policy = iam.Policy(self, "EnrichPolicy",
            policy_name=f"{prefix}-enrich-policy",
            roles=[enrich_role],
            statements=[
                iam.PolicyStatement(sid="Logs", actions=["logs:CreateLogStream", "logs:PutLogEvents"],
                                    resources=[enrich_logs.log_group_arn]),
                iam.PolicyStatement(sid="ReadCatalog", actions=["dynamodb:GetItem"],
                                    resources=[f"arn:{self.partition}:dynamodb:{self.region}:{self.account}:table/{prefix}-catalog*"]),
            ],
        )

        validate_function = lambda_.Function(self, "ValidateFunction",
            function_name=f"{prefix}-validate",
            role=validate_role,
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="index.handler",
            code=lambda_.Code.from_inline((SRC / "validate.py").read_text(encoding="utf-8")),
            timeout=Duration.seconds(10),
            memory_size=256,
            log_group=validate_logs,
            environment={
                "MAX_RECORDS_PARAM": max_records_parameter.parameter_name,
            },
        )
        validate_function.node.add_dependency(validate_policy)

        enrich_function = lambda_.Function(self, "EnrichFunction",
            function_name=f"{prefix}-enrich",
            role=enrich_role,
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="index.handler",
            code=lambda_.Code.from_inline((SRC / "enrich.py").read_text(encoding="utf-8")),
            timeout=Duration.seconds(30),
            memory_size=256,
            log_group=enrich_logs,
            environment={
                "CATALOG_TABLE": catalog_table.table_name,
                "PER_RECORD_MS": "100",
            },
        )
        enrich_function.node.add_dependency(enrich_policy)

        # ── Pipeline ────────────────────────────────────────────────────────
        pipeline_logs = log_group(self, "PipelineLogGroup", f"/aws/vendedlogs/states/{prefix}-pipeline")

        pipeline_role = role(self, "PipelineRole", f"{prefix}-pipeline-role", "states.amazonaws.com")
        pipeline_policy = iam.Policy(self, "PipelinePolicy",
            policy_name=f"{prefix}-pipeline-policy",
            roles=[pipeline_role],
            statements=[
                iam.PolicyStatement(sid="RunSteps", actions=["lambda:InvokeFunction"],
                                    resources=[validate_function.function_arn, enrich_function.function_arn]),
                iam.PolicyStatement(sid="SaveResults", actions=["dynamodb:PutItem"],
                                    resources=[results_table.table_arn]),
                iam.PolicyStatement(sid="Notify", actions=["sns:Publish"],
                                    resources=[done_topic.topic_arn]),
                iam.PolicyStatement(sid="ErrorLogs",
                                    actions=["logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery",
                                             "logs:DeleteLogDelivery", "logs:ListLogDeliveries", "logs:PutResourcePolicy",
                                             "logs:DescribeResourcePolicies", "logs:DescribeLogGroups"],
                                    resources=["*"]),
            ],
        )

        pipeline_state_machine = sfn.CfnStateMachine(self, "PipelineStateMachine",
            state_machine_name=f"{prefix}-pipeline",
            role_arn=pipeline_role.role_arn,
            logging_configuration=sfn.CfnStateMachine.LoggingConfigurationProperty(
                level="ERROR",
                include_execution_data=True,
                destinations=[sfn.CfnStateMachine.LogDestinationProperty(
                    cloud_watch_logs_log_group=sfn.CfnStateMachine.CloudWatchLogsLogGroupProperty(
                        log_group_arn=pipeline_logs.log_group_arn,
                    ),
                )],
            ),
            definition_substitutions={
                "ValidateArn": validate_function.function_arn,
                "EnrichArn": enrich_function.function_arn,
                "ResultsTable": results_table.table_name,
                "DoneTopic": done_topic.topic_arn,
            },
            definition={
                "Comment": "Price an uploaded order file",
                "StartAt": "Validate",
                "States": {
                    "Validate": {
                        "Type": "Task",
                        "Resource": "arn:aws:states:::lambda:invoke",
                        "Parameters": {"FunctionName": "${ValidateArn}", "Payload.$": "$"},
                        "OutputPath": "$.Payload",
                        "Retry": LAMBDA_RETRY,
                        "Catch": TO_FAILED,
                        "Next": "Enrich",
                    },
                    "Enrich": {
                        "Type": "Task",
                        "Resource": "arn:aws:states:::lambda:invoke",
                        "Parameters": {"FunctionName": "${EnrichArn}", "Payload.$": "$"},
                        "OutputPath": "$.Payload",
                        "Retry": LAMBDA_RETRY,
                        "Catch": TO_FAILED,
                        "Next": "SaveResult",
                    },
                    "SaveResult": {
                        "Type": "Task",
                        "Resource": "arn:aws:states:::dynamodb:putItem",
                        "Parameters": {
                            "TableName": "${ResultsTable}",
                            "Item": {
                                "file_key": {"S.$": "$.key"},
                                "status": {"S": "DONE"},
                                "count": {"N.$": "States.Format('{}', $.count)"},
                                "total": {"N.$": "States.Format('{}', $.total)"},
                            },
                        },
                        "ResultPath": "$.saveResult",  # CloudFormation rejects null in a Definition
                        "Catch": TO_FAILED,
                        "Next": "Notify",
                    },
                    "Notify": {
                        "Type": "Task",
                        "Resource": "arn:aws:states:::sns:publish",
                        "Parameters": {
                            "TopicArn": "${DoneTopic}",
                            "Message.$": "States.Format('{} priced: {} records, total {}', $.key, $.count, $.total)",
                        },
                        "End": True,
                    },
                    "MarkFailed": {
                        "Type": "Task",
                        "Resource": "arn:aws:states:::dynamodb:putItem",
                        "Parameters": {
                            "TableName": "${ResultsTable}",
                            "Item": {
                                "file_key": {"S.$": "$.key"},
                                "status": {"S": "FAILED"},
                                "error": {"S.$": "$.error.Error"},
                            },
                        },
                        "ResultPath": "$.markResult",
                        "Next": "Failed",
                    },
                    "Failed": {"Type": "Fail", "Error": "PipelineFailed", "Cause": "a step failed; see the results table"},
                },
            },
        )
        pipeline_state_machine.node.add_dependency(pipeline_policy)

        events_role = role(self, "EventsRole", f"{prefix}-events-role", "events.amazonaws.com")
        iam.Policy(self, "EventsPolicy",
            policy_name=f"{prefix}-events-policy",
            roles=[events_role],
            statements=[
                iam.PolicyStatement(sid="StartPipeline", actions=["states:StartExecution"],
                                    resources=[pipeline_state_machine.attr_arn]),
            ],
        )

        uploads_rule = events.CfnRule(self, "UploadsRule",
            name=f"{prefix}-uploads",
            event_pattern={
                "source": ["aws.s3"],
                "detail-type": ["Object Created"],
                "detail": {
                    "bucket": {"name": [uploads_bucket.ref]},
                    "object": {"key": [{"prefix": "incoming/"}]},
                },
            },
            targets=[events.CfnRule.TargetProperty(
                id="pipeline",
                arn=pipeline_state_machine.attr_arn,
                role_arn=events_role.role_arn,
                input_transformer=events.CfnRule.InputTransformerProperty(
                    input_paths_map={"bucket": "$.detail.bucket.name", "key": "$.detail.object.key"},
                    input_template='{"bucket": <bucket>, "key": <key>}',
                ),
            )],
        )

        cloudwatch.CfnAlarm(self, "ExecutionsFailedAlarm",
            alarm_name=f"{prefix}-executions-failed",
            namespace="AWS/States",
            metric_name="ExecutionsFailed",
            dimensions=[cloudwatch.CfnAlarm.DimensionProperty(name="StateMachineArn",
                                                              value=pipeline_state_machine.attr_arn)],
            statistic="Sum",
            period=60,
            evaluation_periods=1,
            threshold=2,
            comparison_operator="GreaterThanThreshold",
            treat_missing_data="notBreaching",
        )

        # ── Outputs (same names as the Terraform outputs, in PascalCase) ────
        for key, value in {
            "UploadsBucket": uploads_bucket.ref,
            "ResultsTable": results_table.table_name,
            "CatalogTable": catalog_table.table_name,
            "StateMachineArn": pipeline_state_machine.attr_arn,
            "UploadsRule": uploads_rule.ref,
            "ValidateFunction": validate_function.function_name,
            "EnrichFunction": enrich_function.function_name,
        }.items():
            CfnOutput(self, f"{key}Output", key=key, value=value)

"""Pipeline app (cctl eval set) in Pulumi, Python.

An upload under incoming/ in S3 -> EventBridge -> Step Functions (validate Lambda ->
enrich Lambda -> save to DynamoDB -> SNS). Same resources and names as
e2e/evalset/apps/pipeline (Terraform). Settings are in Pulumi.yaml.
"""
import json
from pathlib import Path

import pulumi
import pulumi_aws as aws

cfg = pulumi.Config()
prefix = cfg.require("prefix")
log_retention_days = cfg.require_int("log_retention_days")

SRC = Path(__file__).resolve().parent / "src"
account_id = aws.get_caller_identity().account_id
region = aws.get_region().name


def code(name: str) -> pulumi.AssetArchive:
    return pulumi.AssetArchive({"index.py": pulumi.FileAsset(str(SRC / name))})


def assume(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": service}}],
    })


# ── Storage ───────────────────────────────────────────────────────────────────
uploads_bucket = aws.s3.BucketV2("uploads-bucket",
    bucket=f"{prefix}-uploads-{account_id}",
    force_destroy=True,
)
aws.s3.BucketPublicAccessBlock("uploads-public-access-block",
    bucket=uploads_bucket.id,
    block_public_acls=True,
    block_public_policy=True,
    ignore_public_acls=True,
    restrict_public_buckets=True,
)
# EventBridge notifications on: S3 sends Object Created to the default bus.
aws.s3.BucketNotification("uploads-notification",
    bucket=uploads_bucket.id,
    eventbridge=True,
)

results_table = aws.dynamodb.Table("results-table",
    name=f"{prefix}-results",
    billing_mode="PAY_PER_REQUEST",
    hash_key="file_key",
    attributes=[{"name": "file_key", "type": "S"}],
)
catalog_table = aws.dynamodb.Table("catalog-table",
    name=f"{prefix}-catalog",
    billing_mode="PAY_PER_REQUEST",
    hash_key="sku",
    attributes=[{"name": "sku", "type": "S"}],
)
for sku, price in {"sku-1": 5, "sku-2": 12, "sku-3": 30, "sku-4": 7, "sku-5": 99}.items():
    aws.dynamodb.TableItem(f"catalog-item-{sku}",
        table_name=catalog_table.name,
        hash_key=catalog_table.hash_key,
        item=json.dumps({"sku": {"S": sku}, "price": {"N": str(price)}}),
    )

max_records_parameter = aws.ssm.Parameter("max-records-parameter",
    name=f"/{prefix}/max-records",
    type="String",
    value="100",
)
done_topic = aws.sns.Topic("done-topic", name=f"{prefix}-done")

# ── Lambda ────────────────────────────────────────────────────────────────────
validate_logs = aws.cloudwatch.LogGroup("validate-logs", name=f"/aws/lambda/{prefix}-validate",
                                        retention_in_days=log_retention_days)
enrich_logs = aws.cloudwatch.LogGroup("enrich-logs", name=f"/aws/lambda/{prefix}-enrich",
                                      retention_in_days=log_retention_days)

validate_role = aws.iam.Role("validate-role", name=f"{prefix}-validate-role",
                             assume_role_policy=assume("lambda.amazonaws.com"))
validate_policy = aws.iam.RolePolicy("validate-policy",
    name=f"{prefix}-validate-policy",
    role=validate_role.id,
    policy=pulumi.Output.json_dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Logs", "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": validate_logs.arn.apply(lambda a: f"{a}:*")},
            {"Sid": "ReadUploads", "Effect": "Allow", "Action": ["s3:GetObject"],
             "Resource": uploads_bucket.arn.apply(lambda a: f"{a}/incoming/*")},
            {"Sid": "ReadLimit", "Effect": "Allow", "Action": ["ssm:GetParameter"],
             "Resource": f"arn:aws:ssm:{region}:{account_id}:parameter/{prefix}/*"},
        ],
    }),
)

enrich_role = aws.iam.Role("enrich-role", name=f"{prefix}-enrich-role",
                           assume_role_policy=assume("lambda.amazonaws.com"))
enrich_policy = aws.iam.RolePolicy("enrich-policy",
    name=f"{prefix}-enrich-policy",
    role=enrich_role.id,
    policy=pulumi.Output.json_dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Logs", "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": enrich_logs.arn.apply(lambda a: f"{a}:*")},
            {"Sid": "ReadCatalog", "Effect": "Allow", "Action": ["dynamodb:GetItem"],
             "Resource": f"arn:aws:dynamodb:{region}:{account_id}:table/{prefix}-catalog*"},
        ],
    }),
)

validate_fn = aws.lambda_.Function("validate-fn",
    name=f"{prefix}-validate",
    role=validate_role.arn,
    runtime="python3.12",
    handler="index.handler",
    code=code("validate.py"),
    timeout=10,
    memory_size=256,
    environment={"variables": {
        "MAX_RECORDS_PARAM": max_records_parameter.name,
    }},
    opts=pulumi.ResourceOptions(depends_on=[validate_logs, validate_policy]),
)

enrich_fn = aws.lambda_.Function("enrich-fn",
    name=f"{prefix}-enrich",
    role=enrich_role.arn,
    runtime="python3.12",
    handler="index.handler",
    code=code("enrich.py"),
    timeout=30,
    memory_size=256,
    environment={"variables": {
        "CATALOG_TABLE": catalog_table.name,
        "PER_RECORD_MS": "100",
    }},
    opts=pulumi.ResourceOptions(depends_on=[enrich_logs, enrich_policy]),
)

# ── Pipeline ──────────────────────────────────────────────────────────────────
pipeline_logs = aws.cloudwatch.LogGroup("pipeline-logs", name=f"/aws/vendedlogs/states/{prefix}-pipeline",
                                        retention_in_days=log_retention_days)

pipeline_role = aws.iam.Role("pipeline-role", name=f"{prefix}-pipeline-role",
                             assume_role_policy=assume("states.amazonaws.com"))
pipeline_policy = aws.iam.RolePolicy("pipeline-policy",
    name=f"{prefix}-pipeline-policy",
    role=pipeline_role.id,
    policy=pulumi.Output.json_dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "RunSteps", "Effect": "Allow", "Action": ["lambda:InvokeFunction"],
             "Resource": [validate_fn.arn, enrich_fn.arn]},
            {"Sid": "SaveResults", "Effect": "Allow", "Action": ["dynamodb:PutItem"],
             "Resource": results_table.arn},
            {"Sid": "Notify", "Effect": "Allow", "Action": ["sns:Publish"],
             "Resource": done_topic.arn},
            {"Sid": "ErrorLogs", "Effect": "Allow",
             "Action": ["logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery",
                        "logs:DeleteLogDelivery", "logs:ListLogDeliveries", "logs:PutResourcePolicy",
                        "logs:DescribeResourcePolicies", "logs:DescribeLogGroups"],
             "Resource": "*"},
        ],
    }),
)

LAMBDA_RETRY = [{
    "ErrorEquals": ["Lambda.TooManyRequestsException", "Lambda.ServiceException"],
    "IntervalSeconds": 2,
    "MaxAttempts": 2,
    "BackoffRate": 2,
}]
TO_FAILED = [{"ErrorEquals": ["States.ALL"], "ResultPath": "$.error", "Next": "MarkFailed"}]

pipeline_state_machine = aws.sfn.StateMachine("pipeline-state-machine",
    name=f"{prefix}-pipeline",
    role_arn=pipeline_role.arn,
    logging_configuration={
        "log_destination": pipeline_logs.arn.apply(lambda a: f"{a}:*"),
        "include_execution_data": True,
        "level": "ERROR",
    },
    definition=pulumi.Output.json_dumps({
        "Comment": "Price an uploaded order file",
        "StartAt": "Validate",
        "States": {
            "Validate": {
                "Type": "Task",
                "Resource": "arn:aws:states:::lambda:invoke",
                "Parameters": {"FunctionName": validate_fn.arn, "Payload.$": "$"},
                "OutputPath": "$.Payload",
                "Retry": LAMBDA_RETRY,
                "Catch": TO_FAILED,
                "Next": "Enrich",
            },
            "Enrich": {
                "Type": "Task",
                "Resource": "arn:aws:states:::lambda:invoke",
                "Parameters": {"FunctionName": enrich_fn.arn, "Payload.$": "$"},
                "OutputPath": "$.Payload",
                "Retry": LAMBDA_RETRY,
                "Catch": TO_FAILED,
                "Next": "SaveResult",
            },
            "SaveResult": {
                "Type": "Task",
                "Resource": "arn:aws:states:::dynamodb:putItem",
                "Parameters": {
                    "TableName": results_table.name,
                    "Item": {
                        "file_key": {"S.$": "$.key"},
                        "status": {"S": "DONE"},
                        "count": {"N.$": "States.Format('{}', $.count)"},
                        "total": {"N.$": "States.Format('{}', $.total)"},
                    },
                },
                "ResultPath": None,
                "Catch": TO_FAILED,
                "Next": "Notify",
            },
            "Notify": {
                "Type": "Task",
                "Resource": "arn:aws:states:::sns:publish",
                "Parameters": {
                    "TopicArn": done_topic.arn,
                    "Message.$": "States.Format('{} priced: {} records, total {}', $.key, $.count, $.total)",
                },
                "End": True,
            },
            "MarkFailed": {
                "Type": "Task",
                "Resource": "arn:aws:states:::dynamodb:putItem",
                "Parameters": {
                    "TableName": results_table.name,
                    "Item": {
                        "file_key": {"S.$": "$.key"},
                        "status": {"S": "FAILED"},
                        "error": {"S.$": "$.error.Error"},
                    },
                },
                "ResultPath": None,
                "Next": "Failed",
            },
            "Failed": {"Type": "Fail", "Error": "PipelineFailed", "Cause": "a step failed; see the results table"},
        },
    }),
    opts=pulumi.ResourceOptions(depends_on=[pipeline_policy]),
)

events_role = aws.iam.Role("events-role", name=f"{prefix}-events-role",
                           assume_role_policy=assume("events.amazonaws.com"))
aws.iam.RolePolicy("events-policy",
    name=f"{prefix}-events-policy",
    role=events_role.id,
    policy=pulumi.Output.json_dumps({
        "Version": "2012-10-17",
        "Statement": [{"Sid": "StartPipeline", "Effect": "Allow", "Action": ["states:StartExecution"],
                       "Resource": pipeline_state_machine.arn}],
    }),
)

uploads_rule = aws.cloudwatch.EventRule("uploads-rule",
    name=f"{prefix}-uploads",
    event_pattern=pulumi.Output.json_dumps({
        "source": ["aws.s3"],
        "detail-type": ["Object Created"],
        "detail": {
            "bucket": {"name": [uploads_bucket.id]},
            "object": {"key": [{"prefix": "incoming/"}]},
        },
    }),
)
aws.cloudwatch.EventTarget("pipeline-target",
    rule=uploads_rule.name,
    arn=pipeline_state_machine.arn,
    role_arn=events_role.arn,
    input_transformer={
        "input_paths": {"bucket": "$.detail.bucket.name", "key": "$.detail.object.key"},
        "input_template": '{"bucket": <bucket>, "key": <key>}',
    },
)

aws.cloudwatch.MetricAlarm("executions-failed-alarm",
    name=f"{prefix}-executions-failed",
    namespace="AWS/States",
    metric_name="ExecutionsFailed",
    dimensions={"StateMachineArn": pipeline_state_machine.arn},
    statistic="Sum",
    period=60,
    evaluation_periods=1,
    threshold=2,
    comparison_operator="GreaterThanThreshold",
    treat_missing_data="notBreaching",
)

# ── Outputs (the same names as the Terraform outputs) ─────────────────────────
pulumi.export("uploads_bucket", uploads_bucket.id)
pulumi.export("results_table", results_table.name)
pulumi.export("catalog_table", catalog_table.name)
pulumi.export("state_machine_arn", pipeline_state_machine.arn)
pulumi.export("uploads_rule", uploads_rule.name)
pulumi.export("validate_function", validate_fn.name)
pulumi.export("enrich_function", enrich_fn.name)

"""Worker app (cctl eval set) in Pulumi, Python.

ECS Fargate workers in a small public VPC pull jobs from SQS, read a setting from SSM
and write results to DynamoDB. Same resources and names as e2e/evalset/apps/worker
(Terraform). Settings are in Pulumi.yaml.
"""
import json
from pathlib import Path

import pulumi
import pulumi_aws as aws

cfg = pulumi.Config()
prefix = cfg.require("prefix")
worker_count = cfg.require_int("worker_count")
log_retention_days = cfg.require_int("log_retention_days")
worker_image = cfg.require("worker_image")

SRC = Path(__file__).resolve().parent / "src"
region = aws.get_region().name
azs = aws.get_availability_zones(state="available").names

# ── Network: one VPC, two public subnets, a route to the internet gateway ──────
vpc = aws.ec2.Vpc("vpc",
    cidr_block="10.42.0.0/16",
    enable_dns_support=True,
    enable_dns_hostnames=True,
    tags={"Name": f"{prefix}-vpc"},
)
internet_gateway = aws.ec2.InternetGateway("internet-gateway",
    vpc_id=vpc.id,
    tags={"Name": f"{prefix}-igw"},
)
public_subnets = [
    aws.ec2.Subnet(f"public-subnet-{i}",
        vpc_id=vpc.id,
        cidr_block=f"10.42.{i}.0/24",
        availability_zone=azs[i],
        map_public_ip_on_launch=True,
        tags={"Name": f"{prefix}-public-{i}"},
    )
    for i in range(2)
]
public_route_table = aws.ec2.RouteTable("public-route-table",
    vpc_id=vpc.id,
    tags={"Name": f"{prefix}-public"},
)
internet_route = aws.ec2.Route("internet-route",
    route_table_id=public_route_table.id,
    destination_cidr_block="0.0.0.0/0",
    gateway_id=internet_gateway.id,
)
for i, subnet in enumerate(public_subnets):
    aws.ec2.RouteTableAssociation(f"public-subnet-{i}-association",
        subnet_id=subnet.id,
        route_table_id=public_route_table.id,
    )

worker_security_group = aws.ec2.SecurityGroup("worker-security-group",
    name=f"{prefix}-worker-sg",
    description="Worker tasks: no inbound, HTTPS out to AWS APIs",
    vpc_id=vpc.id,
)
aws.vpc.SecurityGroupEgressRule("worker-https-egress",
    security_group_id=worker_security_group.id,
    description="HTTPS to AWS service endpoints",
    ip_protocol="tcp",
    from_port=443,
    to_port=443,
    cidr_ipv4="0.0.0.0/0",
)

# ── Data ──────────────────────────────────────────────────────────────────────
jobs_dlq = aws.sqs.Queue("jobs-dlq",
    name=f"{prefix}-jobs-dlq",
    message_retention_seconds=86400,
)
jobs_queue = aws.sqs.Queue("jobs-queue",
    name=f"{prefix}-jobs",
    visibility_timeout_seconds=60,
    message_retention_seconds=86400,
    receive_wait_time_seconds=10,
    redrive_policy=pulumi.Output.json_dumps({"deadLetterTargetArn": jobs_dlq.arn, "maxReceiveCount": 3}),
)
results_table = aws.dynamodb.Table("results-table",
    name=f"{prefix}-results",
    billing_mode="PAY_PER_REQUEST",
    hash_key="job_id",
    attributes=[{"name": "job_id", "type": "S"}],
)
config_parameter = aws.ssm.Parameter("config-parameter",
    name=f"/{prefix}/config",
    type="String",
    value="3",
)

aws.cloudwatch.MetricAlarm("jobs-backlog-alarm",
    name=f"{prefix}-jobs-backlog",
    namespace="AWS/SQS",
    metric_name="ApproximateAgeOfOldestMessage",
    dimensions={"QueueName": jobs_queue.name},
    statistic="Maximum",
    period=60,
    evaluation_periods=2,
    threshold=180,
    comparison_operator="GreaterThanThreshold",
    treat_missing_data="notBreaching",
)
aws.cloudwatch.MetricAlarm("jobs-dlq-alarm",
    name=f"{prefix}-jobs-dlq-not-empty",
    namespace="AWS/SQS",
    metric_name="ApproximateNumberOfMessagesVisible",
    dimensions={"QueueName": jobs_dlq.name},
    statistic="Maximum",
    period=60,
    evaluation_periods=1,
    threshold=0,
    comparison_operator="GreaterThanThreshold",
    treat_missing_data="notBreaching",
)

# ── IAM ───────────────────────────────────────────────────────────────────────
ECS_TASKS_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "ecs-tasks.amazonaws.com"}}],
})

worker_logs = aws.cloudwatch.LogGroup("worker-logs",
    name=f"/ecs/{prefix}-worker",
    retention_in_days=log_retention_days,
)

execution_role = aws.iam.Role("execution-role", name=f"{prefix}-execution-role",
                              assume_role_policy=ECS_TASKS_ASSUME)
execution_policy = aws.iam.RolePolicy("execution-policy",
    name=f"{prefix}-execution-policy",
    role=execution_role.id,
    policy=pulumi.Output.json_dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Logs", "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": worker_logs.arn.apply(lambda a: f"{a}:*")},
        ],
    }),
)

task_role = aws.iam.Role("task-role", name=f"{prefix}-task-role", assume_role_policy=ECS_TASKS_ASSUME)
task_policy = aws.iam.RolePolicy("task-policy",
    name=f"{prefix}-task-policy",
    role=task_role.id,
    policy=pulumi.Output.json_dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Consume", "Effect": "Allow",
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
             "Resource": jobs_queue.arn},
            {"Sid": "SaveResults", "Effect": "Allow", "Action": ["dynamodb:PutItem"],
             "Resource": results_table.arn},
            {"Sid": "ReadConfig", "Effect": "Allow", "Action": ["ssm:GetParameter"],
             "Resource": config_parameter.arn},
        ],
    }),
)

# ── ECS ───────────────────────────────────────────────────────────────────────
cluster = aws.ecs.Cluster("cluster", name=f"{prefix}-cluster")

worker_task_definition = aws.ecs.TaskDefinition("worker-task-definition",
    family=f"{prefix}-worker",
    requires_compatibilities=["FARGATE"],
    network_mode="awsvpc",
    cpu="256",
    memory="512",
    execution_role_arn=execution_role.arn,
    task_role_arn=task_role.arn,
    container_definitions=pulumi.Output.json_dumps([{
        "name": "worker",
        "image": worker_image,
        "essential": True,
        "entryPoint": ["/bin/bash", "-c"],
        "command": [(SRC / "worker.sh").read_text(encoding="utf-8")],
        "environment": [
            {"name": "QUEUE_URL", "value": jobs_queue.url},
            {"name": "TABLE_NAME", "value": results_table.name},
            {"name": "CONFIG_PARAM", "value": config_parameter.name},
            {"name": "AWS_DEFAULT_REGION", "value": region},
        ],
        "logConfiguration": {
            "logDriver": "awslogs",
            "options": {
                "awslogs-group": worker_logs.name,
                "awslogs-region": region,
                "awslogs-stream-prefix": "worker",
            },
        },
    }]),
)

worker_service = aws.ecs.Service("worker-service",
    name=f"{prefix}-worker",
    cluster=cluster.id,
    task_definition=worker_task_definition.arn,
    desired_count=worker_count,
    launch_type="FARGATE",
    deployment_minimum_healthy_percent=0,
    deployment_maximum_percent=100,
    network_configuration={
        "subnets": [s.id for s in public_subnets],
        "security_groups": [worker_security_group.id],
        "assign_public_ip": True,
    },
    opts=pulumi.ResourceOptions(depends_on=[task_policy, execution_policy, internet_route]),
)

# ── Outputs (the same names as the Terraform outputs) ─────────────────────────
pulumi.export("jobs_queue_url", jobs_queue.url)
pulumi.export("jobs_dlq_url", jobs_dlq.url)
pulumi.export("results_table", results_table.name)
pulumi.export("cluster", cluster.name)
pulumi.export("service", worker_service.name)
pulumi.export("route_table_id", public_route_table.id)
pulumi.export("config_param", config_parameter.name)
pulumi.export("log_group", worker_logs.name)

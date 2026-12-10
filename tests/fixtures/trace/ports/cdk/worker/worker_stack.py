"""Worker app (cctl eval set) in AWS CDK, Python.

ECS Fargate workers in a small public VPC pull jobs from SQS, read a setting from SSM
and write results to DynamoDB. Same resources and names as e2e/evalset/apps/worker
(Terraform). The network and ECS parts use the L1 (Cfn*) constructs so the VPC has
exactly the pieces the Terraform has: no NAT gateways, no private subnets.
"""
from pathlib import Path

from aws_cdk import CfnOutput, Duration, Fn, RemovalPolicy, Stack
from aws_cdk import aws_cloudwatch as cloudwatch
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_ecs as ecs
from aws_cdk import aws_iam as iam
from aws_cdk import aws_logs as logs
from aws_cdk import aws_sqs as sqs
from aws_cdk import aws_ssm as ssm
from constructs import Construct

import config

SRC = Path(__file__).resolve().parent / "src"


class WorkerStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, *, prefix: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # ── Network: one VPC, two public subnets, a route to the internet gateway ──
        vpc = ec2.CfnVPC(self, "Vpc",
            cidr_block="10.42.0.0/16",
            enable_dns_support=True,
            enable_dns_hostnames=True,
            tags=[{"key": "Name", "value": f"{prefix}-vpc"}],
        )
        internet_gateway = ec2.CfnInternetGateway(self, "InternetGateway",
            tags=[{"key": "Name", "value": f"{prefix}-igw"}],
        )
        gateway_attachment = ec2.CfnVPCGatewayAttachment(self, "GatewayAttachment",
            vpc_id=vpc.ref,
            internet_gateway_id=internet_gateway.ref,
        )
        public_route_table = ec2.CfnRouteTable(self, "PublicRouteTable",
            vpc_id=vpc.ref,
            tags=[{"key": "Name", "value": f"{prefix}-public"}],
        )
        internet_route = ec2.CfnRoute(self, "InternetRoute",
            route_table_id=public_route_table.ref,
            destination_cidr_block="0.0.0.0/0",
            gateway_id=internet_gateway.ref,
        )
        internet_route.add_dependency(gateway_attachment)

        subnets = []
        for i in range(2):
            subnet = ec2.CfnSubnet(self, f"PublicSubnet{i}",
                vpc_id=vpc.ref,
                cidr_block=f"10.42.{i}.0/24",
                availability_zone=Fn.select(i, Fn.get_azs()),
                map_public_ip_on_launch=True,
                tags=[{"key": "Name", "value": f"{prefix}-public-{i}"}],
            )
            ec2.CfnSubnetRouteTableAssociation(self, f"PublicSubnet{i}RouteTableAssociation",
                subnet_id=subnet.ref,
                route_table_id=public_route_table.ref,
            )
            subnets.append(subnet)

        # Listing the egress rule replaces the default allow-all, so tasks only get HTTPS out.
        worker_security_group = ec2.CfnSecurityGroup(self, "WorkerSecurityGroup",
            group_name=f"{prefix}-worker-sg",
            group_description="Worker tasks: no inbound, HTTPS out to AWS APIs",
            vpc_id=vpc.ref,
            security_group_egress=[ec2.CfnSecurityGroup.EgressProperty(
                description="HTTPS to AWS service endpoints",
                ip_protocol="tcp",
                from_port=443,
                to_port=443,
                cidr_ip="0.0.0.0/0",
            )],
        )

        # ── Data ────────────────────────────────────────────────────────────
        jobs_dlq = sqs.Queue(self, "JobsDlq",
            queue_name=f"{prefix}-jobs-dlq",
            retention_period=Duration.seconds(86400),
            removal_policy=RemovalPolicy.DESTROY,
        )
        jobs_queue = sqs.Queue(self, "JobsQueue",
            queue_name=f"{prefix}-jobs",
            visibility_timeout=Duration.seconds(60),
            retention_period=Duration.seconds(86400),
            receive_message_wait_time=Duration.seconds(10),
            dead_letter_queue=sqs.DeadLetterQueue(queue=jobs_dlq, max_receive_count=3),
            removal_policy=RemovalPolicy.DESTROY,
        )
        results_table = dynamodb.Table(self, "ResultsTable",
            table_name=f"{prefix}-results",
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            partition_key=dynamodb.Attribute(name="job_id", type=dynamodb.AttributeType.STRING),
            removal_policy=RemovalPolicy.DESTROY,
        )
        config_parameter = ssm.StringParameter(self, "ConfigParameter",
            parameter_name=f"/{prefix}/config",
            string_value="3",
        )

        # ── IAM ─────────────────────────────────────────────────────────────
        worker_logs = logs.LogGroup(self, "WorkerLogGroup",
            log_group_name=f"/ecs/{prefix}-worker",
            retention=config.LOG_RETENTION,
            removal_policy=RemovalPolicy.DESTROY,
        )

        execution_role = iam.Role(self, "ExecutionRole",
            role_name=f"{prefix}-execution-role",
            assumed_by=iam.ServicePrincipal("ecs-tasks.amazonaws.com"),
        )
        execution_policy = iam.Policy(self, "ExecutionPolicy",
            policy_name=f"{prefix}-execution-policy",
            roles=[execution_role],
            statements=[
                iam.PolicyStatement(sid="Logs", actions=["logs:CreateLogStream", "logs:PutLogEvents"],
                                    resources=[worker_logs.log_group_arn]),
            ],
        )

        task_role = iam.Role(self, "TaskRole",
            role_name=f"{prefix}-task-role",
            assumed_by=iam.ServicePrincipal("ecs-tasks.amazonaws.com"),
        )
        task_policy = iam.Policy(self, "TaskPolicy",
            policy_name=f"{prefix}-task-policy",
            roles=[task_role],
            statements=[
                iam.PolicyStatement(sid="Consume",
                                    actions=["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
                                    resources=[jobs_queue.queue_arn]),
                iam.PolicyStatement(sid="SaveResults", actions=["dynamodb:PutItem"],
                                    resources=[results_table.table_arn]),
                iam.PolicyStatement(sid="ReadConfig", actions=["ssm:GetParameter"],
                                    resources=[config_parameter.parameter_arn]),
            ],
        )

        # ── ECS ─────────────────────────────────────────────────────────────
        cluster = ecs.CfnCluster(self, "Cluster", cluster_name=f"{prefix}-cluster")

        worker_task_definition = ecs.CfnTaskDefinition(self, "WorkerTaskDefinition",
            family=f"{prefix}-worker",
            requires_compatibilities=["FARGATE"],
            network_mode="awsvpc",
            cpu="256",
            memory="512",
            execution_role_arn=execution_role.role_arn,
            task_role_arn=task_role.role_arn,
            container_definitions=[ecs.CfnTaskDefinition.ContainerDefinitionProperty(
                name="worker",
                image=config.WORKER_IMAGE,
                essential=True,
                entry_point=["/bin/bash", "-c"],
                command=[(SRC / "worker.sh").read_text(encoding="utf-8")],
                environment=[
                    ecs.CfnTaskDefinition.KeyValuePairProperty(name="QUEUE_URL", value=jobs_queue.queue_url),
                    ecs.CfnTaskDefinition.KeyValuePairProperty(name="TABLE_NAME", value=results_table.table_name),
                    ecs.CfnTaskDefinition.KeyValuePairProperty(name="CONFIG_PARAM", value=config_parameter.parameter_name),
                    ecs.CfnTaskDefinition.KeyValuePairProperty(name="AWS_DEFAULT_REGION", value=self.region),
                ],
                log_configuration=ecs.CfnTaskDefinition.LogConfigurationProperty(
                    log_driver="awslogs",
                    options={
                        "awslogs-group": worker_logs.log_group_name,
                        "awslogs-region": self.region,
                        "awslogs-stream-prefix": "worker",
                    },
                ),
            )],
        )

        worker_service = ecs.CfnService(self, "WorkerService",
            service_name=f"{prefix}-worker",
            cluster=cluster.ref,
            task_definition=worker_task_definition.ref,
            desired_count=config.WORKER_COUNT,
            launch_type="FARGATE",
            deployment_configuration=ecs.CfnService.DeploymentConfigurationProperty(
                minimum_healthy_percent=0,
                maximum_percent=100,
            ),
            network_configuration=ecs.CfnService.NetworkConfigurationProperty(
                awsvpc_configuration=ecs.CfnService.AwsVpcConfigurationProperty(
                    assign_public_ip="ENABLED",
                    subnets=[s.ref for s in subnets],
                    security_groups=[worker_security_group.ref],
                ),
            ),
        )
        worker_service.node.add_dependency(task_policy, execution_policy, internet_route)

        # ── Alarms ──────────────────────────────────────────────────────────
        cloudwatch.CfnAlarm(self, "JobsBacklogAlarm",
            alarm_name=f"{prefix}-jobs-backlog",
            namespace="AWS/SQS",
            metric_name="ApproximateAgeOfOldestMessage",
            dimensions=[cloudwatch.CfnAlarm.DimensionProperty(name="QueueName", value=jobs_queue.queue_name)],
            statistic="Maximum",
            period=60,
            evaluation_periods=2,
            threshold=180,
            comparison_operator="GreaterThanThreshold",
            treat_missing_data="notBreaching",
        )
        cloudwatch.CfnAlarm(self, "JobsDlqAlarm",
            alarm_name=f"{prefix}-jobs-dlq-not-empty",
            namespace="AWS/SQS",
            metric_name="ApproximateNumberOfMessagesVisible",
            dimensions=[cloudwatch.CfnAlarm.DimensionProperty(name="QueueName", value=jobs_dlq.queue_name)],
            statistic="Maximum",
            period=60,
            evaluation_periods=1,
            threshold=0,
            comparison_operator="GreaterThanThreshold",
            treat_missing_data="notBreaching",
        )

        # ── Outputs (same names as the Terraform outputs, in PascalCase) ────
        for key, value in {
            "JobsQueueUrl": jobs_queue.queue_url,
            "JobsDlqUrl": jobs_dlq.queue_url,
            "ResultsTable": results_table.table_name,
            "Cluster": cluster.ref,
            "Service": worker_service.attr_name,
            "RouteTableId": public_route_table.ref,
            "ConfigParam": config_parameter.parameter_name,
            "LogGroup": worker_logs.log_group_name,
        }.items():
            CfnOutput(self, f"{key}Output", key=key, value=value)

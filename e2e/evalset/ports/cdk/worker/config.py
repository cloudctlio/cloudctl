"""Settings for the worker app (the Terraform version keeps these in variables.tf)."""
from aws_cdk import aws_logs as logs

# Number of worker tasks the ECS service keeps running.
WORKER_COUNT = 4

# CloudWatch Logs retention for the worker log group.
LOG_RETENTION = logs.RetentionDays.ONE_DAY

# Container image with bash and the AWS CLI v2.
WORKER_IMAGE = "public.ecr.aws/aws-cli/aws-cli:2.22.35"

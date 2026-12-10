"""Settings for the orders app (the Terraform version keeps these in variables.tf)."""
from aws_cdk import aws_logs as logs

# Reserved concurrency for the order worker. -1 means no reservation (uses the account pool).
WORKER_RESERVED_CONCURRENCY = -1

# CloudWatch Logs retention for the Lambda log groups.
LOG_RETENTION = logs.RetentionDays.ONE_DAY

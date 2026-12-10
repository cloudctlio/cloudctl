"""Settings for the pipeline app (the Terraform version keeps these in variables.tf)."""
from aws_cdk import aws_logs as logs

# CloudWatch Logs retention for the pipeline log groups.
LOG_RETENTION = logs.RetentionDays.ONE_DAY

# Catalog prices the enrich step looks up (Terraform: aws_dynamodb_table_item.catalog).
CATALOG_PRICES = {"sku-1": 5, "sku-2": 12, "sku-3": 30, "sku-4": 7, "sku-5": 99}

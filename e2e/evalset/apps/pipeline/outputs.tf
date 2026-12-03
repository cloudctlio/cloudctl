output "uploads_bucket" {
  value = aws_s3_bucket.uploads.id
}

output "results_table" {
  value = aws_dynamodb_table.results.name
}

output "catalog_table" {
  value = aws_dynamodb_table.catalog.name
}

output "state_machine_arn" {
  value = aws_sfn_state_machine.pipeline.arn
}

output "uploads_rule" {
  value = aws_cloudwatch_event_rule.uploads.name
}

output "validate_function" {
  value = aws_lambda_function.validate.function_name
}

output "enrich_function" {
  value = aws_lambda_function.enrich.function_name
}

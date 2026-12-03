output "jobs_queue_url" {
  value = aws_sqs_queue.jobs.url
}

output "jobs_dlq_url" {
  value = aws_sqs_queue.jobs_dlq.url
}

output "results_table" {
  value = aws_dynamodb_table.results.name
}

output "cluster" {
  value = aws_ecs_cluster.main.name
}

output "service" {
  value = aws_ecs_service.worker.name
}

output "route_table_id" {
  value = aws_route_table.public.id
}

output "config_param" {
  value = aws_ssm_parameter.config.name
}

output "log_group" {
  value = aws_cloudwatch_log_group.worker.name
}

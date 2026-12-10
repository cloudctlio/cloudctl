resource "aws_cloudwatch_log_group" "pipeline" {
  name              = "/aws/vendedlogs/states/${var.prefix}-pipeline"
  retention_in_days = var.log_retention_days
}

locals {
  lambda_retry = [{
    ErrorEquals     = ["Lambda.TooManyRequestsException", "Lambda.ServiceException"]
    IntervalSeconds = 2
    MaxAttempts     = 2
    BackoffRate     = 2
  }]
  to_failed = [{
    ErrorEquals = ["States.ALL"]
    ResultPath  = "$.error"
    Next        = "MarkFailed"
  }]
}

# Validate -> Enrich -> SaveResult -> Notify; any failure is recorded as FAILED.
resource "aws_sfn_state_machine" "pipeline" {
  name     = "${var.prefix}-pipeline"
  role_arn = aws_iam_role.pipeline.arn

  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.pipeline.arn}:*"
    include_execution_data = true
    level                  = "ERROR"
  }

  definition = jsonencode({
    Comment = "Price an uploaded order file"
    StartAt = "Validate"
    States = {
      Validate = {
        Type       = "Task"
        Resource   = "arn:aws:states:::lambda:invoke"
        Parameters = { FunctionName = aws_lambda_function.validate.arn, "Payload.$" = "$" }
        OutputPath = "$.Payload"
        Retry      = local.lambda_retry
        Catch      = local.to_failed
        Next       = "Enrich"
      }
      Enrich = {
        Type       = "Task"
        Resource   = "arn:aws:states:::lambda:invoke"
        Parameters = { FunctionName = aws_lambda_function.enrich.arn, "Payload.$" = "$" }
        OutputPath = "$.Payload"
        Retry      = local.lambda_retry
        Catch      = local.to_failed
        Next       = "SaveResult"
      }
      SaveResult = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:putItem"
        Parameters = {
          TableName = aws_dynamodb_table.results.name
          Item = {
            file_key = { "S.$" = "$.key" }
            status   = { S = "DONE" }
            count    = { "N.$" = "States.Format('{}', $.count)" }
            total    = { "N.$" = "States.Format('{}', $.total)" }
          }
        }
        ResultPath = null
        Catch      = local.to_failed
        Next       = "Notify"
      }
      Notify = {
        Type     = "Task"
        Resource = "arn:aws:states:::sns:publish"
        Parameters = {
          TopicArn    = aws_sns_topic.done.arn
          "Message.$" = "States.Format('{} priced: {} records, total {}', $.key, $.count, $.total)"
        }
        End = true
      }
      MarkFailed = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:putItem"
        Parameters = {
          TableName = aws_dynamodb_table.results.name
          Item = {
            file_key = { "S.$" = "$.key" }
            status   = { S = "FAILED" }
            error    = { "S.$" = "$.error.Error" }
          }
        }
        ResultPath = null
        Next       = "Failed"
      }
      Failed = { Type = "Fail", Error = "PipelineFailed", Cause = "a step failed; see the results table" }
    }
  })

  depends_on = [aws_iam_role_policy.pipeline]
}

resource "aws_cloudwatch_event_rule" "uploads" {
  name = "${var.prefix}-uploads"
  event_pattern = jsonencode({
    source        = ["aws.s3"]
    "detail-type" = ["Object Created"]
    detail = {
      bucket = { name = [aws_s3_bucket.uploads.id] }
      object = { key = [{ prefix = "incoming/" }] }
    }
  })
}

resource "aws_cloudwatch_event_target" "pipeline" {
  rule     = aws_cloudwatch_event_rule.uploads.name
  arn      = aws_sfn_state_machine.pipeline.arn
  role_arn = aws_iam_role.events.arn

  input_transformer {
    input_paths    = { bucket = "$.detail.bucket.name", key = "$.detail.object.key" }
    input_template = "{\"bucket\": <bucket>, \"key\": <key>}"
  }
}

resource "aws_cloudwatch_metric_alarm" "failed" {
  alarm_name          = "${var.prefix}-executions-failed"
  namespace           = "AWS/States"
  metric_name         = "ExecutionsFailed"
  dimensions          = { StateMachineArn = aws_sfn_state_machine.pipeline.arn }
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 2
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
}

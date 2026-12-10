data "archive_file" "validate" {
  type        = "zip"
  source_file = "${path.module}/src/validate.py"
  output_path = "${path.module}/.build/validate.zip"
}

data "archive_file" "enrich" {
  type        = "zip"
  source_file = "${path.module}/src/enrich.py"
  output_path = "${path.module}/.build/enrich.zip"
}

resource "aws_cloudwatch_log_group" "validate" {
  name              = "/aws/lambda/${var.prefix}-validate"
  retention_in_days = var.log_retention_days
}

resource "aws_cloudwatch_log_group" "enrich" {
  name              = "/aws/lambda/${var.prefix}-enrich"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "validate" {
  function_name    = "${var.prefix}-validate"
  role             = aws_iam_role.validate.arn
  runtime          = "python3.12"
  handler          = "validate.handler"
  filename         = data.archive_file.validate.output_path
  source_code_hash = data.archive_file.validate.output_base64sha256
  timeout          = 10
  memory_size      = 256

  environment {
    variables = {
      MAX_RECORDS_PARAM = aws_ssm_parameter.max_records.name
    }
  }

  depends_on = [aws_cloudwatch_log_group.validate, aws_iam_role_policy.validate]
}

resource "aws_lambda_function" "enrich" {
  function_name    = "${var.prefix}-enrich"
  role             = aws_iam_role.enrich.arn
  runtime          = "python3.12"
  handler          = "enrich.handler"
  filename         = data.archive_file.enrich.output_path
  source_code_hash = data.archive_file.enrich.output_base64sha256
  timeout          = 30
  memory_size      = 256

  environment {
    variables = {
      CATALOG_TABLE = aws_dynamodb_table.catalog.name
      PER_RECORD_MS = "100"
    }
  }

  depends_on = [aws_cloudwatch_log_group.enrich, aws_iam_role_policy.enrich]
}

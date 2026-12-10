# Uploads land in incoming/; S3 sends "Object Created" events to EventBridge.
resource "aws_s3_bucket" "uploads" {
  bucket        = "${var.prefix}-uploads-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "uploads" {
  bucket                  = aws_s3_bucket.uploads.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_notification" "uploads" {
  bucket      = aws_s3_bucket.uploads.id
  eventbridge = true
}

# Results: one row per uploaded file, DONE with totals or FAILED with the error.
resource "aws_dynamodb_table" "results" {
  name         = "${var.prefix}-results"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "file_key"

  attribute {
    name = "file_key"
    type = "S"
  }
}

# Catalog: prices the enrich step looks up.
resource "aws_dynamodb_table" "catalog" {
  name         = "${var.prefix}-catalog"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "sku"

  attribute {
    name = "sku"
    type = "S"
  }
}

resource "aws_dynamodb_table_item" "catalog" {
  for_each   = { "sku-1" = 5, "sku-2" = 12, "sku-3" = 30, "sku-4" = 7, "sku-5" = 99 }
  table_name = aws_dynamodb_table.catalog.name
  hash_key   = aws_dynamodb_table.catalog.hash_key
  item       = jsonencode({ sku = { S = each.key }, price = { N = tostring(each.value) } })
}

resource "aws_ssm_parameter" "max_records" {
  name  = "/${var.prefix}/max-records"
  type  = "String"
  value = "100"
}

resource "aws_sns_topic" "done" {
  name = "${var.prefix}-done"
}

variable "region" {
  description = "AWS region for every resource."
  type        = string
  default     = "us-east-1"
}

variable "prefix" {
  description = "Name prefix for every resource."
  type        = string
  default     = "cctl-ev-pipeline"
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention for the pipeline log groups."
  type        = number
  default     = 1
}

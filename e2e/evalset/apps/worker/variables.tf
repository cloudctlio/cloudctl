variable "region" {
  description = "AWS region for every resource."
  type        = string
  default     = "us-east-1"
}

variable "prefix" {
  description = "Name prefix for every resource."
  type        = string
  default     = "cctl-ev-worker"
}

variable "worker_count" {
  description = "Number of worker tasks the ECS service keeps running."
  type        = number
  # 4, not 2: each job makes three AWS CLI calls on a 0.25 vCPU task, and two tasks
  # left no headroom over the test load (first live w02 baseline: 12 of 34 jobs done).
  default     = 4
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention for the worker log group."
  type        = number
  default     = 1
}

variable "worker_image" {
  description = "Container image with bash and the AWS CLI v2."
  type        = string
  default     = "public.ecr.aws/aws-cli/aws-cli:2.22.35"
}

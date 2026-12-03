# SPG on real recorded diagnoses

cctl's own root cause and evidence from laptop runs on Dec 3, fed to the engine offline. The IaC is the
catalog app plus the fault's edits (what the laptop deployed); the healthy baseline is the untouched app.

| fault | cctl confidence | today's fix step points at | SPG fix | SPG patch applies and undoes the fault |
|---|---|---|---|---|
| o01 | HIGH | aws_iam_role.worker (iam.tf 47-50) | aws_iam_role_policy.worker at iam.tf:81 | yes |
| p03 | MEDIUM | aws_lambda_function.enrich (lambda.tf 42-60) | aws_lambda_function.enrich at lambda.tf:49 | yes |
| w02 | LOW | aws_security_group.worker (network.tf 45-49) | aws_vpc_security_group_egress_rule.worker_https at network.tf:55 | yes |

## Read this before trusting it

- Three faults, each with one changed setting since the baseline, and cctl had the cause right on all three.
  This checks where the fix lands and that the patch is right, not diagnosis accuracy.
- The engine needs the healthy baseline (CLOUDCTL_SPG_BASELINE in a real run); here it is the catalog app.
- The laptop run's own IaC copy was not saved; it is rebuilt from the catalog, which is what was deployed.
- On these runs today's fix check never ran for o01 and p03 (the laptop used Terraform 0.12.28 from PATH).

### o01: aws_iam_role_policy.worker

```diff
--- a/iam.tf
+++ b/iam.tf
@@ -79,5 +79,5 @@
         Effect   = "Allow"
         Action   = ["s3:PutObject"]
-        Resource = "${aws_s3_bucket.receipts.arn}/invoices/*"
+        Resource = "${aws_s3_bucket.receipts.arn}/receipts/*"
       },
       {
```

### p03: aws_lambda_function.enrich

```diff
--- a/lambda.tf
+++ b/lambda.tf
@@ -47,5 +47,5 @@
   filename         = data.archive_file.enrich.output_path
   source_code_hash = data.archive_file.enrich.output_base64sha256
-  timeout          = 3
+  timeout          = 30
   memory_size      = 256
```

### w02: aws_vpc_security_group_egress_rule.worker_https

```diff
--- a/network.tf
+++ b/network.tf
@@ -53,6 +53,6 @@
   description       = "HTTPS to AWS service endpoints"
   ip_protocol       = "tcp"
-  from_port         = 80
-  to_port           = 80
+  from_port         = 443
+  to_port           = 443
   cidr_ipv4         = "0.0.0.0/0"
 }
```

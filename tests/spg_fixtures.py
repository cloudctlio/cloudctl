"""Tiny healthy and changed IaC projects, one per IaC tool and cloud, for the SPG tests: {name: (before, after, address, setting)}."""
import json
CFN_B = """AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  QueueName:
    Type: String
    Default: orders
Resources:
  Api:
    Type: AWS::Lambda::Function
    Properties:
      Timeout: 10
      Environment:
        Variables:
          QUEUE_NAME: !Ref QueueName
  Queue:
    Type: AWS::SQS::Queue
    Properties:
      QueueName: !Ref QueueName
"""
SAM_B = """AWSTemplateFormatVersion: '2010-09-09'
Transform: AWS::Serverless-2016-10-31
Globals:
  Function:
    Timeout: 10
Resources:
  Worker:
    Type: AWS::Serverless::Function
    Properties:
      Handler: app.handler
      MemorySize: 256
"""
CDK_B = """from aws_cdk import Stack, Duration, aws_lambda as lambda_
class Orders(Stack):
    def __init__(self, scope, id):
        super().__init__(scope, id)
        fn = lambda_.Function(self, "Api",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="app.handler",
            timeout=Duration.seconds(10),
            environment={
                "QUEUE_URL": "https://example/orders",
            },
        )
"""
PULUMI_TS_B = """import * as aws from "@pulumi/aws";
const queue = new aws.sqs.Queue("orders", {
    visibilityTimeoutSeconds: 60,
});
const fn = new aws.lambda.Function("api", {
    timeout: 10,
    environment: { variables: { QUEUE_URL: queue.url } },
});
"""
PULUMI_YAML_B = """name: orders
runtime: yaml
resources:
  orders:
    type: aws:sqs:Queue
    properties:
      visibilityTimeoutSeconds: 60
"""
BICEP_B = """param skuName string = 'Standard_LRS'
resource sa 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: 'ordersstore'
  location: 'eastus'
  sku: {
    name: skuName
  }
  properties: {
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
  }
}
"""
ARM_B = json.dumps({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
    "parameters": {"tier": {"type": "string", "defaultValue": "Standard"}},
    "resources": [{"type": "Microsoft.Web/serverfarms", "name": "plan", "apiVersion": "2022-03-01",
                   "sku": {"tier": "[parameters('tier')]", "capacity": 2}}]}, indent=2)
DM_B = """resources:
- name: orders-vm
  type: compute.v1.instance
  properties:
    zone: us-central1-a
    machineType: zones/us-central1-a/machineTypes/e2-small
"""
KCC_B = """apiVersion: sql.cnrm.cloud.google.com/v1beta1
kind: SQLInstance
metadata:
  name: orders-db
spec:
  databaseVersion: POSTGRES_15
  settings:
    tier: db-custom-1-3840
"""
ASO_B = """apiVersion: cache.azure.com/v1api20230801
kind: Redis
metadata:
  name: orders-cache
spec:
  location: eastus
  sku:
    capacity: 1
    family: C
    name: Standard
"""
ACK_B = """apiVersion: lambda.services.k8s.aws/v1alpha1
kind: Function
metadata:
  name: orders-api
spec:
  timeout: 10
  memorySize: 256
"""
TF_B = """resource "google_cloud_run_v2_service" "api" {
  name     = "orders-api"
  location = "us-central1"
  template {
    timeout = "30s"
    containers {
      image = "gcr.io/x/api:1"
    }
  }
}
"""
CDKTF_B = json.dumps({"resource": {"aws_sqs_queue": {"orders": {"//": {"metadata": {"path": "stack/orders"}},
                       "visibility_timeout_seconds": 60, "name": "orders"}}}}, indent=2)

def proj():
    return {
      "cloudformation": ({"template.yaml": CFN_B}, {"template.yaml": CFN_B.replace("Timeout: 10", "Timeout: 2")},
                         "Api", "Timeout"),
      "sam": ({"template.yaml": SAM_B}, {"template.yaml": SAM_B.replace("MemorySize: 256", "MemorySize: 128")}, "Worker", "MemorySize"),
      "cdk": ({"cdk.json": '{"app": "python app.py"}', "app.py": "", "stacks/orders.py": CDK_B},
              {"cdk.json": '{"app": "python app.py"}', "app.py": "", "stacks/orders.py": CDK_B.replace("seconds(10)", "seconds(2)")}, "Api", "timeout"),
      "pulumi": ({"Pulumi.yaml": "name: o\nruntime: nodejs\n", "index.ts": PULUMI_TS_B},
                 {"Pulumi.yaml": "name: o\nruntime: nodejs\n", "index.ts": PULUMI_TS_B.replace("timeout: 10", "timeout: 2")}, "api", "timeout"),
      "pulumi-yaml": ({"Pulumi.yaml": PULUMI_YAML_B}, {"Pulumi.yaml": PULUMI_YAML_B.replace(": 60", ": 5")}, "orders", "visibilityTimeoutSeconds"),
      "bicep": ({"main.bicep": BICEP_B}, {"main.bicep": BICEP_B.replace("allowBlobPublicAccess: false", "allowBlobPublicAccess: true")}, "sa", "allowBlobPublicAccess"),
      "arm": ({"azuredeploy.json": ARM_B}, {"azuredeploy.json": ARM_B.replace('"capacity": 2', '"capacity": 1')}, "plan", "capacity"),
      "deployment-manager": ({"config.yaml": DM_B}, {"config.yaml": DM_B.replace("e2-small", "e2-micro")}, "orders-vm", "machineType"),
      "config-connector": ({"k8s/db.yaml": KCC_B}, {"k8s/db.yaml": KCC_B.replace("db-custom-1-3840", "db-f1-micro")}, "orders-db", "tier"),
      "aso": ({"k8s/redis.yaml": ASO_B}, {"k8s/redis.yaml": ASO_B.replace("capacity: 1", "capacity: 0")}, "orders-cache", "capacity"),
      "ack": ({"k8s/fn.yaml": ACK_B}, {"k8s/fn.yaml": ACK_B.replace("timeout: 10", "timeout: 1")}, "orders-api", "timeout"),
      "terraform-gcp": ({"main.tf": TF_B}, {"main.tf": TF_B.replace('"30s"', '"2s"')}, "google_cloud_run_v2_service.api", "template.timeout"),
      "opentofu": ({"main.tofu": TF_B}, {"main.tofu": TF_B.replace('"30s"', '"2s"')}, "google_cloud_run_v2_service.api", "template.timeout"),
      "cdktf": ({"cdktf.json": '{"language": "typescript"}', "cdktf.out/stacks/stack/cdk.tf.json": CDKTF_B, "main.ts": ""},
                {"cdktf.json": '{"language": "typescript"}', "cdktf.out/stacks/stack/cdk.tf.json": CDKTF_B, "main.ts": ""}, None, None),
    }

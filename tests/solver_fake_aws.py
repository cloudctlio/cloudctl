"""A fake AWS, built from an offline snapshot, that answers the read calls live_snapshot makes.

Lets the live reader be tested without an account: read a fault's snapshot back through the
fake, and the solver must answer the same as on the snapshot itself.
"""
from __future__ import annotations

import json

ACCOUNT = "123456789012"


class _Client:
    def __init__(self, aws, service):
        self.aws, self.service = aws, service

    def __getattr__(self, op):
        fn = getattr(self.aws, f"{self.service}__{op}")
        return lambda **kw: fn(**kw)


class FakeAws:
    def __init__(self, snap, code_sources: dict[str, str], datapoints=None, api_count=None):
        self.s, self.code, self.dp, self.api_count = snap, code_sources, datapoints or {}, api_count
        self.calls: list[str] = []

    def clients(self, service):
        return _Client(self, service)

    def _t(self, t):
        return [r.attrs for r in self.s.of_type(t)]

    # sts / lambda
    def sts__get_caller_identity(self):
        return {"Account": ACCOUNT}

    def lambda__list_functions(self, **_):
        return {"Functions": [{"FunctionName": f["name"]} for f in self._t("aws_lambda_function")]}

    def lambda__get_function(self, FunctionName):
        f = next(x for x in self._t("aws_lambda_function") if x["name"] == FunctionName)
        out = {"Configuration": {"FunctionName": f["name"], "FunctionArn": f["arn"], "Role": f["role_arn"],
                                 "Timeout": f["timeout"], "MemorySize": f["memory"], "Handler": f["handler"],
                                 "Environment": {"Variables": dict(f["env"])}, "State": f["state"]},
               "Code": {"Location": f"fake://{f['code_file']}"}}
        if f["reserved_concurrency"] >= 0:
            out["Concurrency"] = {"ReservedConcurrentExecutions": f["reserved_concurrency"]}
        return out

    def lambda__list_event_source_mappings(self, FunctionName, **_):
        out = []
        for m in self._t("aws_lambda_event_source_mapping"):
            if m["function"] == FunctionName:
                out.append({"EventSourceArn": m["source_arn"],
                            "FunctionArn": f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:{m['function']}",
                            "BatchSize": m["batch_size"], "State": "Enabled" if m["enabled"] else "Disabled"})
        return {"EventSourceMappings": out}

    def lambda__get_policy(self, FunctionName):
        sts = []
        for p in self._t("aws_lambda_permission"):
            if p["function"] == FunctionName:
                st = {"Effect": "Allow", "Principal": {"Service": p["principal"]}, "Action": p["action"]}
                if p["source_arn"]:
                    st["Condition"] = {"ArnLike": {"AWS:SourceArn": p["source_arn"]}}
                sts.append(st)
        if not sts:
            raise KeyError("ResourceNotFoundException")
        return {"Policy": json.dumps({"Statement": sts})}

    def lambda__get_account_settings(self):
        return {"AccountLimit": {"ConcurrentExecutions": self.s.account["lambda_concurrency_limit"]}}

    # iam
    def _role(self, name):
        return [p for p in self._t("aws_iam_role_policy") if p["role"] == name]

    def iam__list_role_policies(self, RoleName, **_):
        return {"PolicyNames": [p["name"] for p in self._role(RoleName)]}

    def iam__get_role_policy(self, RoleName, PolicyName):
        p = next(x for x in self._role(RoleName) if x["name"] == PolicyName)
        return {"PolicyDocument": {"Version": "2012-10-17", "Statement": p["statements"]}}

    def iam__list_attached_role_policies(self, **_):
        return {"AttachedPolicies": []}

    # sqs / dynamodb / s3
    def sqs__list_queues(self, QueueNamePrefix):
        return {"QueueUrls": [q["url"] for q in self._t("aws_sqs_queue") if q["name"].startswith(QueueNamePrefix)]}

    def sqs__get_queue_attributes(self, QueueUrl, **_):
        q = next(x for x in self._t("aws_sqs_queue") if x["url"] == QueueUrl)
        at = {"QueueArn": q["arn"], "DelaySeconds": str(q["delay_seconds"]),
              "VisibilityTimeout": str(q["visibility_timeout"]), "MessageRetentionPeriod": str(q["retention"])}
        if q["dlq_arn"]:
            at["RedrivePolicy"] = json.dumps({"deadLetterTargetArn": q["dlq_arn"], "maxReceiveCount": q["max_receive_count"]})
        return {"Attributes": at}

    def dynamodb__list_tables(self, **_):
        return {"TableNames": [t["name"] for t in self._t("aws_dynamodb_table")]}

    def dynamodb__describe_table(self, TableName):
        t = next(x for x in self._t("aws_dynamodb_table") if x["name"] == TableName)
        return {"Table": {"TableArn": t["arn"], "BillingModeSummary": {"BillingMode": t["billing_mode"]},
                          "ProvisionedThroughput": {"ReadCapacityUnits": t["rcu"], "WriteCapacityUnits": t["wcu"]}}}

    def s3__list_buckets(self):
        return {"Buckets": [{"Name": b["name"]} for b in self._t("aws_s3_bucket")]}

    # events
    def events__list_event_buses(self, NamePrefix):
        return {"EventBuses": [{"Name": b["name"], "Arn": b["arn"]} for b in self._t("aws_cloudwatch_event_bus")
                               if b["name"].startswith(NamePrefix)]}

    def events__list_rules(self, EventBusName, NamePrefix=""):
        return {"Rules": [{"Name": r["name"], "Arn": r["arn"], "State": r["state"],
                           "EventPattern": json.dumps(r["pattern"]) if r["pattern"] else None}
                          for r in self._t("aws_cloudwatch_event_rule")
                          if r["bus"] == EventBusName and r["name"].startswith(NamePrefix)]}

    def events__list_targets_by_rule(self, Rule, EventBusName):
        return {"Targets": [{"Id": f"t{i}", "Arn": t["target_arn"]} for i, t in
                            enumerate(self._t("aws_cloudwatch_event_target"))
                            if t["rule"] == Rule and t["bus"] == EventBusName]}

    # apigatewayv2
    def apigatewayv2__get_apis(self, **_):
        return {"Items": [{"ApiId": a["id"], "Name": a["name"], "ProtocolType": a["protocol"]}
                          for a in self._t("aws_apigatewayv2_api")]}

    def apigatewayv2__get_integrations(self, ApiId):
        return {"Items": [{"IntegrationId": i["id"], "IntegrationType": i["integration_type"],
                           "IntegrationUri": f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:{i['function']}"}
                          for i in self._t("aws_apigatewayv2_integration") if i["api_id"] == ApiId]}

    def apigatewayv2__get_routes(self, ApiId):
        return {"Items": [{"RouteKey": r["route_key"], "Target": f"integrations/{r['integration_id']}"}
                          for r in self._t("aws_apigatewayv2_route") if r["api_id"] == ApiId]}

    def apigatewayv2__get_stages(self, ApiId):
        return {"Items": [{"StageName": s["name"], "DefaultRouteSettings": {
            "ThrottlingRateLimit": s["rate_limit"], "ThrottlingBurstLimit": s["burst_limit"]}}
            for s in self._t("aws_apigatewayv2_stage") if s["api_id"] == ApiId]}

    # cloudwatch
    def cloudwatch__get_metric_statistics(self, Namespace, MetricName, Dimensions, **_):
        if MetricName == "Count":
            return {"Datapoints": [{"Sum": self.api_count}] if self.api_count is not None else []}
        name = Dimensions[0]["Value"]
        d = self.dp.get(name)
        return {"Datapoints": [d] if d else []}

    def fetch_code(self, url, code_file):
        return self.code.get(code_file)

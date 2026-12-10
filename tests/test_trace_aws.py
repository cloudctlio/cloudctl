"""Read-only cloud sources, offline: CloudTrail / Activity Log / audit log
parsing, and the AWS probes against a fake session."""
import json
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cloudctl.debug.trace.aws import AwsSource, change_records
from cloudctl.debug.trace.clouds import (
    AzureSource,
    GcpSource,
    azure_change_records,
    gcp_change_records,
)
from cloudctl.debug.trace.flowmap import from_source

FIX = Path(__file__).parent / "fixtures" / "trace"
NOW = datetime(2026, 12, 3, 18, 0, tzinfo=timezone.utc)


def _ct(name, req, ua="APN/1.0 HashiCorp/1.0 Terraform/1.10.5", **kw):
    return {"eventName": name, "eventTime": "2026-12-03T17:31:15Z", "userAgent": ua,
            "userIdentity": {"type": "AssumedRole", "sessionContext": {"sessionIssuer": {"userName": "Admin"}}},
            "requestParameters": req, **kw}


def test_put_role_policy_keeps_the_document_and_marks_the_iac():
    doc = {"Statement": [{"Effect": "Allow", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::b/invoices/*"}]}
    recs = change_records(_ct("PutRolePolicy", {"roleName": "r", "policyName": "p",
                                                "policyDocument": urllib.parse.quote(json.dumps(doc))}))
    assert len(recs) == 1
    r = recs[0]
    assert r.resource == "r, p" and r.setting == "policyDocument" and r.after == doc
    assert r.route == "iac" and r.actor == "Admin"


def test_modify_security_group_rules_flattens_to_the_port_settings():
    req = {"ModifySecurityGroupRulesRequest": {"GroupId": "sg-1", "SecurityGroupRule": {
        "SecurityGroupRuleId": "sgr-1", "SecurityGroupRule": {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                                                               "CidrIpv4": "0.0.0.0/0"}}}}
    recs = {r.setting: r.after for r in change_records(_ct("ModifySecurityGroupRules", req, ua="console.amazonaws.com"))}
    assert recs["SecurityGroupRule.FromPort"] == 80 and recs["SecurityGroupRule.ToPort"] == 80


def test_reads_and_failed_calls_are_not_changes():
    assert change_records(_ct("GetFunction", {"functionName": "f"})) == []
    assert change_records(_ct("UpdateFunctionConfiguration20150331v2", {"functionName": "f", "timeout": 3},
                              errorCode="AccessDenied")) == []


def test_service_calls_are_automation():
    ev = _ct("StartExecution", {"stateMachineArn": "arn:x"}, ua="events.amazonaws.com")
    ev["userIdentity"] = {"type": "AWSService", "invokedBy": "events.amazonaws.com"}
    assert change_records(ev)[0].route == "automation"


# ---- fake AWS ---------------------------------------------------------------------
class _Err(Exception):
    def __init__(self, code):
        self.response = {"Error": {"Code": code}}


class _Pager:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kw):
        return self.pages


class FakeClient:
    def __init__(self, svc, data):
        self.svc, self.d = svc, data

    def get_paginator(self, op):
        return _Pager(self.d.get(("pages", self.svc, op), [{}]))

    def __getattr__(self, op):
        def call(**kw):
            v = self.d.get((self.svc, op))
            if isinstance(v, Exception):
                raise v
            if callable(v):
                return v(**kw)
            if v is None:
                raise _Err("AccessDenied")
            return v
        return call


class FakeSession:
    def __init__(self, data):
        self.data = data

    def client(self, svc):
        return FakeClient(svc, self.data)


def _source(data, app="pipeline"):
    fm = from_source(FIX / "apps" / app)
    return AwsSource(FakeSession(data), fm, end=NOW), fm


def test_lambda_probe_reads_config_metrics_and_report_lines():
    t = int((NOW - timedelta(minutes=5)).timestamp() * 1000)
    data = {
        ("pages", "lambda", "list_functions"): [{"Functions": [{"FunctionName": "ev-p03-enrich", "FunctionArn": "a"}]}],
        ("lambda", "get_function_configuration"): {"Timeout": 3, "Role": "arn:aws:iam::1:role/enrich", "State": "Active"},
        ("cloudwatch", "get_metric_data"): {"MetricDataResults": [{"Values": [2.0]}]},
        ("logs", "filter_log_events"): {"events": [
            {"timestamp": t, "message": "REPORT RequestId: 1 Duration: 3000.00 ms Billed Duration: 3000 ms Status: timeout"},
            {"timestamp": t - 1000, "message": "INFO enriched 12 records"}]},
    }
    src, fm = _source(data)
    o = src.observe("aws_lambda_function.enrich")
    assert o.config["timeout"] == 3 and o.metrics["timeout_s"] == 3
    assert o.metrics["durations_ms"] == [3000.0]
    assert o.metrics["errors_now"] == 2.0
    assert any("REPORT" in ln["text"] for ln in o.lines)
    assert any("INFO" in ln["text"] for ln in o.lines)        # one healthy line keeps last_ok honest


def test_a_refused_read_is_named_not_fatal():
    data = {("pages", "lambda", "list_functions"): [{"Functions": [{"FunctionName": "ev-p03-enrich"}]}],
            ("lambda", "get_function_configuration"): _Err("AccessDeniedException"),
            ("cloudwatch", "get_metric_data"): _Err("AccessDenied"),
            ("logs", "filter_log_events"): _Err("ResourceNotFoundException")}
    src, _ = _source(data)
    o = src.observe("aws_lambda_function.enrich")
    assert any("AccessDeniedException" in m for m in o.missing)
    assert any("log group" in m for m in o.missing)
    assert not o.metrics


def test_a_resource_it_cannot_find_says_so():
    src, _ = _source({("pages", "lambda", "list_functions"): [{"Functions": []}]})
    o = src.observe("aws_lambda_function.enrich")
    assert o.missing and "couldn't find" in o.missing[0]


def test_tfstate_names_win_and_feed_binding(tmp_path):
    import shutil
    app = tmp_path / "pipeline"
    shutil.copytree(FIX / "apps" / "pipeline", app)
    (app / "terraform.tfstate").write_text(json.dumps({"resources": [
        {"mode": "managed", "type": "aws_lambda_function", "name": "enrich",
         "instances": [{"attributes": {"function_name": "live-enrich", "arn": "arn:aws:lambda:x:1:function:live-enrich"}}]}]}))
    src = AwsSource(FakeSession({}), from_source(app), end=NOW)
    names = src.names()
    assert names["live-enrich"] == "aws_lambda_function.enrich"
    assert names["arn:aws:lambda:x:1:function:live-enrich"] == "aws_lambda_function.enrich"


def test_security_group_rules_are_read_for_the_egress_check():
    data = {("pages", "ec2", "describe_security_groups"): [{"SecurityGroups": [
        {"GroupName": "ev-w02-worker-sg", "GroupId": "sg-1"}]}],
        ("ec2", "describe_security_groups"): {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissionsEgress": [
            {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]}}
    src, _ = _source(data, "worker")
    cfg = src.config("aws_security_group.worker")
    assert cfg["egress"] == [{"protocol": "tcp", "from_port": 80, "to_port": 80, "cidr": "0.0.0.0/0"}]


def test_changes_come_from_cloudtrail_history():
    ev = _ct("UpdateFunctionConfiguration20150331v2", {"functionName": "ev-p03-enrich", "timeout": 3})
    data = {("pages", "cloudtrail", "lookup_events"): [{"Events": [{"CloudTrailEvent": json.dumps(ev)}]}]}
    src, _ = _source(data)
    cs = src.changes()
    assert [(c.resource, c.setting, c.after) for c in cs] == [("ev-p03-enrich", "timeout", 3)]


# ---- Azure and GCP ------------------------------------------------------------------
def test_azure_activity_log_writes_become_changes_and_deployments_count_as_iac():
    entries = [
        {"operationName": {"value": "Microsoft.Resources/deployments/write"}, "correlationId": "c1"},
        {"operationName": {"value": "Microsoft.Network/networkSecurityGroups/securityRules/write"},
         "correlationId": "c1", "resourceId": "/subscriptions/s/resourceGroups/g/providers/Microsoft.Network/"
         "networkSecurityGroups/n/securityRules/https", "eventTimestamp": "2026-12-03T17:00:00Z",
         "caller": "me@x", "status": {"value": "Succeeded"},
         "properties": {"requestbody": json.dumps({"properties": {"destinationPortRange": "80"}})}},
        {"operationName": {"value": "Microsoft.Web/sites/read"}, "resourceId": "x"}]
    recs = azure_change_records(entries)
    assert len(recs) == 1
    assert recs[0].setting == "destinationPortRange" and recs[0].after == "80" and recs[0].route == "iac"


def test_gcp_admin_activity_becomes_changes():
    entries = [{"timestamp": "2026-12-03T17:00:00Z", "protoPayload": {
        "methodName": "v1.compute.firewalls.patch", "resourceName": "projects/p/global/firewalls/egress",
        "authenticationInfo": {"principalEmail": "me@x"},
        "requestMetadata": {"callerSuppliedUserAgent": "Terraform/1.10 google-provider"},
        "request": {"allowed": [{"IPProtocol": "tcp", "ports": ["80"]}]}}},
        {"protoPayload": {"methodName": "v1.compute.firewalls.get"}}]
    recs = gcp_change_records(entries)
    got = {r.setting: r.after for r in recs}
    assert got == {"allowed.IPProtocol": "tcp", "allowed.ports": ["80"]}
    assert all(r.route == "iac" for r in recs)


def test_azure_and_gcp_sources_say_what_they_cannot_read():
    fm = from_source(FIX / "apps" / "worker")
    for src in (AzureSource(None, "sub", fm), GcpSource("proj", fm)):
        o = src.observe("aws_ecs_service.worker")
        assert o.missing and "no" in o.missing[0]
        assert src.policies("aws_ecs_service.worker") == []

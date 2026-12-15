"""A switch the IaC leaves at its default, found off live (the p04 miss), and
AWS::IAM::Policy read from the principals it is put on. Offline: fake clients."""
from __future__ import annotations

import pytest
from botocore.exceptions import ClientError

from cloudctl.debug.diff_first.changes import classify
from cloudctl.debug.diff_first.drift import compute_drift
from cloudctl.debug.diff_first.iac import ExpectedState, _resolve_refs
from cloudctl.debug.diff_first.live import NOT_FOUND, iam_policy_read
from cloudctl.debug.diff_first.model import Change, IncidentWindow, Resource
from cloudctl.debug.diff_first.normalize import (
    canon_value,
    compare_configs,
    match_with_refs,
)

RULE_IAC = {"Name": "app-uploads", "EventPattern": {"source": ["aws.s3"]},
            "Targets": [{"Id": "pipeline", "Arn": {"Ref": "Pipeline"}}]}
RULE_LIVE = {"Name": "app-uploads", "EventPattern": '{"source":["aws.s3"]}', "State": "ENABLED",
             "Targets": [{"Id": "pipeline", "Arn": "arn:aws:states:us-east-1:1:stateMachine:app"}],
             "Arn": "arn:aws:events:us-east-1:1:rule/app-uploads", "EventBusName": "default"}


class TestUndeclaredSwitch:
    def test_rule_disabled_by_hand_is_drift_when_iac_leaves_state_unset(self):
        fields, cov = compare_configs(RULE_IAC, {**RULE_LIVE, "State": "DISABLED"}, own_type="AWS::Events::Rule")
        assert fields == [{"field": "state", "expected": "ENABLED", "live": "DISABLED", "undeclared": True,
                           "note": fields[0]["note"]}]
        assert cov["undeclared_switches_off"] == 1

    def test_rule_at_its_default_is_not_drift(self):
        assert compare_configs(RULE_IAC, RULE_LIVE, own_type="AWS::Events::Rule")[0] == []

    def test_declared_switch_is_compared_once_as_declared(self):
        fields, _ = compare_configs({**RULE_IAC, "State": "DISABLED"}, {**RULE_LIVE, "State": "DISABLED"})
        assert fields == []
        fields, _ = compare_configs({**RULE_IAC, "is_enabled": True}, {**RULE_LIVE, "State": "DISABLED"})
        assert not any(f.get("undeclared") for f in fields)

    @pytest.mark.parametrize("live,expected", [
        ({"Enabled": False}, True),                     # event source mapping (Cloud Control)
        ({"State": "Disabled"}, "Enabled"),            # event source mapping (Lambda API)
        ({"Status": "INACTIVE"}, "ACTIVE"),            # ECS cluster taken out of use
        ({"ReservedConcurrentExecutions": 0}, "not limited (IaC default)"),
    ])
    def test_other_off_switches(self, live, expected):
        fields, _ = compare_configs({"Name": "x"}, {"Name": "x", **live})
        assert len(fields) == 1 and fields[0]["undeclared"] and fields[0]["expected"] == expected

    @pytest.mark.parametrize("live", [
        {"State": "Inactive"},                          # an idle Lambda function wakes on the next call
        {"State": "Active"}, {"Status": "ACTIVE"}, {"Enabled": True},
        {"ReservedConcurrentExecutions": 5},
        {"VersioningConfiguration": {"Status": "Suspended"}},   # nested feature flag, not a switch
        {"LastUpdateStatus": "Failed"},
    ])
    def test_not_an_off_switch(self, live):
        fields, _ = compare_configs({"Name": "x"}, {"Name": "x", **live})
        assert fields == []

    def test_drift_step_reports_it(self):
        r = Resource("stack/UploadsRule", "AWS::Events::Rule", "app-uploads", physical_id="app-uploads",
                     config=RULE_IAC, source="cdk")
        st = ExpectedState(kind="cdk", root="/x")
        st.resources[r.key] = r

        class Live:
            def __init__(self):
                self.resolved_types: dict = {}

            def read(self, res):
                return {**RULE_LIVE, "State": "DISABLED"}
        items, _stats, _ = compute_drift(st, Live())
        assert [(i.resource_key, i.fields[0]["field"], i.fields[0]["live"]) for i in items] == \
            [("stack/UploadsRule", "state", "DISABLED")]

    def test_combined_rates_it_as_switching_the_rule_off(self):
        from cloudctl.debug.spg.live import from_diff_first
        fields, _ = compare_configs(RULE_IAC, {**RULE_LIVE, "State": "DISABLED"})
        d, = from_diff_first([{"resource_key": "UploadsRule", "fields": fields}])
        from cloudctl.debug.combined import needs as nd
        need = nd._switched_off(d, type("C", (), {"fm": type("F", (), {"role": lambda self, a: ""})()})())
        assert need is not None and need.level == nd.BLOCKS


class TestDisableCallIsNotOneOff:
    def test_disable_rule_is_kept_as_a_lasting_change(self):
        ch = Change(time="2026-12-15T05:00:00Z", event_name="DisableRule", event_source="events.amazonaws.com",
                    params={"name": "app-uploads"})
        ch.resource_key = "stack/UploadsRule"
        w = IncidentWindow(start="2026-12-15T04:50:00Z", end="2026-12-15T05:10:00Z")
        # even if live were taken as matching the IaC, a Disable call is never a one-off
        classify([ch], w, {"stack/UploadsRule": RULE_LIVE}, in_line={"stack/UploadsRule"})
        assert ch.status == "candidate" and not ch.one_off


class TestReferencesInTheDeclaredSide:
    def test_policy_with_getatt_matches_the_deployed_arn(self):
        e = {"PolicyName": "p", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "states:StartExecution", "Resource": {"Fn::GetAtt": ["SM", "Arn"]}}]}}
        live = {"PolicyName": "p", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "states:StartExecution",
             "Resource": "arn:aws:states:us-east-1:1:stateMachine:x"}]}}
        assert compare_configs(e, live)[0] == []

    def test_a_changed_action_is_still_drift(self):
        e = {"PolicyDocument": {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "states:StartExecution", "Resource": {"Ref": "SM"}}]}}
        live = {"PolicyDocument": {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "states:DescribeExecution", "Resource": "arn:x"}]}}
        assert [f["field"] for f in compare_configs(e, live)[0]] == ["policydocument"]

    def test_a_removed_statement_is_still_drift(self):
        st = {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": {"Fn::GetAtt": ["Q", "Arn"]}}
        e = {"PolicyDocument": {"Version": "2012-10-17", "Statement": [st, {**st, "Action": "sqs:GetQueueUrl"}]}}
        live = {"PolicyDocument": {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": "arn:q"}]}}
        assert compare_configs(e, live)[0]

    def test_sub_keeps_its_literal_text(self):
        sub = canon_value({"Fn::Sub": "arn:aws:s3:::${Bucket}/incoming/*"})
        assert match_with_refs(sub, "arn:aws:s3:::b-1/incoming/*")
        assert not match_with_refs(sub, "arn:aws:s3:::b-1/*")

    def test_role_list_count_still_counts(self):
        assert compare_configs({"Roles": [{"Ref": "A"}, {"Ref": "B"}]}, {"Roles": ["a"]})[0]
        assert compare_configs({"Roles": [{"Ref": "A"}]}, {"Roles": ["a"]})[0] == []


class _Iam:
    def __init__(self, have: dict[str, dict]):
        self.have = have
        self.calls = []

    def get_role_policy(self, RoleName, PolicyName):
        self.calls.append((RoleName, PolicyName))
        if RoleName in self.have and PolicyName in self.have[RoleName]:
            return {"RoleName": RoleName, "PolicyName": PolicyName, "PolicyDocument": self.have[RoleName][PolicyName]}
        raise ClientError({"Error": {"Code": "NoSuchEntity", "Message": "x"}}, "GetRolePolicy")


DOC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "states:StartExecution",
                                                "Resource": "arn:aws:states:us-east-1:1:stateMachine:x"}]}
POLICY_IAC = {"PolicyName": "app-events-policy", "Roles": [{"Ref": "EventsRole"}],
              "PolicyDocument": {"Version": "2012-10-17", "Statement": [
                  {"Effect": "Allow", "Action": "states:StartExecution", "Resource": {"Ref": "Pipeline"}}]}}


def _policy() -> Resource:
    r = Resource("stack/EventsPolicy", "AWS::IAM::Policy", "", physical_id="stack-Event-1AB",
                 config=dict(POLICY_IAC), source="cdk")
    st = ExpectedState(kind="cdk", root="/x")
    st.resources[r.key] = r
    _resolve_refs("stack", st, {"EventsRole": {"PhysicalResourceId": "app-events-role"},
                                "Pipeline": {"PhysicalResourceId": "arn:aws:states:us-east-1:1:stateMachine:x"}})
    return r


class TestIamPolicy:
    def test_list_of_refs_resolves_to_names(self):
        assert _policy().refs["Roles"] == ["app-events-role"]

    def test_read_and_no_false_drift(self):
        r = _policy()
        live = iam_policy_read(_Iam({"app-events-role": {"app-events-policy": DOC}}), r)
        assert live["Roles"] == ["app-events-role"]
        assert compare_configs(r.config, live, own_type=r.type)[0] == []

    def test_policy_taken_off_its_role(self):
        r = _policy()
        assert iam_policy_read(_Iam({}), r) is NOT_FOUND

    def test_policy_edited_by_hand(self):
        r = _policy()
        doc = {**DOC, "Statement": [{**DOC["Statement"][0], "Action": "states:DescribeStateMachine"}]}
        live = iam_policy_read(_Iam({"app-events-role": {"app-events-policy": doc}}), r)
        assert [f["field"] for f in compare_configs(r.config, live)[0]] == ["policydocument"]

    def test_unknown_principals_is_unread_not_gone(self):
        r = Resource("s/P", "AWS::IAM::Policy", "", config={"PolicyName": "p", "Roles": [{"Ref": "Missing"}]})
        assert iam_policy_read(_Iam({}), r) is None

    def test_terraform_style_plain_names(self):
        r = Resource("aws_iam_policy.x", "AWS::IAM::Policy", "",
                     config={"policy_name": "p", "roles": ["arn:aws:iam::1:role/r1"]})
        assert iam_policy_read(_Iam({"r1": {"p": DOC}}), r)["Roles"] == ["r1"]

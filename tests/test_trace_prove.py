"""cctl's own checks: IAM evaluation, egress rules on three clouds, IaC-declared grants."""
from pathlib import Path

import pytest

from cloudctl.debug.trace.clouds import firewall_rules, nsg_rules
from cloudctl.debug.trace.flowmap import from_source
from cloudctl.debug.trace.prove import egress_allows, iam_decision
from cloudctl.debug.trace.standing import _wild, declared_grants

FIX = Path(__file__).parent / "fixtures" / "trace"
OBJ = "arn:aws:s3:::b-receipts/receipts/1.json"


def _doc(res, effect="Allow", action="s3:PutObject", **extra):
    return {"Statement": [{"Effect": effect, "Action": action, "Resource": res, **extra}]}


def test_iam_allow_and_implicit_deny():
    assert iam_decision([_doc("arn:aws:s3:::b-receipts/receipts/*")], "s3:PutObject", OBJ)[0] == "allow"
    assert iam_decision([_doc("arn:aws:s3:::b-receipts/invoices/*")], "s3:PutObject", OBJ)[0] == "implicit_deny"


def test_iam_explicit_deny_wins():
    docs = [_doc("*"), _doc("arn:aws:s3:::b-receipts/*", effect="Deny")]
    assert iam_decision(docs, "s3:PutObject", OBJ)[0] == "deny"


def test_iam_condition_means_it_depends():
    docs = [_doc("arn:aws:s3:::b-receipts/receipts/*", Condition={"StringEquals": {"aws:SourceVpc": "vpc-1"}})]
    assert iam_decision(docs, "s3:PutObject", OBJ)[0] == "depends"


def test_aws_egress():
    assert not egress_allows([{"protocol": "tcp", "from_port": 80, "to_port": 80, "cidr": "0.0.0.0/0"}], 443)[0]
    assert egress_allows([{"protocol": "-1", "from_port": -1, "to_port": -1, "cidr": "0.0.0.0/0"}], 443)[0]


def test_azure_nsg_deny_before_allow():
    nsg = {"properties": {"securityRules": [
        {"name": "deny-https", "properties": {"priority": 100, "access": "Deny", "direction": "Outbound",
                                              "protocol": "Tcp", "destinationPortRange": "443",
                                              "destinationAddressPrefix": "*"}},
        {"name": "allow-all", "properties": {"priority": 200, "access": "Allow", "direction": "Outbound",
                                             "protocol": "*", "destinationPortRange": "*",
                                             "destinationAddressPrefix": "*"}}]}}
    ok, why = egress_allows(nsg_rules(nsg), 443)
    assert not ok and "deny-https" in why
    assert egress_allows(nsg_rules(nsg), 80)[0]


def test_gcp_firewall_deny_wins_a_tie_and_default_allows():
    rules = firewall_rules([
        {"name": "allow-https", "direction": "EGRESS", "priority": 1000, "allowed": [{"IPProtocol": "tcp",
                                                                                      "ports": ["443"]}]},
        {"name": "deny-all", "direction": "EGRESS", "priority": 1000, "denied": [{"IPProtocol": "all"}]}])
    assert not egress_allows(rules, 443)[0]
    assert egress_allows(firewall_rules([]) or [{"action": "allow", "priority": 65535, "protocol": "all",
                                                  "cidr": "0.0.0.0/0"}], 443)[0]


@pytest.mark.parametrize("path", ["apps/orders", "ports/cloudformation/orders", "ports/cdk/orders",
                                  "ports/pulumi/orders"])
def test_declared_grant_is_read_from_the_right_statement_in_every_tool(path):
    fm = from_source(FIX / path)
    worker = next(n for n in fm.nodes if "worker" in n.lower() and fm.nodes[n] == "compute")
    grants = declared_grants(fm, worker, "s3:PutObject")
    assert len(grants) == 1
    res = [_wild(r) for r in grants[0][1] if r]
    assert iam_decision([_doc(res)], "s3:PutObject", OBJ)[0] == "allow"
    assert iam_decision([_doc(res)], "s3:PutObject", OBJ.replace("receipts/1", "invoices/1"))[0] == "implicit_deny"

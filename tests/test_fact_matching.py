"""A fact cctl read must be found however the model writes it."""

from __future__ import annotations

import json

from cloudctl.ai.graph_agent import _build_report_provenance, _fact_in

SG = json.dumps({"SecurityGroupRules": [{"GroupId": "sg-069b4eb336a37e7da", "IsEgress": True,
                                         "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80}]}).lower()


def test_word_joined_to_a_number_matches_its_parts_close_together():
    assert _fact_in("tcp-80", SG)
    assert not _fact_in("tcp-443", SG)
    assert not _fact_in("tcp/443", SG)


def test_key_value_matches_a_json_pair():
    env = json.dumps({"Environment": {"Variables": {"PER_RECORD_MS": "100"}}}).lower()
    assert _fact_in("per_record_ms=100", env)
    assert not _fact_in("per_record_ms=200", env)


def test_parts_far_apart_do_not_match():
    far = json.dumps({"IpProtocol": "tcp", "Description": "x" * 200, "FromPort": 80}).lower()
    assert not _fact_in("tcp-80", far)


def test_identifiers_are_never_split():
    assert _fact_in("sg-069b4eb336a37e7da", SG)
    assert not _fact_in("sg-069b4eb336a37e7db", SG)
    names = json.dumps({"serviceName": "cctl-ev-w02-oghe-worker"}).lower()
    assert not _fact_in("cctl-ev-w02-oghe-workers", names)


def test_provenance_traces_a_paraphrased_port_claim():
    report = {"root_cause": "x", "evidence": ["Only TCP-80 egress exists"]}
    prov, unsourced = _build_report_provenance(report, {"aws_read:describe_security_group_rules": json.loads(SG)})
    assert not unsourced and prov[0]["evidence_keys"] == ["aws_read:describe_security_group_rules"]


def test_engine_reads_claims_moved_out_of_the_evidence():
    from cloudctl.commands.debug_cmd import _spg_text
    d = {"root_cause": "Egress is wrong.", "evidence": ["a"], "unverified_claims": ["Only TCP-80 egress exists"]}
    assert "TCP-80" in _spg_text(d)


def test_new_number_alone_links_when_written_against_its_setting():
    from cloudctl.debug.spg.ledger import Delta, link_text
    d = Delta(address="aws_vpc_security_group_egress_rule.worker_https", setting="from_port",
              before=443, after=80, introduced_by="commit")
    score = lambda t: link_text(t, [d])[0][1]
    assert score("Only TCP-80 egress exists on the worker group.") >= 2.0
    assert score("Port 80 is the only one open.") >= 2.0
    # a bare number next to an unrelated word says nothing about the setting
    assert score("The queue held 80 messages.") < 2.0
    assert score("Only TCP-80 egress exists, which is harmless.") < 2.0

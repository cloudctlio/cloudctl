"""The combined investigation (cloudctl/debug/combined), offline.

These check behaviour, not accuracy: the catalog faults and the 10 held-out
cases were read by the same author who wrote the need rules, and drift is
synthetic. A real accuracy number needs recorded live runs."""
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from cloudctl.debug.combined import investigate, to_result
from cloudctl.debug.combined.symptom import IAC_CHANGE_HINT, OUT_OF_BAND_HINT, parse
from cloudctl.debug.spg.model import OUT_OF_BAND, Delta
from cloudctl.debug.trace import flowmap

EVAL = Path(__file__).parents[1] / "e2e" / "evalset"
HAVE_CATALOG = (EVAL / "catalog").is_dir()
if HAVE_CATALOG:
    sys.path.insert(0, str(EVAL))
    import catalog
    import combined_bench as bench
    import combined_heldout as heldout

needs_catalog = pytest.mark.skipif(not HAVE_CATALOG, reason="evalset catalog not checked out")
_FAULTS = catalog.load() if HAVE_CATALOG else []
_PEERS: dict = {}
for _f in _FAULTS:
    _PEERS.setdefault(_f.app, []).append(_f.data)


# ---- symptom parsing ----------------------------------------------------------------
def test_symptom_reads_route_and_hints():
    s = parse("After the deploy, POST /orders returns 500 for every request.")
    assert (s.method, s.path) == ("POST", "/orders")
    assert s.hint == IAC_CHANGE_HINT
    assert parse("Nobody deployed anything, but uploads fail").hint == OUT_OF_BAND_HINT
    assert not parse("jobs pile up").hint


# ---- the catalog, own IaC tool --------------------------------------------------------
@needs_catalog
@pytest.mark.parametrize("fault", _FAULTS, ids=[f.id for f in _FAULTS] or None)
def test_catalog_fault(tmp_path, fault):
    r = bench.run_one(fault, fault.raw, _PEERS[fault.app], tmp_path, noise=True)
    assert r["verdict"] == "PASS", (r["classes"], r["causes"], r["root_cause"][:300])
    if r["patch"] is not None:
        assert r["patch"]["applies"], r["patch"]


# ---- held-out cases ---------------------------------------------------------------------
@needs_catalog
@pytest.mark.parametrize("case", heldout.CASES if HAVE_CATALOG else [],
                         ids=[c["id"] for c in heldout.CASES] if HAVE_CATALOG else None)
def test_heldout_case(tmp_path, case):
    r = heldout.run_case(case, tmp_path)
    assert r["ok"], r["why"]


# ---- the fix rule -----------------------------------------------------------------------
@needs_catalog
def test_hand_change_with_right_iac_gets_no_iac_edit(tmp_path):
    """Drift with the IaC already right: re-apply the IaC, never edit it."""
    app = catalog.copy_app("orders", tmp_path / "app", "terraform")
    drift = [Delta("aws_lambda_function.worker", "timeout", 10, 1, OUT_OF_BAND, source="live drift (test)")]
    v = investigate(app, "Nobody changed anything, but orders stopped being processed an hour ago.",
                    baseline=app, drift=drift)
    assert v.causes and v.causes[0].fix.direction == "reapply_iac"
    assert not v.patch
    res = to_result(v, flowmap.from_source(app).rtypes)
    assert res["iac_fix"]["status"] == "reapply"
    assert any("make no IaC edit" in s for s in res["remediation_steps"])


@needs_catalog
def test_nothing_changed_blames_nothing(tmp_path):
    app = catalog.copy_app("worker", tmp_path / "app", "pulumi")
    v = investigate(app, "Jobs are slow today.", baseline=app, drift=[])
    assert v.status in ("no_changes", "no_cause")
    assert not v.causes and not v.patch


@needs_catalog
def test_harmless_change_alone_is_not_blamed(tmp_path):
    base = catalog.copy_app("orders", tmp_path / "base", "terraform")
    app = catalog.copy_app("orders", tmp_path / "app", "terraform")
    tf = next(p for p in app.glob("*.tf") if "memory_size" in p.read_text(encoding="utf-8"))
    t = tf.read_text(encoding="utf-8")
    import re
    tf.write_text(re.sub(r"memory_size\s*=\s*(\d+)", lambda m: f"memory_size = {int(m.group(1)) * 2}", t, count=1),
                  encoding="utf-8")
    v = investigate(app, "Since the deploy, POST /orders returns 500.", baseline=base, drift=[])
    assert not v.causes, [c.address for c in v.causes]


# ---- the CLI path: git history as the baseline, no cloud reads ----------------------------
class _Console:
    def __init__(self):
        self.lines = []

    def print(self, *a, **_k):
        self.lines.append(" ".join(str(x) for x in a))


@needs_catalog
def test_cli_uses_the_previous_commit_as_baseline(tmp_path):
    if not shutil.which("git"):
        pytest.skip("git not installed")
    from cloudctl.debug.combined.cli import run_from_cli
    app = catalog.copy_app("orders", tmp_path / "app", "terraform")
    git = ["git", "-c", "user.email=t@example.com", "-c", "user.name=t"]
    subprocess.run(["git", "init", "-q"], cwd=app, check=True)
    subprocess.run([*git, "add", "-A"], cwd=app, check=True)
    subprocess.run([*git, "commit", "-qm", "healthy"], cwd=app, check=True)
    p = app / "messaging.tf"
    p.write_text(p.read_text(encoding="utf-8").replace("visibility_timeout_seconds = 30",
                                                       "visibility_timeout_seconds = 5"), encoding="utf-8")
    subprocess.run([*git, "commit", "-qam", "shorter visibility"], cwd=app, check=True)
    con = _Console()
    res = run_from_cli("Since this morning's deploy, orders are processed twice.", None, None, str(app),
                       None, None, con, live=False)
    assert "aws_sqs_queue.orders" in res["root_cause"]
    assert res["iac_fix"]["status"] == "proposed" and "visibility_timeout_seconds" in res["iac_fix"]["diff"]
    assert any("HEAD~1" in n for n in res.get("notes", []))
    assert res["_usage"]["model_calls"] == 0


# ---- saved live runs: telemetry is optional and only confirms --------------------------
_REPLAYS = Path(__file__).parent / "fixtures" / "trace"
_REPLAY_EXPECT = {"o01": "aws_iam_role_policy.worker", "p03": "aws_lambda_function.enrich",
                  "w02": "aws_vpc_security_group_egress_rule.worker_https"}


@pytest.mark.parametrize("name", sorted(_REPLAY_EXPECT))
def test_replay_same_cause_with_and_without_telemetry(tmp_path, name):
    import json

    from cloudctl.debug.trace.source import RecordedSource
    data = json.loads((_REPLAYS / f"replay_{name}.json").read_text(encoding="utf-8"))
    f = data["fault"]
    base, app = tmp_path / "base", tmp_path / "app"
    shutil.copytree(_REPLAYS / "apps" / f["app"], base)
    shutil.copytree(_REPLAYS / "apps" / f["app"], app)
    p = app / f["edit"]["file"]
    p.write_text(p.read_text(encoding="utf-8").replace(f["edit"]["before"], f["edit"]["after"]), encoding="utf-8")
    src, fm = RecordedSource(data), flowmap.from_source(app)
    obs = {}
    for n in dict.fromkeys(fm.hops() + list(data.get("observations", {}).keys())):
        try:
            obs[n] = src.observe(n)
        except Exception:  # noqa: BLE001
            continue
    plain = investigate(app, "", baseline=base, drift=[])
    seen = investigate(app, "", baseline=base, drift=[], observations=obs)
    for v in (plain, seen):
        assert v.causes and v.causes[0].address == _REPLAY_EXPECT[name]
        assert v.patch
    assert seen.confidence == "HIGH"
    assert any("telemetry backs it" in n for n in seen.notes) or plain.confidence == "HIGH"


def test_drift_keys_map_to_flow_map_names_for_every_tool():
    from cloudctl.debug.combined.cli import to_address
    nodes = {"aws_lambda_function.worker", "WorkerFunction", "worker-https-egress"}
    items = [{"resource_key": "k1", "resource_type": "aws_lambda_function", "resource_name": "worker"}]
    assert to_address("k1", items, nodes) == "aws_lambda_function.worker"
    assert to_address("cctl-ev-o04-stack/WorkerFunction", [], nodes) == "WorkerFunction"
    assert to_address("urn:pulumi:dev::worker::aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule::"
                      "worker-https-egress", [], nodes) == "worker-https-egress"
    assert to_address("unknown/Thing", [], nodes) == "unknown/Thing"

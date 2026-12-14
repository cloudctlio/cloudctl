"""evalset rescore-combined: offline, no AWS credentials, scored like the live runs."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1] / "e2e" / "evalset"
sys.path.insert(0, str(HERE))


@pytest.fixture()
def ev(tmp_path, monkeypatch):
    monkeypatch.setenv("EVALSET_RUNS", str(tmp_path / "runs"))
    monkeypatch.setenv("AWS_PROFILE", "real-profile")
    monkeypatch.setenv("CLOUDCTL_DIFF_FIRST_RECORD", "x.json")
    import importlib
    import evalset  # noqa: PLC0415
    evalset = importlib.reload(evalset)
    return evalset


def _saved_run(ev, fid: str, drift_record: bool = False) -> Path:
    import catalog
    f = next(x for x in catalog.load() if x.id == fid)
    d = ev.fdir(fid)
    d.mkdir(parents=True, exist_ok=True)
    catalog.copy_app(f.app, d / "snapshot", f.iac)
    catalog.apply_edits(d / "snapshot", catalog.final_edits(f))
    ev.write_json(d / "live.meta.json", {"wall_seconds": 100})
    ev.write_json(d / "done.json", {"verdict": "PASS"})
    ev.write_json(d / "trace.done.json", {"verdict": "FAIL"})
    if drift_record:
        ev.write_json(d / "diff-first.json", {"resources": {}})
    return d


def _fake_cctl(seen: list):
    """Run the combined engine in-process, honouring the env the command built."""
    def run(cmd, env, logp, timeout_s):
        seen.append(env)
        from cloudctl.debug.combined.cli import run_from_cli

        class C:
            def print(self, *a, **k):
                pass
        argv = cmd[cmd.index("--engine"):]
        iac = argv[argv.index("--iac-root") + 1]
        base = argv[argv.index("--baseline") + 1]
        out = argv[argv.index("--json-out") + 1]
        old = dict(os.environ)
        os.environ.clear()
        os.environ.update(env)
        try:
            run_from_cli(cmd[-1], None, "us-east-1", iac, base, out, C(),
                         live=env.get("CLOUDCTL_DIFF_FIRST") != "0")
        finally:
            os.environ.clear()
            os.environ.update(old)
        return {"exit_code": 0, "wall_seconds": 1.0}
    return run


@pytest.mark.parametrize("fid", ["o01", "p03", "w02"])
def test_rescore_iac_fault_offline(ev, monkeypatch, fid):
    seen: list = []
    monkeypatch.setattr(ev, "run_cctl", _fake_cctl(seen))
    d = _saved_run(ev, fid)
    import catalog
    f = next(x for x in catalog.load() if x.id == fid)
    row = ev.rescore_combined_one(f, argparse.Namespace(cctl_timeout=60))
    env = seen[0]
    assert env["AWS_ACCESS_KEY_ID"] == "offline-rescore" and "AWS_PROFILE" not in env
    assert not any(k.startswith("CLOUDCTL_DIFF_FIRST_RECORD") for k in env)
    assert env["CLOUDCTL_DIFF_FIRST"] == "0" and "no saved live-config record" in row["note"]
    assert row["agent"] == "PASS" and row["trace"] == "FAIL"
    assert row["rescore"] == "PASS", row
    assert json.loads((d / "combined-rescore.done.json").read_text())["verdict"] == "PASS"


def test_rescore_uses_drift_record_when_saved(ev, monkeypatch):
    seen: list = []
    monkeypatch.setattr(ev, "run_cctl", lambda cmd, env, logp, t: seen.append(env) or {"exit_code": 1})
    _saved_run(ev, "w05", drift_record=True)
    import catalog
    f = next(x for x in catalog.load() if x.id == "w05")
    row = ev.rescore_combined_one(f, argparse.Namespace(cctl_timeout=60))
    assert seen[0]["CLOUDCTL_DIFF_FIRST_REPLAY"].endswith("diff-first.json")
    assert "CLOUDCTL_DIFF_FIRST" not in seen[0]
    assert row["rescore"] == "error"


def test_rescore_skips_invalid_and_missing_snapshot(ev):
    import catalog
    f = next(x for x in catalog.load() if x.id == "o04")
    d = ev.fdir("o04")
    d.mkdir(parents=True)
    ev.write_json(d / "live.meta.json", {"baseline_healthy": False})
    row = ev.rescore_combined_one(f, argparse.Namespace(cctl_timeout=60))
    assert row["rescore"] == "skipped"

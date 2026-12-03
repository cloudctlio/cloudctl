"""Model-swap harness: estimate and wiring, offline. Nothing here calls a model."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "e2e" / "evalset"))
import modelswap  # noqa: E402


def test_slug_and_env():
    assert modelswap.slug("us.anthropic.claude-sonnet-4-6") == "us-anthropic-claude-sonnet-4-6"
    env = modelswap.model_env("m1")
    assert env == {"CLOUDCTL_MODEL": "m1", "CLOUDCTL_CRITIC_MODEL": "m1"}
    assert modelswap.model_env("m1", swap_log=True)["CLOUDCTL_LOG_MODEL"] == "m1"


def test_needs_a_price_for_every_model(tmp_path):
    with pytest.raises(SystemExit):
        modelswap.estimate(tmp_path, ["o01"], ["a", "b"], 1, modelswap.parse_prices(["a=3,15"]),
                           modelswap.parse_tokens("1000,100"))


def test_estimate_uses_recorded_usage(tmp_path):
    for fid, tin in (("o01", 200_000), ("o02", 400_000)):
        (tmp_path / fid).mkdir()
        (tmp_path / fid / "live.json").write_text(json.dumps(
            {"_usage": {"input_tokens": tin, "output_tokens": 10_000, "cache_read_tokens": 0, "cache_write_tokens": 0}}))
    e = modelswap.estimate(tmp_path, ["o01", "o02"], ["a", "b"], 2,
                           modelswap.parse_prices(["a=3,15", "b=1,5"]))
    assert e["tokens_from"] == "2 recorded runs" and e["jobs_per_model"] == 4
    a = e["rows"][0]
    # mean 300k in, 10k out at $3/$15: 0.9 + 0.15 per run, 4 runs
    assert a["per_run_usd"] == pytest.approx(1.05) and a["total_low_usd"] == pytest.approx(4.2)
    assert a["total_high_usd"] > a["total_low_usd"]
    assert "no recorded usage" not in modelswap.estimate_md(e)


def test_estimate_without_recordings_needs_assumption(tmp_path):
    with pytest.raises(SystemExit):
        modelswap.estimate(tmp_path, ["o01"], ["a"], 1, modelswap.parse_prices(["a=3,15"]))

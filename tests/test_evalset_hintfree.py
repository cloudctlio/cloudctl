"""The evalset's hint-free checks (e2e/evalset/hintfree.py and how evalset.py uses it).

No AWS, no Terraform, no model: these run in CI on every PR.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

EVALSET = Path(__file__).resolve().parents[1] / "e2e" / "evalset"
sys.path.insert(0, str(EVALSET))

import catalog
import hintfree

FAULTS = catalog.load()
BY_ID = {f.id: f for f in FAULTS}

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


class TestSymptomWording:
    @pytest.mark.parametrize("text", [
        "Errors started right after the deploy.",
        "Nothing was deployed but the queue backs up.",
        "Someone changed a setting in the console.",
        "After the cost-saving cleanup, jobs are slow.",
    ])
    def test_change_words_are_flagged(self, text):
        assert hintfree.symptom_problems({"symptom": text})

    def test_naming_the_changed_part_is_flagged(self):
        data = {"symptom": "The UploadsRule seems off; files get no result row.",
                "ground_truth": {"faults": [{"localize_any": ["UploadsRule", "cctl-ev-p04"]}]}}
        probs = hintfree.symptom_problems(data)
        assert any("UploadsRule" in p for p in probs)

    def test_fault_id_patterns_are_not_checked(self):
        data = {"symptom": "Files get no result row.",
                "ground_truth": {"faults": [{"localize_any": ["cctl-ev-.*"]}]}}
        assert hintfree.symptom_problems(data) == []

    def test_a_port_answer_key_counts_too(self):
        data = {"symptom": "The api_handler times out.",
                "ports": {"cdk": {"ground_truth": {"x": {"localize_any": ["api_handler"]}}}}}
        assert hintfree.symptom_problems(data)

    def test_what_users_see_passes(self):
        assert hintfree.symptom_problems({"symptom": "About 1 in 5 checkouts fail with a 502 for 10 minutes."}) == []

    @pytest.mark.parametrize("fid", sorted(BY_ID))
    def test_every_catalog_symptom_is_neutral(self, fid):
        f = BY_ID[fid]
        assert hintfree.symptom_problems(f.raw or f.data) == [], f.symptom

    def test_old_wording_is_kept_but_not_used(self):
        f = BY_ID["p04"]
        assert f.data.get("symptom_v1") and f.symptom != f.data["symptom_v1"]

    def test_catalog_check_rejects_a_telling_symptom(self):
        f = BY_ID["o06"]
        bad = json.loads(json.dumps(f.raw or f.data))
        bad["symptom"] = "Since the deploy, " + bad["symptom"]
        errs = catalog.check_fault(catalog.Fault(f.app, {**f.data, "symptom": bad["symptom"]}, bad))
        assert any(e.startswith("symptom ") for e in errs)
        assert not any(e.startswith("symptom ") for e in catalog.check_fault(f))


class TestSeenFaults:
    def test_all_thirty_current_faults_were_seen(self):
        assert set(BY_ID) <= hintfree.SEEN_WHEN_RULES_WRITTEN
        assert len(hintfree.SEEN_WHEN_RULES_WRITTEN) == 30


@needs_git
class TestGitHistory:
    def _repo(self, tmp_path) -> hintfree.GitHistory:
        (tmp_path / "main.tf").write_text('resource "aws_sqs_queue" "q" {\n  visibility_timeout_seconds = 30\n}\n')
        g = hintfree.GitHistory(tmp_path)
        g.init()
        g.commit("Initial version")
        g.commit("Release")
        return g

    def test_commits_and_ignores_build_output(self, tmp_path):
        g = self._repo(tmp_path)
        (tmp_path / ".terraform").mkdir()
        (tmp_path / ".terraform" / "x").write_text("x")
        (tmp_path / "terraform.tfstate").write_text("{}")
        g.commit("Update infrastructure")
        assert [ln.split(" ", 1)[1] for ln in g.log()] == ["Update infrastructure", "Release", "Initial version"]
        files = subprocess.run(["git", "-C", str(tmp_path), "ls-files"], check=False, capture_output=True, text=True).stdout
        assert "main.tf" in files and "tfstate" not in files and ".terraform" not in files

    def test_messages_say_nothing_about_the_fault(self, tmp_path):
        g = self._repo(tmp_path)
        assert all("cctl-ev" not in ln and "fault" not in ln.lower() for ln in g.log())

    def test_combined_engine_finds_the_previous_version_itself(self, tmp_path):
        from cloudctl.debug.combined.cli import default_baseline
        g = self._repo(tmp_path)
        (tmp_path / "main.tf").write_text('resource "aws_sqs_queue" "q" {\n  visibility_timeout_seconds = 5\n}\n')
        g.commit("Update infrastructure")
        assert default_baseline(str(tmp_path))[0] == "HEAD~1"

    def test_the_source_diff_sees_the_last_commit(self, tmp_path):
        from cloudctl.debug.spg.source_diff import diff_sources
        g = self._repo(tmp_path)
        (tmp_path / "main.tf").write_text('resource "aws_sqs_queue" "q" {\n  visibility_timeout_seconds = 5\n}\n')
        g.commit("Update infrastructure")
        deltas, _notes, _files = diff_sources(tmp_path, "HEAD~1")
        assert any(d.setting.endswith("visibility_timeout_seconds") and str(d.after) == "5" for d in deltas)


@needs_git
class TestEngineFreeze:
    def test_unchanged_and_changed_code(self, tmp_path, monkeypatch):
        (tmp_path / "cloudctl").mkdir()
        (tmp_path / "cloudctl" / "a.py").write_text("x = 1\n")
        g = hintfree.GitHistory(tmp_path)
        g.init()
        frozen = g.commit("frozen")
        monkeypatch.setattr(hintfree, "FROZEN_ENGINE_COMMIT", frozen)
        assert hintfree.engine_freeze(tmp_path)["changed"] == []
        (tmp_path / "cloudctl" / "a.py").write_text("x = 2\n")
        assert hintfree.engine_freeze(tmp_path)["changed"] == ["cloudctl/a.py"]

    def test_not_a_checkout(self, tmp_path):
        assert "error" in hintfree.engine_freeze(tmp_path / "nowhere")


class TestHarness:
    def test_engine_env_plain_history_uses_git(self, tmp_path):
        import evalset
        env = evalset.engine_env(BY_ID["o06"], tmp_path, SimpleNamespace(engine="spg", history="plain"))
        assert env["CLOUDCTL_SPG_BASELINE"] == "HEAD~1"
        assert not (tmp_path / "baseline").exists()

    def test_engine_env_copy_history_is_the_old_copy(self, tmp_path):
        import evalset
        env = evalset.engine_env(BY_ID["o06"], tmp_path, SimpleNamespace(engine="spg"), "copy")
        assert Path(env["CLOUDCTL_SPG_BASELINE"]) == (tmp_path / "baseline").resolve()

    def test_combined_cmd_without_baseline(self, tmp_path):
        import evalset
        cmd = evalset.combined_cmd("s", tmp_path, None, tmp_path / "o.json")
        assert "--baseline" not in cmd
        cmd = evalset.combined_cmd("s", tmp_path, tmp_path / "b", tmp_path / "o.json")
        assert cmd[cmd.index("--baseline") + 1] == str(tmp_path / "b")

    def test_a_seen_fault_is_never_hint_free(self, monkeypatch):
        import evalset
        monkeypatch.setattr(hintfree, "engine_freeze", lambda _r: {"frozen_at": "x", "head": "x", "changed": []})
        rec = evalset.harness_record(BY_ID["o06"], "plain")
        assert rec["hint_free"] is False and rec["seen_when_rules_written"]

    def test_a_new_fault_with_plain_history_is_hint_free(self, monkeypatch):
        import evalset
        monkeypatch.setattr(hintfree, "engine_freeze", lambda _r: {"frozen_at": "x", "head": "x", "changed": []})
        f = BY_ID["o06"]
        new = SimpleNamespace(id="n01", symptom=f.symptom, data=f.data, raw=f.raw)
        assert evalset.harness_record(new, "plain")["hint_free"] is True
        rec = evalset.harness_record(new, "copy")
        assert rec["hint_free"] is False and rec["why_not"]

    def test_changed_engine_code_is_not_hint_free(self, monkeypatch):
        import evalset
        monkeypatch.setattr(hintfree, "engine_freeze",
                            lambda _r: {"frozen_at": "x", "head": "y", "changed": ["cloudctl/a.py"]})
        f = BY_ID["o06"]
        new = SimpleNamespace(id="n01", symptom=f.symptom, data=f.data, raw=f.raw)
        assert evalset.harness_record(new, "plain")["hint_free"] is False

    def test_engines_table_counts_hint_free_runs_apart(self, tmp_path):
        import evalset
        runs = tmp_path / "runs"
        for fid, hf in (("o06", True), ("o07", False)):
            d = runs / fid
            d.mkdir(parents=True)
            (d / "live.meta.json").write_text(json.dumps({"baseline_healthy": True, "symptom_seen": True,
                                                          "harness": {"hint_free": hf}}))
            (d / "combined.json").write_text(json.dumps({"root_cause": "x", "confidence": "LOW"}))
        md, data = evalset.engines_table(runs, [BY_ID["o06"], BY_ID["o07"]])
        assert data["tally"]["outage (hint-free)"]["combined"]["n"] == 1
        assert data["tally"]["outage"]["combined"]["n"] == 2
        assert "Hint-free runs: 1 of 2" in md


class TestBench:
    def test_bench_does_not_read_the_answer_key(self):
        src = (EVALSET / "combined_bench.py").read_text(encoding="utf-8")
        start = src.index("def _to_tool")
        body = src[start:src.index("\ndef ", start + 1)]
        assert "ground_truth" not in body and ".gt" not in body and "ports" not in body
        assert "NOT AN ACCURACY NUMBER" in src

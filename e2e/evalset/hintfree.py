"""What keeps a recorded run hint-free, in one place (harness only; cctl never imports it).

Three hints were found in the harness on Dec 15, 2026:

1. The engines were handed an untouched copy of the app as the IaC's previous
   version, so the only changes they saw were the planted ones. Now the test IaC
   is a git repo with a commit for each deploy, and the engines find the previous
   version themselves, the way they do for a user (HEAD~1).
2. Symptoms said "since the deploy" or "nobody deployed", and some named the part
   that changed. `symptom_problems` flags both; the catalog symptoms were reworded
   (the old wording is kept as symptom_v1, never sent to an engine).
3. The combined engine's rules were written with the test faults in view. That
   can't be undone for these 30 faults; it is fixed by freezing the engine and
   testing it on faults written without seeing it. `engine_freeze` records whether
   cctl's code still matches the frozen commit.
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

# cctl's code as it was when the combined engine was frozen (Dec 15, 2026).
FROZEN_ENGINE_COMMIT = "627b595"
FROZEN_PATHS = ("cloudctl",)

HISTORY_MODES = ("plain", "busy", "copy")

# Every fault in the catalog when the combined engine's rules were written (Dec 10-15, 2026),
# batch 4's included. A run of the combined engine on one of these is never hint-free: the rules
# were shaped with it in view. New faults must use other ids.
SEEN_WHEN_RULES_WRITTEN = frozenset(
    [f"o{i:02d}" for i in range(11)] + [f"p{i:02d}" for i in range(10)] + [f"w{i:02d}" for i in range(9)])

# Kept out of the test IaC's git history: build output and state, as a real repo's .gitignore would.
GITIGNORE = """.terraform/
*.tfstate
*.tfstate.*
.build/
cdk.out/
.pulumi/
.pulumi-state.lock
node_modules/
.venv/
__pycache__/
*.bak
"""

_GIT_ID = ["-c", "user.name=evalset", "-c", "user.email=evalset@example.invalid",
           "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"]


class GitHistory:
    """The test IaC as a git repo, committed the way a team would: one commit per deploy,
    with plain messages that say nothing about the fault."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.commits: list[str] = []

    def _git(self, *args: str) -> subprocess.CompletedProcess:
        env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}
        env.pop("GIT_DIR", None)
        env.pop("GIT_WORK_TREE", None)
        return subprocess.run(["git", *_GIT_ID, "-C", str(self.root), *args], check=False, capture_output=True, text=True,
                              env=env, timeout=60)

    def init(self) -> None:
        (self.root / ".gitignore").write_text(GITIGNORE, encoding="utf-8")
        r = self._git("init", "-q")
        if r.returncode != 0:
            raise RuntimeError(f"git init failed: {r.stderr.strip()[:300]}")

    def commit(self, message: str) -> str:
        self._git("add", "-A")
        r = self._git("commit", "-q", "--allow-empty", "-m", message)
        if r.returncode != 0:
            raise RuntimeError(f"git commit failed: {r.stderr.strip()[:300]}")
        head = self._git("rev-parse", "--short", "HEAD").stdout.strip()
        self.commits.append(head)
        return head

    def log(self) -> list[str]:
        return [ln for ln in self._git("log", "--format=%h %s").stdout.splitlines() if ln.strip()]


def git_available() -> bool:
    try:
        return subprocess.run(["git", "--version"], check=False, capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


# A note added after the last deploy in "busy" history: changes nothing that deploys.
BUSY_NOTE = ("# Operations notes\n\nOn-call: check the dashboards first, then the most recent changes.\n")


def engine_freeze(repo: Path) -> dict:
    """Does cctl's code (the package the engines run from) still match the frozen commit?
    Uncommitted edits count. {'frozen_at', 'head', 'changed': [...]} or {'error': ...}."""
    try:
        head = subprocess.run(["git", "-C", str(repo), "rev-parse", "--short", "HEAD"], check=False, capture_output=True,
                              text=True, timeout=20)
        if head.returncode != 0:
            return {"frozen_at": FROZEN_ENGINE_COMMIT, "error": "cctl's source is not a git checkout"}
        diff = subprocess.run(["git", "-C", str(repo), "diff", "--name-only", FROZEN_ENGINE_COMMIT, "--",
                               *FROZEN_PATHS], check=False, capture_output=True, text=True, timeout=60)
        if diff.returncode != 0:
            return {"frozen_at": FROZEN_ENGINE_COMMIT, "head": head.stdout.strip(),
                    "error": f"can't compare with {FROZEN_ENGINE_COMMIT}: {diff.stderr.strip()[:200]}"}
        changed = [ln for ln in diff.stdout.splitlines() if ln.strip()]
        return {"frozen_at": FROZEN_ENGINE_COMMIT, "head": head.stdout.strip(), "changed": changed}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"frozen_at": FROZEN_ENGINE_COMMIT, "error": f"{type(exc).__name__}: {exc}"[:200]}


# Words that tell the engine whether a deploy or a hand change came first, or point at what changed.
_CHANGE_WORDS = re.compile(
    r"\b(deploy\w*|releas\w*|rollout|roll-out|rolled out|redeploy\w*|merged?|applied|terraform apply|"
    r"chang\w*|tun(ed|ing)|clean-?up|cleanup|switch\w*|turned (on|off)|updat\w*|upgrad\w*|migrat\w*|"
    r"edit\w*|modif\w*|touch\w*|by hand|manual\w*|in the console|cost-saving)\b",
    re.IGNORECASE)


def symptom_problems(data: dict) -> list[str]:
    """Why a fault's symptom isn't neutral: it says what kind of change came first, or it names
    a part of the app that the answer key gives as the changed part. Checked against every
    port's answer key too. The answer key is read here only to check the wording; no engine
    ever sees it."""
    text = data.get("symptom") or ""
    out = []
    for m in _CHANGE_WORDS.finditer(text):
        out.append(f"says {m.group(0)!r}: it tells the engine about a change instead of what users see")
    pats: list[str] = []
    gt = data.get("ground_truth") or {}
    for g in gt.get("faults") or []:
        pats += [p for p in g.get("localize_any") or [] if not p.startswith("cctl-ev-")]
    for port in (data.get("ports") or {}).values():
        for g in ((port or {}).get("ground_truth") or {}).values():
            if isinstance(g, dict):
                pats += [p for p in g.get("localize_any") or [] if not p.startswith("cctl-ev-")]
    for p in dict.fromkeys(pats):
        try:
            m = re.search(p, text, re.IGNORECASE)
        except re.error:
            continue
        if m:
            out.append(f"names {m.group(0)!r}, which the answer key gives as the changed part")
    return list(dict.fromkeys(out))

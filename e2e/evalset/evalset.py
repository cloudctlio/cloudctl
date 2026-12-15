#!/usr/bin/env python3
"""cctl evaluation set: record each fault once against real AWS, replay it many times offline.

Three small apps with different shapes (apps/), about 30 faults across kinds of
failure (catalog/*.json). One app, pipeline, is HELD OUT: never look at its
results while changing cctl; check it only to see whether a change generalizes.

Every app is written in four IaC tools: Terraform (apps/), and CloudFormation, AWS CDK
(Python) and Pulumi (Python) under ports/. Each fault runs on one tool (its "iac" in the
catalog; `list` shows it), so cctl has to find and fix the fault in every kind of IaC.
--iac TOOL runs the selected faults on one tool instead (those that have that port).

  python evalset.py list                         the faults, by app, split and kind
  python evalset.py validate                     offline: every fault's edits apply, revert and pass the tool's check
                                                 (terraform validate/fmt, cfn-lint, CDK synth + cfn-lint, Pulumi mocks)
  python evalset.py emulate [ids|--app A]        offline: deploy, inject, check and tear down each fault in a local AWS emulator (harness check, not cctl)
  python evalset.py preflight                    tools, AWS identity, Lambda concurrency headroom (needs AWS)
  python evalset.py record [ids|--app A|--split S]   live: fresh stack per fault -> inject -> cctl -> sweep -> destroy
  python evalset.py replay [ids] --runs 3        offline: rerun cctl on each recording 3 times (model calls only)
  python evalset.py score [--split S]            accuracy with ranges, per app split and kind, and why runs missed
  python evalset.py engines [IDS]                each engine's saved answers scored again, by set (outage,
                                                 drift only, control, unknown); offline
  python evalset.py teardown                     destroy anything a stopped recording left, then list leftovers by tag
  python evalset.py status                       what is recorded, replayed, or left deployed

Isolation: every fault gets its own stack (resource names cctl-ev-<fault>-<random>),
a healthy baseline before the fault, and is destroyed afterwards, so one fault's
errors can't show up in the next one's logs. Two faults (o08, p09) leave an earlier,
already-fixed incident in the logs on purpose.

Record writes, per fault, runs/<id>/: live.json (cctl result), live.log, live.meta.json,
record.jsonl (every tool read cctl made), sweep.jsonl (reads of every resource),
diff-first.json, snapshot/ (the injected IaC + its state) and done.json.
Replays only need those files and a model key: no AWS deploy, any machine.

Hint-free runs (Dec 15, 2026): the test IaC is a git repo with one commit per deploy, and the
engines find the IaC's previous version themselves (HEAD~1), as they would for a user; no copy of
the untouched app is handed to them (--history copy brings the old way back, and is marked as a
hint). Symptoms say what users see, never whether a deploy or a hand change came first
(`validate` checks this). The combined engine is frozen at hintfree.FROZEN_ENGINE_COMMIT; a run
on changed cctl code, on a fault the engine's rules were written with in view, or with --history
copy is recorded as not hint-free, and `engines` keeps those apart.

Nothing here pushes to a remote or calls GitHub (the test IaC's own git repo stays in runs/).
cctl runs read-only (no --resolve).
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import shutil
import string
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import catalog  # noqa: E402
import score as scorer  # noqa: E402
import emulator  # noqa: E402
import modelswap  # noqa: E402
import hintfree  # noqa: E402
from drivers import get_driver  # noqa: E402
from drivers.base import cleanup_out_of_band  # noqa: E402
from leakguard import LeakGuard  # noqa: E402
from iac import backends  # noqa: E402

REGION = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1"
PROJECT_TAG = "cctl-evalset"
RUNS = Path(os.environ.get("EVALSET_RUNS") or HERE / "runs")
REPO = HERE.parent.parent   # cctl's source: the engines must match hintfree.FROZEN_ENGINE_COMMIT here


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ── terraform ─────────────────────────────────────────────────────────────────

def tf_bin() -> str:
    tf = os.environ.get("TERRAFORM_BIN") or shutil.which("terraform")
    if not tf:
        sys.exit("terraform not found: put Terraform >= 1.6 on PATH or set TERRAFORM_BIN")
    return tf


def tf_env() -> dict:
    cache = RUNS / ".plugin-cache"
    cache.mkdir(parents=True, exist_ok=True)
    return {**os.environ, "AWS_REGION": REGION, "CHECKPOINT_DISABLE": "1",
            "TF_PLUGIN_CACHE_DIR": os.environ.get("TF_PLUGIN_CACHE_DIR") or str(cache.resolve()),
            "TF_IN_AUTOMATION": "1"}


def tf(root: Path, *args: str, capture: bool = False, logf: Path | None = None) -> str:
    cmd = [tf_bin(), f"-chdir={root}", *args]
    if capture:
        r = subprocess.run(cmd, capture_output=True, text=True, env=tf_env())
        if r.returncode:
            raise RuntimeError(f"terraform {args[0]} failed:\n{(r.stderr or r.stdout)[-2000:]}")
        return r.stdout
    with open(logf or os.devnull, "a", encoding="utf-8") as fh:
        r = subprocess.run(cmd, stdout=fh, stderr=subprocess.STDOUT, env=tf_env())
    if r.returncode:
        raise RuntimeError(f"terraform {args[0]} failed (exit {r.returncode}); see {logf}")
    return ""


def tf_vars(prefix: str) -> list[str]:
    return [f"-var=region={REGION}", f"-var=prefix={prefix}"]


def tf_outputs(root: Path) -> dict:
    raw = json.loads(tf(root, "output", "-json", capture=True) or "{}")
    return {k: v["value"] for k, v in raw.items()}


class TerraformBackend:
    """The same calls as iac.backends' CloudFormation, CDK and Pulumi backends."""
    tool = "terraform"

    def __init__(self, root: Path, app: str, prefix: str, region: str, logf: Path | None = None) -> None:
        self.root, self.app, self.prefix, self.logf = Path(root), app, prefix, logf
        self._inited = False

    def deploy(self) -> None:
        if not self._inited:
            tf(self.root, "init", "-input=false", "-no-color", logf=self.logf)
            self._inited = True
        tf(self.root, "apply", "-auto-approve", "-input=false", "-no-color", *tf_vars(self.prefix), logf=self.logf)

    def outputs(self) -> dict:
        return tf_outputs(self.root)

    def destroy(self) -> None:
        tf(self.root, "init", "-input=false", "-no-color", logf=self.logf)
        tf(self.root, "destroy", "-auto-approve", "-input=false", "-no-color", *tf_vars(self.prefix), logf=self.logf)

    def left(self) -> list[str]:
        return tf(self.root, "state", "list", capture=True).split()

    def state_view(self) -> dict | None:
        sf = self.root / "terraform.tfstate"
        return json.loads(sf.read_text(encoding="utf-8")) if sf.exists() else None

    def check(self) -> list[str]:
        return catalog.terraform_check(self.root, tf_bin(), tf_env())

    def cctl_env(self) -> dict:
        return {}


def backend(tool: str, root: Path, app: str, prefix: str, logf: Path | None = None):
    if tool == "terraform":
        return TerraformBackend(root, app, prefix, REGION, logf)
    return backends.BACKENDS[tool](root, app, prefix, REGION, logf)


def deploy_log(d: Path, tool: str) -> Path:
    return d / ("terraform.log" if tool == "terraform" else f"{tool}.log")


# ── cctl ──────────────────────────────────────────────────────────────────────

def cctl_exe() -> str:
    return os.environ.get("CCTL_BIN") or shutil.which("cloudctl") or "cloudctl"


def cctl_python() -> str:
    """The Python that has cctl installed (for the sweep)."""
    if os.environ.get("CCTL_PYTHON"):
        return os.environ["CCTL_PYTHON"]
    exe = shutil.which(cctl_exe()) or cctl_exe()
    for cand in (Path(exe).with_name("python.exe"), Path(exe).with_name("python"), Path(exe).with_name("python3")):
        if cand.exists():
            return str(cand)
    return sys.executable


def cctl_cmd(symptom: str, iac: Path, out_json: Path) -> list[str]:
    return [cctl_exe(), "debug", "--agent", "--region", REGION, "--iac-root", str(iac),
            "--json-out", str(out_json), "--verdict", "skip", symptom]


class PauseWatch:
    """Counts time the host spent asleep (a sleeping laptop is not cctl's time)."""

    def __init__(self, tick_s: float = 5.0, slack_s: float = 25.0) -> None:
        self.tick_s, self.slack_s, self.paused_s = tick_s, slack_s, 0.0
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        last = time.time()
        while not self._stop.wait(self.tick_s):
            now = time.time()
            gap = now - last - self.tick_s
            if gap > self.slack_s:
                self.paused_s += gap
            last = now

    def __enter__(self) -> "PauseWatch":
        self._t.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        self._t.join(timeout=self.tick_s * 2)


def with_fix_check_terraform(env: dict) -> dict:
    """cctl's IaC fix check runs `terraform validate`. Point it at the same
    Terraform the harness deploys with: an older one first on PATH (0.12 on a
    laptop) can't read these configurations, so every fix check would fail."""
    if env.get("CLOUDCTL_TERRAFORM_BIN"):
        return env
    tf = os.environ.get("TERRAFORM_BIN") or shutil.which("terraform")
    return {**env, "CLOUDCTL_TERRAFORM_BIN": tf} if tf else env


def engine_env(f: catalog.Fault, where: Path, a, history: str | None = None,
               healthy: Path | None = None) -> dict:
    """Which engine picks cctl's fix. "spg" (the default): the Setting
    Provenance Graph, with today's fix step also run on the same diagnosis for
    comparison (kept in iac_fix_today). "today": the old fix step alone.
    The healthy IaC is the test repo's previous commit (HEAD~1), as a user
    would set it; with --healthy-ref release, the files as they were at the last
    deploy that was healthy (healthy=, see healthy_dir); with --history copy, the
    untouched app (a hint: its only difference from the deployed IaC is the planted change)."""
    if getattr(a, "engine", "spg") != "spg":
        return {}
    if (history or getattr(a, "history", "plain")) != "copy":
        if healthy is not None:
            return {"CLOUDCTL_SPG_BASELINE": str(healthy.resolve()), "CLOUDCTL_SPG_COMPARE": "1"}
        return {"CLOUDCTL_SPG_BASELINE": "HEAD~1", "CLOUDCTL_SPG_COMPARE": "1"}
    base = where / "baseline"
    if not base.exists():
        catalog.copy_app(f.app, base, f.iac)
    return {"CLOUDCTL_SPG_BASELINE": str(base.resolve()), "CLOUDCTL_SPG_COMPARE": "1"}


HEALTHY_REFS = ("prev", "release")


def export_commit(repo: Path, commit: str, dest: Path) -> Path:
    """The test IaC's files as they were at one commit, in dest (no .git). Used for
    --healthy-ref release: the last deploy that was healthy, the way a user who knows
    "it worked at the last release" would point the engines at it."""
    import io  # noqa: PLC0415
    import tarfile  # noqa: PLC0415
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    r = subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", commit], capture_output=True, timeout=120,
                       check=False)
    if r.returncode != 0:
        raise RuntimeError(f"git archive {commit} failed: {r.stderr.decode(errors='replace').strip()[:300]}")
    with tarfile.open(fileobj=io.BytesIO(r.stdout)) as t:
        for m in t.getmembers():
            if m.name.startswith(("/", "..")) or ".." in Path(m.name).parts or not (m.isfile() or m.isdir()):
                continue
            t.extract(m, dest)
    return dest


def healthy_dir(where: Path, iac: Path, harness: dict) -> Path | None:
    """With --healthy-ref release, the IaC as it was at the recorded healthy commit, exported
    from the run's own git history into where/healthy-release; otherwise None (HEAD~1)."""
    ref = (harness or {}).get("healthy_ref") or {}
    if ref.get("mode") != "release" or not ref.get("commit") or not (iac / ".git").exists():
        return None
    return export_commit(iac, ref["commit"], where / "healthy-release")


def trace_cmd(symptom: str, iac: Path, out_json: Path, record: Path) -> list[str]:
    """The trace engine (cloudctl debug --engine trace): no model calls, read-only."""
    return [cctl_exe(), "debug", "--engine", "trace", "--region", REGION, "--iac-root", str(iac),
            "--json-out", str(out_json), "--record", str(record), "--verdict", "skip", symptom]


def combined_cmd(symptom: str, iac: Path, baseline: Path | None, out_json: Path) -> list[str]:
    """The combined engine (cloudctl debug --engine combined): no model calls, read-only.
    With no baseline it finds the IaC's previous version itself (git HEAD~1), as for a user;
    a baseline directory (--history copy, old runs) is the untouched app, which is a hint."""
    return [cctl_exe(), "debug", "--engine", "combined", "--region", REGION, "--iac-root", str(iac),
            *(["--baseline", str(baseline)] if baseline else []),
            "--json-out", str(out_json), "--verdict", "skip", symptom]


def run_cctl(cmd: list[str], env: dict, logp: Path, timeout_s: int) -> dict:
    env = with_fix_check_terraform(env)
    t0 = time.time()
    with open(logp, "w", encoding="utf-8") as fh, PauseWatch() as pw:
        try:
            r = subprocess.run(cmd, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                               env=env, timeout=timeout_s)
            code = r.returncode
        except subprocess.TimeoutExpired:
            code = "timeout"
    return {"wall_seconds": round(time.time() - t0, 1), "host_paused_s": round(pw.paused_s, 1),
            "exit_code": code, "finished_at": now_iso(),
            "fix_check_terraform": env.get("CLOUDCTL_TERRAFORM_BIN")}


# ── per-fault state ───────────────────────────────────────────────────────────

def fdir(fid: str) -> Path:
    return RUNS / fid


def read_json(p: Path, default=None):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def write_json(p: Path, data) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=1, default=str), encoding="utf-8")


def set_state(fid: str, **kw) -> dict:
    p = fdir(fid) / "state.json"
    st = read_json(p, {}) or {}
    st.update(kw, updated_at=now_iso())
    write_json(p, st)
    return st


def new_prefix(fid: str) -> str:
    return f"cctl-ev-{fid}-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=4))


# ── record ────────────────────────────────────────────────────────────────────

def lambda_headroom() -> int:
    import boto3  # noqa: PLC0415
    return boto3.client("lambda", region_name=REGION).get_account_settings()["AccountLimit"]["UnreservedConcurrentExecutions"]


def lambda_account_limit() -> int:
    import boto3  # noqa: PLC0415
    return int(boto3.client("lambda", region_name=REGION).get_account_settings()["AccountLimit"]["ConcurrentExecutions"])


def unmet_requirements(f: catalog.Fault, a=None) -> str | None:
    if f.iac != "terraform":
        miss = backends.preflight(f.iac)
        if miss:
            return f"runs on {f.iac}, and this machine lacks " + "; ".join(miss)
    req = f.data.get("requires") or {}
    if "lambda_account_limit_max" in req:
        if not getattr(a, "allow_account_wide", False):
            return ("throttles every Lambda function in the account for about 20 minutes; record it only with "
                    "--allow-account-wide, on an account nothing else depends on")
        # A fault that fills the account's whole Lambda pool (b04) only fits a small pool: on a
        # 1,000-unit account it would need thousands of runs, and it would throttle everything else.
        limit = lambda_account_limit()
        if limit > req["lambda_account_limit_max"]:
            return (f"fills the account's Lambda concurrency, which is {limit} here; it runs only where the "
                    f"limit is {req['lambda_account_limit_max']} or less")
    if "lambda_unreserved_min" in req:
        have = lambda_headroom()
        if have < req["lambda_unreserved_min"]:
            return (f"needs {req['lambda_unreserved_min']} unreserved Lambda concurrency, the account has {have} "
                    f"(ask AWS for a higher concurrency quota to include it)")
    return None


def wait_symptom(f: catalog.Fault, drv, max_s: int) -> tuple[bool, dict, float]:
    spec = f.data.get("symptom_check") or {}
    t0 = time.time()
    if "control" in f.kinds:
        time.sleep(f.data.get("settle_s", 240))
        return True, drv.healthy()[1], time.time() - t0
    if f.data.get("run_cctl_asap"):
        # Delayed telemetry on purpose: run cctl soon after the change, while
        # CloudTrail and some metrics may not show it yet.
        time.sleep(75)
        ok, facts = drv.check(spec)
        return ok, facts, time.time() - t0
    time.sleep(60)
    ok, facts = False, {}
    while time.time() - t0 < max_s:
        ok, facts = drv.check(spec)
        log(f"  symptom {'present' if ok else 'not yet'}: {json.dumps(facts, default=str)[:240]}")
        if ok:
            break
        time.sleep(30)
    return ok, facts, time.time() - t0


class BaselineUnhealthy(Exception):
    def __init__(self, facts) -> None:
        super().__init__("baseline unhealthy")
        self.facts = facts


def baseline_invalid(fid: str) -> str | None:
    """Why a recording can't be scored, or None. A recording made on an app that was
    already broken before the fault is about that breakage, not the fault."""
    d = fdir(fid)
    if (d / "invalid.json").exists():
        return (read_json(d / "invalid.json", {}) or {}).get("reason", "invalid")
    if (read_json(d / "live.meta.json", {}) or {}).get("baseline_healthy") is False:
        return "baseline_unhealthy"
    return None


def harness_record(f: catalog.Fault, history: str, healthy_ref: str = "prev") -> dict:
    """What the engines were given, and whether the run counts as hint-free."""
    # The symptom is checked against the answers too (harness only; no engine sees them).
    fa = catalog.answered(f)
    sym = hintfree.symptom_problems(fa.raw or fa.data)
    freeze = hintfree.engine_freeze(REPO)
    seen = f.id in hintfree.SEEN_WHEN_RULES_WRITTEN
    why = []
    if history == "copy":
        why.append("the engines got an untouched copy of the app as the previous IaC")
    if sym:
        why.append("the symptom " + "; ".join(sym))
    if freeze.get("error"):
        why.append(f"couldn't check cctl's code against the frozen commit ({freeze['error']})")
    elif freeze.get("changed"):
        why.append(f"cctl's code differs from {freeze['frozen_at']} in {len(freeze['changed'])} files")
    if seen:
        why.append("the combined engine's rules were written with this fault in view")
    return {"history": history, "symptom": f.symptom, "symptom_problems": sym, "engine_freeze": freeze,
            "seen_when_rules_written": seen, "blind": bool(f.data.get("blind")),
            "answers_sealed_during_run": bool(f.data.get("answers_sealed")),
            "healthy_ref": {"mode": healthy_ref if history != "copy" else "copy"},
            "hint_free": not why, "why_not": why}


def record_one(f: catalog.Fault, a) -> None:
    d = fdir(f.id)
    if (d / "done.json").exists() and not a.force and not baseline_invalid(f.id):
        log(f"{f.id}: already recorded (use --force to redo)")
        return
    why = unmet_requirements(f, a)
    if why:
        log(f"{f.id}: SKIPPED: {why}")
        write_json(d / "skipped.json", {"reason": why, "at": now_iso()})
        return
    if d.exists():
        st = read_json(d / "state.json", {}) or {}
        if st.get("stage") in ("deploying", "deployed"):
            sys.exit(f"{f.id}: a previous recording is still deployed ({st.get('prefix')}); run `evalset.py teardown` first")
        shutil.rmtree(d)
    d.mkdir(parents=True)
    prefix = new_prefix(f.id)
    iac = d / "iac"
    tflog = deploy_log(d, f.iac)
    catalog.copy_app(f.app, iac, f.iac)
    be = backend(f.iac, iac, f.app, prefix, tflog)
    history = getattr(a, "history", "plain")
    if history != "copy" and not hintfree.git_available():
        log(f"{f.id}: git not found, so the engines get an untouched copy as the previous IaC (not hint-free)")
        history = "copy"
    hist = None
    if history != "copy":
        hist = hintfree.GitHistory(iac)
        hist.init()
    spg_env = engine_env(f, d, a, history)
    meta: dict = {"fault": f.id, "app": f.app, "iac": f.iac, "prefix": prefix, "region": REGION, "started_at": now_iso(),
                  "engine": getattr(a, "engine", "spg"),
                  "cctl": cctl_exe(), "model_env": {k: v for k, v in os.environ.items()
                                                    if k.startswith("CLOUDCTL_MODEL") or k in ("CLOUDCTL_CRITIC_MODEL", "CLOUDCTL_LOG_MODEL")}}
    healthy_ref = getattr(a, "healthy_ref", None) or "prev"
    meta["harness"] = harness_record(f, history, healthy_ref)
    if not meta["harness"]["hint_free"]:
        log(f"{f.id}: not hint-free: {'; '.join(meta['harness']['why_not'])}")
    set_state(f.id, stage="deploying", prefix=prefix, iac=str(iac), tool=f.iac, app=f.app)
    log(f"== {f.id} [{f.app}/{f.split}/{f.iac}] {f.title}")
    drv = None
    try:
        t0 = time.time()
        be.deploy()
        if hist:
            # What is deployed is committed, with a release on top: the previous commit is the healthy IaC.
            hist.commit("Initial version")
            hist.commit("Release")
        set_state(f.id, stage="deployed")
        meta["deploy_s"] = round(time.time() - t0)
        out = be.outputs()
        log(f"{f.id}: deployed {prefix} in {meta['deploy_s']} s; baseline traffic for {a.baseline} s")
        drv = get_driver(f.app)(out, REGION, f.load, prefix)
        ready, rfacts = drv.wait_ready()
        meta["ready"] = {"ok": ready, **rfacts}
        if rfacts:
            log(f"{f.id}: app ready={ready} {json.dumps(rfacts, default=str)}")
        drv.reset()
        drv.start()
        time.sleep(a.baseline)
        ok, facts = drv.healthy()
        if not ok:
            time.sleep(120)
            ok, facts = drv.healthy()
        meta["baseline_healthy"], meta["baseline"] = ok, facts
        log(f"{f.id}: baseline {'healthy' if ok else 'NOT healthy'}: {json.dumps(facts, default=str)[:200]}")
        if not ok:
            try:
                meta["baseline_diagnosis"] = drv.diagnose()
            except Exception as exc:  # noqa: BLE001
                meta["baseline_diagnosis"] = {"error": f"{type(exc).__name__}: {exc}"[:300]}
            log(f"{f.id}: why: {json.dumps(meta['baseline_diagnosis'], default=str)[:1500]}")
        if not ok and not getattr(a, "allow_unhealthy_baseline", False):
            # The app was already broken before the fault went in, so whatever cctl finds is
            # not about the fault. Don't inject, don't spend a cctl run, don't score it.
            raise BaselineUnhealthy({**facts, "diagnosis": meta.get("baseline_diagnosis")})

        originals: list = []
        meta["phases"] = []
        drv.mark()
        meta["injected_at"] = now_iso()
        for i, ph in enumerate(f.phases):
            if ph.get("revert"):
                catalog.revert(iac, originals)
                originals = []
                be.deploy()
                if hist:
                    hist.commit("Update infrastructure")
                meta["phases"].append({"phase": i, "revert": True, "at": now_iso()})
            if ph.get("edits"):
                got = catalog.apply_edits(iac, ph["edits"])
                seen = {n for n, _ in originals}
                originals += [(n, t) for n, t in got if n not in seen]
                be.deploy()
                if hist:
                    hist.commit("Update infrastructure")
                meta["phases"].append({"phase": i, "edits": len(ph["edits"]), "at": now_iso()})
            for act in ph.get("aws", []):
                try:
                    res = drv.act(act["action"], act.get("args", {}))
                finally:
                    if getattr(drv, "oob", None):
                        set_state(f.id, oob=drv.oob)
                meta["phases"].append({"phase": i, "aws": act["action"], "result": res, "at": now_iso()})
            if ph.get("then_wait_s"):
                log(f"{f.id}: phase {i + 1} done; waiting {ph['then_wait_s']} s")
                time.sleep(ph["then_wait_s"])
            drv.mark()
        if hist:
            if history == "busy":
                # A later commit that deploys nothing: the bad change is no longer the newest one.
                (iac / "NOTES.md").write_text(hintfree.BUSY_NOTE, encoding="utf-8")
                hist.commit("Add operations notes")
            meta["harness"]["git_log"] = hist.log()
            if healthy_ref == "release":
                # The "Release" commit: the last one deployed while the app was healthy. Every change
                # after it is in the engines' view, not only the newest commit.
                meta["harness"]["healthy_ref"].update(commit=hist.commits[1],
                                                      commits_after=len(hist.commits) - 2)
                spg_env = engine_env(f, d, a, history, healthy_dir(d, iac, meta["harness"]))
        log(f"{f.id}: fault injected; waiting for the symptom (up to {a.warmup_max} s)")
        seen, facts, waited = wait_symptom(f, drv, a.warmup_max)
        meta.update(symptom_seen=seen, symptom_facts=facts, inject_to_cctl_s=round(waited))
        if not seen:
            log(f"{f.id}: symptom never showed; cctl still runs, the run is flagged")

        # Live cctl run, recording every read.
        env = {**os.environ, **be.cctl_env(), "AWS_REGION": REGION, "PYTHONIOENCODING": "utf-8",
               "CLOUDCTL_RECORD": str((d / "record.jsonl").resolve()),
               "CLOUDCTL_DIFF_FIRST_RECORD": str((d / "diff-first.json").resolve())}
        env.pop("CLOUDCTL_REPLAY", None)
        for k in ("CLOUDCTL_SPG_BASELINE", "CLOUDCTL_SPG_COMPARE", "CLOUDCTL_SPG_PICK"):
            env.pop(k, None)
        env.update(spg_env)
        if getattr(a, "with_trace", False):
            # The trace engine runs first, on the same incident, so it gets no more
            # time after the fault than today's agent does. It only reads.
            tenv = {k: v for k, v in env.items() if not k.startswith(("CLOUDCTL_RECORD", "CLOUDCTL_DIFF_FIRST"))}
            log(f"{f.id}: running the trace engine (log {d.name}/trace.log)")
            meta["trace"] = run_cctl(trace_cmd(f.symptom, iac, d / "trace.json", d / "trace-record.json"),
                                     tenv, d / "trace.log", min(a.cctl_timeout, 900))
            log(f"{f.id}: trace engine finished in {meta['trace']['wall_seconds']} s "
                f"(exit {meta['trace']['exit_code']})")
        if getattr(a, "with_combined", False):
            # None: the engine finds the previous version itself (HEAD~1), as for a user.
            cbase = healthy_dir(d, iac, meta["harness"]) if hist else None
            if history == "copy":
                cbase = d / "baseline"
                if not cbase.exists():
                    catalog.copy_app(f.app, cbase, f.iac)
                # Files the deploy tool itself wrote (CDK context, Pulumi stack config) aren't the fault.
                edited = {e["file"] for ph in f.phases for e in ph.get("edits", [])}
                for gen in [iac / "cdk.json", *iac.glob("Pulumi.*.yaml")]:
                    if gen.exists() and gen.name not in edited:
                        shutil.copy2(gen, cbase / gen.name)
            cenv = {k: v for k, v in env.items() if not k.startswith(("CLOUDCTL_RECORD", "CLOUDCTL_DIFF_FIRST",
                                                                         "CLOUDCTL_SPG"))}
            cenv["CLOUDCTL_DIFF_FIRST_RECORD"] = str((d / "combined-diff-first.json").resolve())
            log(f"{f.id}: running the combined engine (log {d.name}/combined.log)")
            meta["combined"] = run_cctl(combined_cmd(f.symptom, iac, cbase, d / "combined.json"),
                                        cenv, d / "combined.log", min(a.cctl_timeout, 900))
            log(f"{f.id}: combined engine finished in {meta['combined']['wall_seconds']} s "
                f"(exit {meta['combined']['exit_code']})")
        log(f"{f.id}: running cctl (log {d.name}/live.log)")
        meta.update(run_cctl(cctl_cmd(f.symptom, iac, d / "live.json"), env, d / "live.log", a.cctl_timeout))
        if getattr(a, "with_trace", False):
            # Once more after today's agent, with the same head start it had: shows how
            # much the audit log's delivery lag cost the first trace run.
            log(f"{f.id}: running the trace engine again (log {d.name}/trace-late.log)")
            meta["trace_late"] = run_cctl(trace_cmd(f.symptom, iac, d / "trace-late.json",
                                                    d / "trace-late-record.json"),
                                          tenv, d / "trace-late.log", min(a.cctl_timeout, 900))
        if getattr(a, "with_combined", False):
            cenv["CLOUDCTL_DIFF_FIRST_RECORD"] = str((d / "combined-late-diff-first.json").resolve())
            log(f"{f.id}: running the combined engine again (log {d.name}/combined-late.log)")
            meta["combined_late"] = run_cctl(combined_cmd(f.symptom, iac, cbase, d / "combined-late.json"),
                                             cenv, d / "combined-late.log", min(a.cctl_timeout, 900))
        res = read_json(d / "live.json", {}) or {}
        meta["models"], meta["usage"] = res.get("_models"), res.get("_usage")
        log(f"{f.id}: cctl finished in {meta['wall_seconds']} s (exit {meta['exit_code']})")

        # Coverage sweep while the fault is still live.
        view = None if a.no_sweep else be.state_view()
        if view:
            # The sweep reads a Terraform state; other tools hand it the same shape.
            state = iac / "terraform.tfstate" if f.iac == "terraform" else d / "state-view.json"
            if f.iac != "terraform":
                write_json(state, view)
            senv = {**os.environ, "AWS_REGION": REGION, "CLOUDCTL_RECORD": str((d / "sweep.jsonl").resolve())}
            senv.pop("CLOUDCTL_REPLAY", None)
            r = subprocess.run([cctl_python(), str(HERE / "sweep.py"), "--state", str(state),
                                "--region", REGION, "--symptom", f.symptom], capture_output=True, text=True,
                               env=senv, timeout=900)
            meta["sweep"] = (r.stdout.strip().splitlines() or ["?"])[-1][:2000]
            log(f"{f.id}: sweep {meta['sweep'][:160]}")
    except BaselineUnhealthy as exc:
        meta["invalid"] = "baseline_unhealthy"
        write_json(d / "invalid.json", {"at": now_iso(), "reason": "baseline_unhealthy", "baseline": exc.facts,
                                        "hint": "the app was broken before the fault; see terraform.log and the "
                                                "app's logs, fix the harness, then record this fault again"})
        log(f"{f.id}: INVALID: the app wasn't healthy before the fault, so no fault and no cctl run; "
            f"tearing down (record it again once the app deploys healthy)")
    except Exception as exc:  # noqa: BLE001
        meta["error"] = f"{type(exc).__name__}: {exc}"
        log(f"{f.id}: ERROR {meta['error'][:400]}")
    finally:
        if drv:
            drv.stop()
            meta["load"] = drv.summary()
            if getattr(drv, "oob", None):
                # Made outside the stack by a driver action (b04's "other team's" Lambda): always
                # deleted, --keep or not, because it can hold the whole account's Lambda concurrency.
                meta["out_of_band_cleanup"] = cleanup_oob(f.id, drv.oob)
        snapshot(d, iac)
        merge_recordings(d)
        if a.keep:
            log(f"{f.id}: --keep: leaving {prefix} deployed; run `evalset.py teardown` when done")
        else:
            destroy(f.id, iac, prefix, tflog, f.iac, f.app)
        meta["finished_at"] = now_iso()
        write_json(d / "live.meta.json", meta)
    # Every engine has run: only now does a blind fault get its sealed answers.
    fa = catalog.answered(f)
    if "error" not in meta and "invalid" not in meta and (d / "live.json").exists():
        peers = catalog.peers(fa)
        row = scorer.score_one(fa.data, read_json(d / "live.json", {}), {**meta, "mode": "live"}, peers)
        write_json(d / "done.json", {"at": now_iso(), "verdict": row["verdict"], "classes": row["classes"],
                                     "set": row["set"]})
        log(f"{f.id}: live verdict {row['verdict']} ({row['set']}) {row['classes'] or ''}")
    for name, key in (("trace", "trace"), ("trace-late", "trace_late"), ("combined", "combined"),
                      ("combined-late", "combined_late")):
        if "error" in meta or "invalid" in meta or not (d / f"{name}.json").exists():
            continue
        peers = catalog.peers(fa)
        tmeta = {**meta, **(meta.get(key) or {}), "mode": "live", "engine": name}
        trow = scorer.score_one(fa.data, read_json(d / f"{name}.json", {}), tmeta, peers)
        write_json(d / f"{name}.done.json", {"at": now_iso(), "verdict": trow["verdict"], "set": trow["set"],
                                            "classes": trow["classes"], "row": trow})
        log(f"{f.id}: {name} engine verdict {trow['verdict']} ({trow['set']}) {trow['classes'] or ''}")


def snapshot(d: Path, iac: Path) -> None:
    """Keep the injected IaC and its state (before destroy empties it) for replay."""
    snap = d / "snapshot"
    if snap.exists():
        shutil.rmtree(snap)
    if not iac.exists():
        return
    shutil.copytree(iac, snap, ignore=shutil.ignore_patterns(".terraform", ".build", ".terraform.lock.hcl",
                                                              "terraform.tfstate.backup", "cdk.out", "__pycache__",
                                                              "*.bak", ".pulumi-state.lock"))


def merge_recordings(d: Path) -> None:
    """replay.jsonl = the live run's reads first (exact matches win), then the sweep's."""
    parts = [d / "record.jsonl", d / "sweep.jsonl"]
    with open(d / "replay.jsonl", "w", encoding="utf-8") as out:
        for p in parts:
            if p.exists():
                out.write(p.read_text(encoding="utf-8").rstrip("\n") + "\n")


def cleanup_oob(fid: str, items: list[dict]) -> list[str]:
    """Delete what driver actions made outside the app's stack; the list stays in state.json
    until every item is gone, so `teardown` can finish the job."""
    lines = cleanup_out_of_band(REGION, items)
    for ln in lines:
        log(f"{fid}: out of band: {ln}")
    failed = {ln.split(": NOT deleted", 1)[0] for ln in lines if ": NOT deleted" in ln}
    left = [it for it in items if f"{it.get('type')} {it.get('name')}" in failed]
    set_state(fid, oob=left)
    return lines


def destroy(fid: str, iac: Path, prefix: str, tflog: Path, tool: str = "terraform", app: str = "") -> None:
    set_state(fid, stage="destroying")
    for attempt in (1, 2):
        try:
            if tool == "terraform":
                tf(iac, "destroy", "-auto-approve", "-input=false", "-no-color", *tf_vars(prefix), logf=tflog)
            else:
                backend(tool, iac, app, prefix, tflog).destroy()
            set_state(fid, stage="destroyed")
            log(f"{fid}: destroyed {prefix}")
            return
        except RuntimeError as exc:
            log(f"{fid}: destroy attempt {attempt} failed: {str(exc)[:200]}")
            time.sleep(30)
    set_state(fid, stage="deployed", destroy_failed=True)
    log(f"{fid}: DESTROY FAILED; run `evalset.py teardown`")


# ── replay ────────────────────────────────────────────────────────────────────

def frozen_aws_env() -> dict:
    """Resolve credentials once so the replay needs no SSO calls (and AWS_PROFILE is dropped)."""
    try:
        import boto3  # noqa: PLC0415
        c = boto3.Session().get_credentials()
        if not c:
            return {}
        fc = c.get_frozen_credentials()
        env = {"AWS_ACCESS_KEY_ID": fc.access_key, "AWS_SECRET_ACCESS_KEY": fc.secret_key}
        if fc.token:
            env["AWS_SESSION_TOKEN"] = fc.token
        return env
    except Exception:  # noqa: BLE001
        return {}


def replay_one(f: catalog.Fault, run: int, a, model: str | None = None) -> dict | None:
    """One replay. With model, the investigator and critic run on that model
    instead (model swap); results go to replay-models/<slug>/<run>/."""
    d = fdir(f.id)
    rd = d / "replay" / str(run) if not model else d / "replay-models" / modelswap.slug(model) / str(run)
    if (rd / "result.json").exists() and not a.force:
        return None
    bad = baseline_invalid(f.id)
    if bad:
        log(f"{f.id} replay {run}: skipped, the recording is invalid ({bad}); record it again first")
        return None
    if rd.exists():
        shutil.rmtree(rd)
    iac = rd / "iac"
    shutil.copytree(d / "snapshot", iac)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CLOUDCTL_RECORD")}
    creds = frozen_aws_env() if (os.environ.get("CLOUDCTL_MODEL_PROVIDER", "bedrock") == "bedrock") else {}
    if creds:
        env.pop("AWS_PROFILE", None)
        env.update(creds)
    if model:
        env.update(modelswap.model_env(model, getattr(a, "swap_log_model", False)))
    live_meta = read_json(d / "live.meta.json", {}) or {}
    tool = live_meta.get("iac") or "terraform"
    env.update({"AWS_REGION": REGION, "PYTHONIOENCODING": "utf-8",
                "CLOUDCTL_REPLAY": str((d / "replay.jsonl").resolve()),
                "CLOUDCTL_TF_SHOW": "0"})
    if tool in ("cloudformation", "cdk") and live_meta.get("prefix"):
        env["CLOUDCTL_CFN_STACK"] = live_meta["prefix"]
    if (d / "diff-first.json").exists():
        env["CLOUDCTL_DIFF_FIRST_REPLAY"] = str((d / "diff-first.json").resolve())
    for k in ("CLOUDCTL_SPG_BASELINE", "CLOUDCTL_SPG_COMPARE", "CLOUDCTL_SPG_PICK"):
        env.pop(k, None)
    lh = live_meta.get("harness") or {}
    env.update(engine_env(f, rd, a, lh.get("history", "copy"), healthy_dir(rd, iac, lh)))
    meta = {"fault": f.id, "app": f.app, "iac": tool, "prefix": live_meta.get("prefix"), "run": run, "mode": "replay",
            "started_at": now_iso(), "model": model or env.get("CLOUDCTL_MODEL"),
            "engine": getattr(a, "engine", "spg")}
    if a.no_guard:
        meta.update(run_cctl(cctl_cmd(f.symptom, iac, rd / "result.json"), env, rd / "cctl.log", a.cctl_timeout))
    else:
        with LeakGuard() as g:
            env.update(g.env())
            meta.update(run_cctl(cctl_cmd(f.symptom, iac, rd / "result.json"), env, rd / "cctl.log", a.cctl_timeout))
            meta["leak_guard"] = g.report()
    res = read_json(rd / "result.json", {}) or {}
    meta["replay"], meta["usage"] = res.get("_replay"), res.get("_usage")
    shutil.rmtree(iac, ignore_errors=True)
    write_json(rd / "meta.json", meta)
    fa = catalog.answered(f)
    row = scorer.score_one(fa.raw or fa.data, res or {"error": "no result"}, meta, catalog.peers(fa))
    fid = (res.get("_replay") or {}).get("fidelity")
    leaks = (meta.get("leak_guard") or {}).get("blocked_total", 0)
    log(f"{f.id} replay {run}: {row['verdict']} {row['classes'] or ''} fidelity={fid} blocked_live_reads={leaks}")
    return row


# ── emulator check (harness only) ─────────────────────────────────────────────

def plan_changes(iac: Path, prefix: str, tflog: Path) -> set:
    """What a plan of the files in iac would change, as (address, attribute) pairs."""
    tf(iac, "plan", "-input=false", "-no-color", "-lock=false", "-out=emu.tfplan", *tf_vars(prefix), logf=tflog)
    raw = tf(iac, "show", "-json", "emu.tfplan", capture=True)
    (iac / "emu.tfplan").unlink(missing_ok=True)
    return emulator.changed_attrs(json.loads(raw or "{}"))


def port_check(f: catalog.Fault) -> dict:
    """Offline, for a fault on CloudFormation, CDK or Pulumi: build what the tool would deploy
    for the healthy app and for the injected one, and check the edits change the resources the
    ground truth names (and nothing for a control or an out-of-band fault)."""
    import tempfile  # noqa: PLC0415
    from iac import model as iacm  # noqa: PLC0415
    tmp = Path(tempfile.mkdtemp(prefix=f"evalset-port-{f.id}-"))
    out: dict = {"tool": f.iac, "problems": []}
    try:
        healthy = iacm.model(catalog.copy_app(f.app, tmp / "healthy", f.iac), f.iac)
        injected = iacm.model(catalog.injected_copy(f, tmp / "injected"), f.iac)
    except Exception as exc:  # noqa: BLE001
        out["problems"].append(f"{f.iac} model failed: {type(exc).__name__}: {exc}"[:600])
        return out
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ch = iacm.changed(healthy, injected)
    out["resources"], out["changed"] = len(healthy), dict(sorted(ch.items()))
    gt = f.gt
    if gt.get("expect_no_fault") or gt.get("expect_no_iac_change"):
        if ch:
            out["problems"].append(f"expected no {f.iac} change, got: {', '.join(sorted(ch))}")
    else:
        for g in gt.get("faults", []):
            if not any(scorer.resource_matches(k, g["iac_resources"]) for k in ch):
                out["problems"].append(f"fault {g['id']}: the {f.iac} edits change {', '.join(sorted(ch)) or 'nothing'}, "
                                       f"not {', '.join(g['iac_resources'])}")
    return out


# CloudFormation has no table-item resource, so the CFN and CDK pipeline ports seed the
# catalog table with a small custom-resource Lambda ("<prefix>-seed"); Terraform and Pulumi
# write the items directly. No fault touches it.
SEED_ONLY = re.compile(r"-seed(-role|-policy)?$")


def name_parity(app: str, tools: list[str], tmp: Path) -> list[str]:
    """Every port of an app deploys the same named resources (drivers, faults and the scorer
    use the names), apart from the seed function above."""
    from iac import model as iacm  # noqa: PLC0415
    pre = "cctl-ev-names-0000"
    names = {}
    for tool in tools:
        m = iacm.model(catalog.copy_app(app, tmp / f"names-{app}-{tool}", tool), tool, pre)
        names[tool] = {n for _, n in iacm.deployed_names(m, pre) if not n.startswith("arn:") and not SEED_ONLY.search(n)}
    every = set().union(*names.values()) if names else set()
    return [f"{tool} doesn't deploy {', '.join(sorted(every - got))}" for tool, got in names.items() if every - got]


def emulate_one(f: catalog.Fault, emu: "emulator.Emulator") -> dict:
    """Deploy, inject, check the fault landed where the ground truth says, tear down.
    Never runs cctl, sends no traffic and waits out no then_wait_s.

    The emulator runs Terraform only. A fault on another tool gets the offline port check
    (its own edits land on its own resources), and its Terraform twin (same names, same
    resources, same out-of-band actions) goes through the emulator for everything else."""
    if f.iac != "terraform":
        pc = port_check(f)
        twin = catalog.Fault(f.app, catalog.resolve(f.raw or f.data, "terraform"), f.raw)
        res = emulate_one(twin, emu)
        res["iac"], res["port_check"] = f.iac, pc
        res["steps"] = {f"{f.iac}_fault_lands": "failed" if pc["problems"] else "ok", **res["steps"]}
        res["problems"] = [f"{f.iac}: {p}" for p in pc["problems"]] + res["problems"]
        res["notes"].append(f"deploy, out-of-band actions and teardown checked on the Terraform twin: "
                            f"the emulator can't deploy {f.iac}")
        if pc["problems"]:
            res["verdict"] = "fail"
        write_json(RUNS / "emulator" / f.id / "result.json", res)
        return res
    d = RUNS / "emulator" / f.id
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    prefix = new_prefix(f.id)
    iac, tflog = d / "iac", d / "terraform.log"
    gt = f.gt
    res: dict = {"fault": f.id, "app": f.app, "prefix": prefix, "steps": {}, "problems": [], "notes": [],
                 "not_checked": ["traffic and symptom (the emulator runs no Lambda or ECS code)",
                                 "IAM enforcement, CloudTrail, logs and metrics (not emulated)"]}
    steps, problems, notes = res["steps"], res["problems"], res["notes"]
    not_modeled: list[str] = res.setdefault("not_modeled", [])
    t0 = time.time()
    deployed = False
    try:
        emu.reset()
        catalog.copy_app(f.app, iac)
        emu.write_override(iac)
        tf(iac, "init", "-input=false", "-no-color", logf=tflog)
        tf(iac, "apply", "-auto-approve", "-input=false", "-no-color", *tf_vars(prefix), logf=tflog)
        deployed = True
        steps["deploy"] = "ok"
        out = tf_outputs(iac)
        # Whatever a plan shows right after a clean deploy is the emulator's own noise.
        noise = plan_changes(iac, prefix, tflog)
        if noise:
            notes.append("emulator noise ignored: " + ", ".join(sorted(f"{a}.{k}" for a, k in noise)))

        drv = get_driver(f.app)(out, REGION, f.load, prefix)
        originals: list = []
        for i, ph in enumerate(f.phases):
            if ph.get("revert"):
                catalog.revert(iac, originals)
                originals = []
                tf(iac, "apply", "-auto-approve", "-input=false", "-no-color", *tf_vars(prefix), logf=tflog)
            if ph.get("edits"):
                got = catalog.apply_edits(iac, ph["edits"])
                seen = {n for n, _ in originals}
                originals += [(n, t) for n, t in got if n not in seen]
                tf(iac, "apply", "-auto-approve", "-input=false", "-no-color", *tf_vars(prefix), logf=tflog)
            for act in ph.get("aws", []):
                before = set(emulator.NOT_IMPLEMENTED)
                try:
                    drv.act(act["action"], act.get("args", {}))
                except Exception as exc:  # noqa: BLE001
                    gap = sorted(emulator.NOT_IMPLEMENTED - before)
                    if gap:
                        not_modeled.append(f"driver action {act['action']}: the emulator doesn't implement "
                                           + "; ".join(gap))
                    else:
                        problems.append(f"phase {i + 1}: driver action {act['action']} failed: "
                                        f"{type(exc).__name__}: {exc}"[:400])
        steps["inject"] = "failed" if problems else ("not modeled" if not_modeled else "ok")

        # Did the fault land? Compare the deployed state against the healthy files.
        injected = {n: (iac / n).read_text(encoding="utf-8") for n, _ in originals}
        if originals:
            catalog.revert(iac, originals)
        try:
            diff = plan_changes(iac, prefix, tflog) - noise
        finally:
            for n, t in injected.items():
                (iac / n).write_bytes(t.encode("utf-8"))
        res["fault_diff"] = sorted(f"{a}.{k}" for a, k in diff)
        changed = emulator.addresses(diff)
        if not_modeled:
            steps["fault_visible"] = "skipped"
        elif gt.get("expect_no_fault"):
            steps["fault_visible"] = "ok" if not diff else "failed"
            if diff:
                problems.append("control fault changed resources: " + ", ".join(res["fault_diff"]))
        else:
            missing = [g for g in gt.get("faults", []) if not changed & set(g["iac_resources"])]
            # Noise on a ground-truth resource means the emulator doesn't round-trip that
            # attribute, so it can't show the fault either way.
            blind = sorted(f"{a}.{k}" for a, k in noise
                           if any(a in g["iac_resources"] for g in missing))
            missing = [g.get("id", "?") for g in missing]
            if not missing:
                steps["fault_visible"] = "ok"
            elif blind:
                steps["fault_visible"] = "skipped"
                not_modeled.append(f"the emulator doesn't report {', '.join(blind)} back as deployed, "
                                   f"so it can't show fault {', '.join(missing)}")
            elif gt.get("expect_no_iac_change"):
                # Out-of-band drift some resources hide from a plan; the API call itself succeeded.
                steps["fault_visible"] = "not visible to terraform plan"
                notes.append(f"drift for {', '.join(missing)} is not visible to a terraform plan in the emulator")
            else:
                steps["fault_visible"] = "failed"
                problems.append(f"no change to the ground-truth IaC resources for {', '.join(missing)}; "
                                f"changed: {', '.join(sorted(changed)) or 'nothing'}")
    except Exception as exc:  # noqa: BLE001
        problems.append(f"{type(exc).__name__}: {exc}"[:600])
    finally:
        if deployed or (iac / "terraform.tfstate").exists():
            try:
                tf(iac, "destroy", "-auto-approve", "-input=false", "-no-color", *tf_vars(prefix), logf=tflog)
                left = tf(iac, "state", "list", capture=True).split()
                tagged = tagged_leftovers(prefix)
                steps["teardown"] = "ok" if not (left or tagged) else "leaked"
                if left or tagged:
                    problems.append(f"teardown left {len(left)} in state and {len(tagged)} tagged: "
                                    + ", ".join((left + tagged)[:8]))
            except Exception as exc:  # noqa: BLE001
                steps["teardown"] = "failed"
                problems.append(f"teardown: {type(exc).__name__}: {exc}"[:400])
    res["seconds"] = round(time.time() - t0)
    res["verdict"] = ("fail" if problems else "skip" if not_modeled
                      else "warn" if any("not visible" in n for n in notes) else "pass")
    write_json(d / "result.json", res)
    return res


def cmd_emulate(a) -> int:
    fs = select(a)
    emu = emulator.Emulator(REGION, port=a.port)
    # Everything in this process now talks to the emulator: Terraform, boto3 and the drivers.
    saved = dict(os.environ)
    os.environ.clear()
    os.environ.update(emu.env(saved))
    rows = []
    try:
        with emu:
            log(f"emulator at {emu.url}; checking {len(fs)} faults (deploy, inject, fault landed, teardown)")
            for f in fs:
                r = emulate_one(f, emu)
                rows.append(r)
                st = " ".join(f"{k}={v}" for k, v in r["steps"].items())
                log(f"{f.id}: {r['verdict'].upper():4} {st} ({r['seconds']} s)")
                for p in r["problems"]:
                    log(f"{f.id}:   problem: {p}")
                for n in r["notes"]:
                    if "not visible" in n:
                        log(f"{f.id}:   note: {n}")
                for n in r.get("not_modeled", []):
                    log(f"{f.id}:   not checked: {n}")
    finally:
        os.environ.clear()
        os.environ.update(saved)
    counts = {v: sum(r["verdict"] == v for r in rows) for v in ("pass", "warn", "skip", "fail")}
    write_json(RUNS / "emulator" / "summary.json", {"at": now_iso(), "counts": counts, "faults": rows})
    log(f"emulator check: {counts['pass']} pass, {counts['warn']} warn, {counts['skip']} not modeled, {counts['fail']} fail "
        f"(details in {RUNS / 'emulator'}). This checks the harness only; it says nothing about cctl.")
    return 1 if counts["fail"] else 0


# ── commands ──────────────────────────────────────────────────────────────────

def select(a, answers: bool = True) -> list[catalog.Fault]:
    """The faults a command works on. answers=False for anything that runs an engine: a blind
    fault then comes with no answers at all, and catalog.answered() adds them only to score."""
    fs = catalog.load(apps=a.app, split=a.split, ids=a.ids or None, raw=True, set=getattr(a, "set", None) or "main",
                      answers=answers)
    if a.ids:
        missing = set(a.ids) - {f.id for f in fs}
        if missing:
            sys.exit(f"unknown fault ids: {', '.join(sorted(missing))}")
    out = []
    for f in fs:
        try:
            out.append(catalog.Fault(f.app, catalog.resolve(f.data, getattr(a, "iac", None)), f.data))
        except catalog.CatalogError as exc:
            log(f"{f.id}: skipped: {exc}")
    return out


def cmd_list(a) -> None:
    # Blind faults are listed by name only: their kinds and titles are part of the sealed answers.
    for f in select(a, answers=False):
        print(f"{f.id:4} {f.app:9} {f.iac:15} {f.split:8} {','.join(f.kinds):42} {f.title}")


def cmd_validate(a) -> int:
    import tempfile  # noqa: PLC0415
    fs = catalog.load(set=getattr(a, "set", None) or "main")
    errs = 0
    tmp = Path(tempfile.mkdtemp(prefix="evalset-validate-"))
    kinds = set()
    skip = set(a.skip_tool or []) | ({"terraform"} if a.no_terraform else set())

    def tool_check(tool: str, root: Path, app: str) -> list[str]:
        return [] if tool in skip else backend(tool, root, app, "cctl-ev-validate-0000").check()
    for f in fs:
        kinds.update(f.kinds)
        problems = catalog.check_fault(f) + catalog.check_ports(f.raw or f.data) + catalog.check_edits(f, tmp / f.id)
        if not problems and catalog.final_edits(f):
            problems += tool_check(f.iac, catalog.injected_copy(f, tmp / (f.id + "-inj")), f.app)
        if not problems and f.iac != "terraform" and f.iac not in skip:
            problems += port_check(f)["problems"]
        for p in problems:
            print(f"FAIL {f.id} ({f.iac}): {p}")
        errs += bool(problems)
    for app in sorted({f.app for f in fs}):
        for tool in catalog.IAC_TOOLS:
            for p in tool_check(tool, catalog.copy_app(app, tmp / f"healthy-{app}-{tool}", tool), app):
                print(f"FAIL healthy {app} ({tool}): {p}")
                errs += 1
        ports = [tl for tl in catalog.IAC_TOOLS if tl != "terraform" and tl not in skip]
        for p in name_parity(app, ports, tmp) if len(ports) > 1 else []:
            print(f"FAIL names {app}: {p}")
            errs += 1
    ids = [f.id for f in fs]
    if len(ids) != len(set(ids)):
        print("FAIL duplicate fault ids")
        errs += 1
    if not any(f.split == "holdout" for f in fs):
        print("FAIL no held-out faults")
        errs += 1
    shutil.rmtree(tmp, ignore_errors=True)
    by_tool = {tl: sum(f.iac == tl for f in fs) for tl in catalog.IAC_TOOLS}
    print(f"{len(fs) - errs}/{len(fs)} faults valid; kinds covered: {', '.join(sorted(kinds))}; "
          f"faults per IaC tool: {', '.join(f'{k} {v}' for k, v in by_tool.items())}"
          + (f"; tool checks skipped: {', '.join(sorted(skip))}" if skip else ""))
    return 1 if errs else 0


def cmd_preflight(a) -> None:
    import boto3  # noqa: PLC0415
    v = subprocess.run([tf_bin(), "version", "-json"], capture_output=True, text=True)
    log(f"terraform {json.loads(v.stdout or '{}').get('terraform_version', '?')} ({tf_bin()})")
    for tool in sorted({f.iac for f in select(a, answers=False)} - {"terraform"}):
        miss = backends.preflight(tool)
        log(f"{tool}: " + ("ready" if not miss else "MISSING " + "; ".join(miss) + " (its faults will be skipped)"))
    ident = boto3.client("sts", region_name=REGION).get_caller_identity()
    log(f"AWS account {ident['Account']}, region {REGION}")
    head = lambda_headroom()
    log(f"Lambda unreserved concurrency {head}" + ("" if head >= 11 else "  (o02 will be skipped: needs 11)"))
    log(f"Lambda account concurrency limit {lambda_account_limit()} (b04 runs only at 50 or less, "
        f"and only with --allow-account-wide)")
    exe = shutil.which(cctl_exe())
    log(f"cloudctl: {exe or 'NOT FOUND (activate the cctl venv or set CCTL_BIN)'}; sweep python: {cctl_python()}")
    if exe:
        h = subprocess.run([exe, "debug", "--help"], capture_output=True, text=True)
        if "--iac-root" not in (h.stdout or ""):
            log("WARNING: this cctl has no --iac-root")
        if "combined" not in (h.stdout or ""):
            log("WARNING: this cctl has no --engine combined (install feat/combined-investigation to use "
                "--with-combined)")
        if "--engine" not in (h.stdout or ""):
            log("WARNING: this cctl has no --engine (install feat/trace-engine-eval to use --with-trace)")
    fr = hintfree.engine_freeze(REPO)
    if fr.get("error"):
        log(f"frozen engine: can't check ({fr['error']}); runs will be marked not hint-free")
    elif fr.get("changed"):
        log(f"frozen engine: cctl's code differs from {fr['frozen_at']} in {len(fr['changed'])} files "
            f"({', '.join(fr['changed'][:5])}); runs will be marked not hint-free")
    else:
        log(f"frozen engine: cctl's code matches {fr['frozen_at']} (HEAD {fr['head']})")
    log("git: " + ("found" if hintfree.git_available() else "NOT FOUND (needed for --history plain or busy)"))
    left = tagged_leftovers()
    log(f"{len(left)} resources tagged project={PROJECT_TAG} exist" + (" (left from an earlier run?)" if left else ""))


def cmd_record(a) -> None:
    fs = select(a, answers=False)
    log(f"recording {len(fs)} faults: {' '.join(f.id for f in fs)} (about 20-30 min each)")
    for f in fs:
        record_one(f, a)
    log("recording finished; `python evalset.py score --mode live` for the live scorecard")


def cmd_replay(a) -> None:
    fs = [f for f in select(a, answers=False) if (fdir(f.id) / "done.json").exists()]
    if not fs:
        sys.exit("nothing recorded yet for that selection (run `record` first, or copy runs/ from the machine that did)")
    log(f"replaying {len(fs)} faults x {a.runs} runs")
    from concurrent.futures import ThreadPoolExecutor  # noqa: PLC0415
    jobs = [(f, i) for i in range(1, a.runs + 1) for f in fs]
    with ThreadPoolExecutor(max_workers=max(1, a.jobs)) as ex:
        list(ex.map(lambda j: replay_one(j[0], j[1], a), jobs))
    cmd_score(argparse.Namespace(split=a.split, mode="replay", keep_low_fidelity=False))


OFFLINE_AWS_ENV = {
    # No account can be reached: any AWS call the engine makes fails instead of reading live.
    "AWS_ACCESS_KEY_ID": "offline-rescore", "AWS_SECRET_ACCESS_KEY": "offline-rescore",
    "AWS_EC2_METADATA_DISABLED": "true", "AWS_CONFIG_FILE": os.devnull,
    "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
}


def rescore_env(d: Path) -> tuple[dict, str | None]:
    """The combined engine's env for an offline re-score of a saved run: the live
    config comes only from the run's own drift record (diff-first.json, saved while
    today's agent ran), and no AWS credentials are present. Returns (env, note)."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("CLOUDCTL_RECORD", "CLOUDCTL_DIFF_FIRST", "CLOUDCTL_SPG", "CLOUDCTL_REPLAY", "AWS_"))}
    env.update(OFFLINE_AWS_ENV)
    env["AWS_REGION"] = REGION
    rec = d / "diff-first.json"
    if rec.exists():
        env["CLOUDCTL_DIFF_FIRST_REPLAY"] = str(rec.resolve())
        return env, None
    env["CLOUDCTL_DIFF_FIRST"] = "0"
    return env, "no saved live-config record (diff-first.json): IaC compared with its baseline only"


def rescore_combined_one(f: catalog.Fault, a) -> dict:
    """Run the combined engine offline on one saved run and score it like the live ones."""
    d = fdir(f.id)
    row = {"id": f.id, "iac": f.iac, "agent": (read_json(d / "done.json", {}) or {}).get("verdict", "-")}
    for name in ("trace", "trace-late", "combined", "combined-late"):
        row[name] = (read_json(d / f"{name}.done.json", {}) or {}).get("verdict", "-")
    bad = baseline_invalid(f.id)
    if bad or not (d / "snapshot").exists():
        row["rescore"], row["note"] = "skipped", bad or "no snapshot/ (the injected IaC) in the run"
        return row
    wd = d / "rescore-combined"
    if wd.exists():
        shutil.rmtree(wd)
    iac, base = wd / "iac", wd / "baseline"
    shutil.copytree(d / "snapshot", iac)
    if (iac / ".git").exists():
        # The run's own git history: the engine finds the previous version itself, unless the run
        # was recorded with --healthy-ref release (then the same healthy commit it had live).
        base = healthy_dir(wd, iac, (read_json(d / "live.meta.json", {}) or {}).get("harness") or {})
    else:
        # A run from before Dec 15: no git history was kept, so the untouched app stands in (a hint).
        catalog.copy_app(f.app, base, f.iac)
        edited = {e["file"] for ph in f.phases for e in ph.get("edits", [])}
        for gen in [iac / "cdk.json", *iac.glob("Pulumi.*.yaml")]:
            if gen.exists() and gen.name not in edited:
                shutil.copy2(gen, base / gen.name)
    env, note = rescore_env(d)
    if base is not None:
        note = "; ".join(x for x in (note, "previous IaC: an untouched copy of the app (a hint)") if x)
    out = wd / "combined.json"
    meta = run_cctl(combined_cmd(f.symptom, iac, base, out), env, wd / "combined.log", min(a.cctl_timeout, 900))
    if not out.exists():
        row["rescore"], row["note"] = "error", f"exit {meta.get('exit_code')}; see {wd.name}/combined.log"
        return row
    fa = catalog.answered(f)
    peers = catalog.peers(fa)
    live_meta = read_json(d / "live.meta.json", {}) or {}
    trow = scorer.score_one(fa.data, read_json(out, {}),
                            {**live_meta, **meta, "mode": "live", "engine": "combined-rescore"}, peers)
    write_json(d / "combined-rescore.done.json", {"at": now_iso(), "verdict": trow["verdict"],
                                                  "classes": trow["classes"], "note": note, "row": trow})
    row["rescore"], row["classes"], row["note"] = trow["verdict"], trow["classes"], note
    row["seconds"] = meta.get("wall_seconds")
    return row


def cmd_rescore_combined(a) -> None:
    """Re-score saved runs with the combined engine, offline: no AWS, no model calls.
    Needs each run's snapshot/ and, for faults changed by hand, its diff-first.json."""
    fs = [f for f in select(a, answers=False) if (fdir(f.id) / "live.meta.json").exists()]
    if not fs:
        sys.exit(f"no saved runs under {RUNS} for that selection")
    rows = [rescore_combined_one(f, a) for f in fs]
    write_json(RUNS / "rescore-combined.json", {"at": now_iso(), "rows": rows})
    print(f"{'id':4} {'agent':8} {'trace':8} {'trace-late':10} {'combined(rescore)':18} classes / note")
    for r in rows:
        print(f"{r['id']:4} {r['agent']:8} {r['trace']:8} {r['trace-late']:10} {r['rescore']:18} "
              f"{r.get('classes') or ''} {r.get('note') or ''}")


ENGINE_FILES = (("old agent", "live.json"), ("trace", "trace.json"), ("combined", "combined.json"))


def engines_table(runs: Path, faults: list) -> tuple[str, dict]:
    """Every saved answer, every engine, scored again with today's scorer and put in its set:
    outage (the problem showed), drift only, control or unknown. Offline: reads files only."""
    rows, tally = [], {}
    for f in faults:
        d = runs / f.id
        meta = read_json(d / "live.meta.json", {}) or {}
        bad = ((read_json(d / "invalid.json", {}) or {}).get("reason", "invalid") if (d / "invalid.json").exists()
               else ("baseline_unhealthy" if meta.get("baseline_healthy") is False else None))
        f = catalog.answered(f)
        peers = catalog.peers(f)
        hf = (meta.get("harness") or {}).get("hint_free") is True
        row = {"id": f.id, "iac": f.iac, "set": "invalid" if bad else None, "hint_free": hf}
        for eng, fn in ENGINE_FILES:
            if bad or not (d / fn).exists():
                row[eng] = "-"
                continue
            r = scorer.score_one(f.data, read_json(d / fn, {}), {**meta, "mode": "live", "engine": eng}, peers)
            row["set"] = r["set"]
            row[eng] = r["verdict"]
            for key in (r["set"], *([f"{r['set']} (hint-free)"] if hf else [])):
                t = tally.setdefault(key, {}).setdefault(eng, {"pass": 0, "n": 0})
                t["n"] += 1
                t["pass"] += r["verdict"] == "PASS"
        rows.append(row)
    names = [e for e, _ in ENGINE_FILES]
    n_hf = sum(1 for r in rows if r["hint_free"])
    L = [("Each engine's saved answers, scored again. Only the outage set (the problem showed before cctl ran) is "
          "an accuracy number; the other sets are listed apart."),
         (f"Hint-free runs: {n_hf} of {len(rows)}. Only the (hint-free) rows are a clean test. The other runs gave "
          "the engines an untouched copy of the app as the previous IaC, a symptom that says what changed, a fault "
          "the combined engine's rules were written with in view, or cctl code changed since the freeze."), "",
         "| Set | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for st in ("outage (hint-free)", "outage", "drift_only (hint-free)", "drift_only", "control (hint-free)",
               "control", "unknown"):
        if st in tally:
            L.append(f"| {st} | " + " | ".join(
                f"{tally[st][e]['pass']}/{tally[st][e]['n']}" if e in tally[st] else "-" for e in names) + " |")
    L += ["", "| Fault | Tool | Set | Hint-free | " + " | ".join(names) + " |",
          "|---|---|---|---|" + "---|" * len(names)]
    for r in rows:
        L.append(f"| {r['id']} | {r['iac']} | {r['set'] or '-'} | {'yes' if r['hint_free'] else 'no'} | "
                 + " | ".join(r[e] for e in names) + " |")
    return "\n".join(L) + "\n", {"rows": rows, "tally": tally}


def cmd_engines(a) -> None:
    fs = [f for f in select(a) if (fdir(f.id) / "live.meta.json").exists()]
    if not fs:
        sys.exit(f"no saved runs under {RUNS} for that selection")
    md, data = engines_table(RUNS, fs)
    write_json(RUNS / "engines.json", {"at": now_iso(), **data})
    (RUNS / "engines.md").write_text(md, encoding="utf-8")
    print(md)


def cmd_models(a) -> None:
    """Model swap: replay the same recordings with each model in --models."""
    models = modelswap.parse_models(a.models)
    fs = [f for f in select(a, answers=False) if (fdir(f.id) / "done.json").exists()]
    if not fs:
        sys.exit("nothing recorded yet for that selection (run `record` first, or copy runs/ from the machine that did)")
    est = modelswap.estimate(RUNS, [f.id for f in fs], models, a.runs, modelswap.parse_prices(a.price),
                             modelswap.parse_tokens(a.assume_tokens))
    print(modelswap.estimate_md(est))
    if not a.yes:
        sys.exit("not run: this spends model money. Check the estimate above, then rerun with --yes.")
    from concurrent.futures import ThreadPoolExecutor  # noqa: PLC0415
    jobs = [(f, i, m) for m in models for i in range(1, a.runs + 1) for f in fs]
    log(f"model swap: {len(fs)} faults x {a.runs} runs x {len(models)} models")
    with ThreadPoolExecutor(max_workers=max(1, a.jobs)) as ex:
        list(ex.map(lambda j: replay_one(j[0], j[1], a, j[2]), jobs))
    cmd_compare(a)


def cmd_cost(a) -> None:
    """Estimate a model swap's cost from recorded usage, without running anything."""
    models = modelswap.parse_models(a.models)
    ids = [f.id for f in select(a, answers=False)]
    est = modelswap.estimate(RUNS, ids, models, a.runs, modelswap.parse_prices(a.price),
                             modelswap.parse_tokens(a.assume_tokens))
    print(modelswap.estimate_md(est))


def cmd_compare(a) -> None:
    """Score each swapped model side by side, on the same faults and recordings."""
    models = modelswap.parse_models(a.models)
    md, data = modelswap.compare(RUNS, models, getattr(a, "split", None))
    write_json(RUNS / "model-swap.json", data)
    (RUNS / "model-swap.md").write_text(md, encoding="utf-8")
    print(md)


def cmd_score(a) -> None:
    rows = scorer.collect(RUNS, getattr(a, "split", None), getattr(a, "mode", None))
    if not rows:
        sys.exit(f"no results under {RUNS}")
    agg = scorer.aggregate(rows, exclude_low_fidelity=not getattr(a, "keep_low_fidelity", False))
    write_json(RUNS / "scorecard.json", {"aggregate": agg, "runs": rows})
    md = scorer.report_md(rows, agg)
    (RUNS / "scorecard.md").write_text(md, encoding="utf-8")
    print(md)


def tagged_leftovers(run: str | None = None) -> list[str]:
    import boto3  # noqa: PLC0415
    tag = boto3.client("resourcegroupstaggingapi", region_name=REGION)
    filt = [{"Key": "project", "Values": [PROJECT_TAG]}]
    if run:
        filt.append({"Key": "eval_run", "Values": [run]})
    arns: list[str] = []
    for page in tag.get_paginator("get_resources").paginate(TagFilters=filt):
        arns += [m["ResourceARN"] for m in page["ResourceTagMappingList"]]
    return [x for x in arns if not _ecs_inactive(x)]


def _ecs_inactive(arn: str) -> bool:
    """ECS keeps deleted clusters and services, and deregistered task definitions, as
    INACTIVE, and the tagging API still lists them. They cost nothing and aren't leftovers."""
    if not arn.startswith("arn:aws:ecs:"):
        return False
    import boto3  # noqa: PLC0415
    ecs = boto3.client("ecs", region_name=REGION)
    kind, _, rest = arn.split(":", 5)[5].partition("/")
    try:
        if kind == "cluster":
            got = ecs.describe_clusters(clusters=[arn])["clusters"]
        elif kind == "service":
            got = ecs.describe_services(cluster=rest.split("/")[0], services=[arn])["services"]
        elif kind == "task-definition":
            got = [ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]]
        else:
            return False
    except Exception:  # noqa: BLE001
        return False
    return bool(got) and all(g.get("status") in ("INACTIVE", "DELETE_IN_PROGRESS") for g in got)


def cmd_teardown(a) -> None:
    for d in sorted(RUNS.glob("*/state.json")):
        st = read_json(d, {}) or {}
        fid = d.parent.name
        if st.get("oob"):
            cleanup_oob(fid, st["oob"])
        if st.get("stage") in ("deploying", "deployed", "destroying"):
            iac = Path(st.get("iac") or d.parent / "iac")
            tool = st.get("tool") or "terraform"
            log(f"{fid}: destroying {st.get('prefix')} ({tool})")
            if tool == "terraform":
                try:
                    tf(iac, "init", "-input=false", "-no-color", logf=d.parent / "terraform.log")
                except RuntimeError:
                    pass
            destroy(fid, iac, st.get("prefix", ""), deploy_log(d.parent, tool), tool, st.get("app") or "")
    time.sleep(5)
    left = tagged_leftovers()
    if left:
        log("still tagged project=cctl-evalset (the tagging API can lag a few minutes; rerun to recheck):")
        for x in left:
            log(f"  {x}")
    else:
        log("clean: nothing tagged project=cctl-evalset")


def cmd_status(a) -> None:
    for f in catalog.load(set=getattr(a, "set", None) or "all", answers=False):
        d = fdir(f.id)
        st = (read_json(d / "state.json", {}) or {}).get("stage", "-")
        done = read_json(d / "done.json")
        skipped = read_json(d / "skipped.json")
        reps = len(list((d / "replay").glob("*/result.json"))) if (d / "replay").exists() else 0
        bad = baseline_invalid(f.id)
        live = "INVALID" if bad else (done["verdict"] if done else ("skipped" if skipped else "-"))
        print(f"{f.id:4} {f.app:9} stage={st:10} live={live:8} replays={reps}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["list", "validate", "emulate", "preflight", "record", "replay", "score", "teardown", "status",
                                        "cost", "models", "compare", "rescore-combined", "engines"])
    ap.add_argument("ids", nargs="*", help="fault ids (default: all in the selection)")
    ap.add_argument("--app", action="append", choices=["orders", "worker", "pipeline"])
    ap.add_argument("--split", choices=["tune", "holdout"])
    ap.add_argument("--set", choices=list(catalog.SETS),
                    help="which faults: main (catalog/, the default), blind (blind/catalog/, b01-b10, written without "
                         "seeing the combined engine; answers stay sealed until scoring) or all")
    ap.add_argument("--healthy-ref", choices=list(HEALTHY_REFS), default="prev",
                    help="record: what the engines take as the last healthy IaC. prev (default): the previous commit "
                         "(HEAD~1), as cctl assumes for a user. release: the commit deployed while the app was "
                         "still healthy, so a bad change that isn't the newest commit (b06, b09) is in view too")
    ap.add_argument("--mode", choices=["live", "replay"], help="score: only live or only replay results")
    ap.add_argument("--runs", type=int, default=3, help="replay: runs per fault")
    ap.add_argument("--jobs", type=int, default=1, help="replay: runs in parallel")
    ap.add_argument("--force", action="store_true", help="redo faults/runs that already have results")
    ap.add_argument("--keep", action="store_true", help="record: leave the stack deployed (debugging)")
    ap.add_argument("--with-trace", action="store_true",
                    help="record: also run the trace engine (--engine trace) on the same incident, before today's agent")
    ap.add_argument("--with-combined", action="store_true",
                    help="record: also run the combined engine (--engine combined) before and after today's agent")
    ap.add_argument("--no-sweep", action="store_true")
    ap.add_argument("--no-guard", action="store_true", help="replay: don't block live AWS reads")
    ap.add_argument("--no-terraform", action="store_true", help="validate: skip terraform validate/fmt")
    ap.add_argument("--skip-tool", action="append", choices=list(catalog.IAC_TOOLS),
                    help="validate: skip that tool's check (e.g. no Node for CDK synth)")
    ap.add_argument("--iac", choices=list(catalog.IAC_TOOLS),
                    help="run the selected faults on this IaC tool instead of the one each is assigned "
                         "(faults without that port are skipped)")
    ap.add_argument("--keep-low-fidelity", action="store_true")
    ap.add_argument("--allow-account-wide", action="store_true",
                    help="record: also run faults that affect the whole AWS account (b04 fills its Lambda "
                         "concurrency for about 20 minutes); without it they are skipped")
    ap.add_argument("--baseline", type=int, default=240, help="record: seconds of healthy traffic before the fault")
    ap.add_argument("--allow-unhealthy-baseline", action="store_true",
                    help="record: inject and run cctl even if the app isn't healthy first (debugging only; "
                         "the run is still left out of scoring)")
    ap.add_argument("--warmup-max", type=int, default=480, help="record: max seconds to wait for the symptom")
    ap.add_argument("--cctl-timeout", type=int, default=1200)
    ap.add_argument("--history", choices=list(hintfree.HISTORY_MODES), default="plain",
                    help="record: how the engines find the IaC's previous version. plain (default): the test IaC "
                         "is a git repo, one commit per deploy, and they use HEAD~1 as for a user. busy: the same "
                         "plus a later commit that deploys nothing, so the bad change isn't the newest. copy: the "
                         "old way, an untouched copy of the app (a hint; the run is marked not hint-free)")
    ap.add_argument("--engine", choices=["spg", "today"], default="spg",
                    help="record/replay: which engine picks cctl's fix (spg also runs today's step to compare)")
    ap.add_argument("--port", type=int, help="emulate: emulator port (default: a free one)")
    ap.add_argument("--models", default="", help="cost/models/compare: comma-separated model ids to swap in")
    ap.add_argument("--price", action="append", default=[],
                    help="cost/models: MODEL=IN,OUT[,CACHE_READ,CACHE_WRITE] USD per million tokens (cctl ships no price list)")
    ap.add_argument("--assume-tokens", default="",
                    help="cost/models: IN,OUT tokens per fault run when no recorded usage exists, e.g. 250000,15000")
    ap.add_argument("--swap-log-model", action="store_true", help="models: also swap the log-summary model")
    ap.add_argument("--yes", action="store_true", help="models: actually run (it spends model money)")
    a = ap.parse_args()
    if a.command == "validate":
        return cmd_validate(a)
    if a.command == "emulate":
        return cmd_emulate(a)
    {"list": cmd_list, "preflight": cmd_preflight, "record": cmd_record, "replay": cmd_replay,
     "score": cmd_score, "teardown": cmd_teardown, "status": cmd_status,
     "cost": cmd_cost, "models": cmd_models, "compare": cmd_compare,
     "rescore-combined": cmd_rescore_combined, "engines": cmd_engines}[a.command](a)
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Fault catalog: load, check and apply the faults in catalog/*.json.

A fault is a list of phases. Each phase applies Terraform edits (exact text
replacements in the app's .tf files) and/or out-of-band AWS actions, or
reverts every edit made so far. Edits are applied to a per-fault working copy
of the app, never to the files in this repo.
"""
from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
APPS = HERE / "apps"
CATALOG = HERE / "catalog"

KINDS = {
    "control", "iam", "config", "network", "drift", "timeouts", "limits", "throttling",
    "multi-fault", "red-herring", "stale-incident", "delayed-telemetry", "silent", "deploy-noise",
}
SPLITS = {"tune", "holdout"}
AWS_ACTIONS = {
    "orders": {"disable_event_source_mapping", "set_lambda_env", "set_stage_throttle"},
    "worker": {"delete_route", "set_service_count"},
    "pipeline": {"disable_rule", "put_function_concurrency"},
}
GT_FAULT_KEYS = {"id", "root_cause_all", "localize_any", "iac_resources", "fix_remove_any", "fix_add_any", "wrong_fix_any", "fix_add_may_match_injected"}


class CatalogError(ValueError):
    pass


@dataclass
class Fault:
    app: str
    data: dict

    def __getattr__(self, k):
        try:
            return self.data[k]
        except KeyError:
            raise AttributeError(k) from None

    @property
    def gt(self) -> dict:
        return self.data["ground_truth"]


def load(apps: list[str] | None = None, split: str | None = None, ids: list[str] | None = None) -> list[Fault]:
    out = []
    for path in sorted(CATALOG.glob("*.json")):
        cfg = json.loads(path.read_text(encoding="utf-8"))
        app = cfg["app"]
        if apps and app not in apps:
            continue
        for f in cfg["faults"]:
            if split and f.get("split") != split:
                continue
            if ids and f["id"] not in ids:
                continue
            out.append(Fault(app, f))
    return out


# Files the apps deploy as text. A Windows checkout with core.autocrlf=true turns
# them into CRLF, and a CRLF shell script fails in a Linux container
# ("set: -\r: invalid option") before the fault is ever injected.
TEXT_SUFFIXES = {".sh", ".tf", ".tfvars", ".py", ".json", ".yaml", ".yml", ".txt", ".md", ".hcl", ".tpl", ".asl"}


def normalize_eol(root: Path) -> list[str]:
    """Rewrite CRLF as LF in every text file under root. Returns the files changed."""
    changed = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in TEXT_SUFFIXES:
            continue
        raw = p.read_bytes()
        if b"\r\n" in raw:
            p.write_bytes(raw.replace(b"\r\n", b"\n"))
            changed.append(str(p.relative_to(root)))
    return changed


def copy_app(app: str, dest: Path) -> Path:
    """Copy an app's Terraform (no state, no build output) to dest, with LF line endings,
    so what deploys is byte-for-byte the same on Windows and Linux."""
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(APPS / app, dest, ignore=shutil.ignore_patterns(
        ".terraform", ".build", "*.tfstate", "*.tfstate.*", ".terraform.lock.hcl"))
    normalize_eol(dest)
    return dest


_NAME_ATTR = re.compile(r'^\s*(?:name|function_name|family|alarm_name|bucket)\s*=\s*"[^"$]*\$\{var\.prefix\}-([a-z0-9][a-z0-9-]*?)-?(?:\$\{[^"]*)?"',
                        re.M)


def deployed_names(iac_resources: list[str], app: str | None = None) -> list[str]:
    """The name suffix each IaC resource deploys under ("${var.prefix}-<suffix>"), read from
    the app's Terraform. Lets the scorer accept the deployed name (cctl-ev-p03-ab12-enrich)
    as naming the resource, the same as aws_lambda_function.enrich."""
    want = set(iac_resources)
    out: list[str] = []
    for d in ([APPS / app] if app else sorted(p for p in APPS.iterdir() if p.is_dir())):
        for tf in sorted(d.glob("*.tf")):
            text = tf.read_bytes().decode("utf-8").replace("\r\n", "\n")
            for m in re.finditer(r'^resource\s+"([\w-]+)"\s+"([\w-]+)"\s*\{(.*?)^\}', text, re.M | re.S):
                if f"{m.group(1)}.{m.group(2)}" not in want:
                    continue
                n = _NAME_ATTR.search(m.group(3))
                if n and n.group(1) not in out:
                    out.append(n.group(1))
    return out


def apply_edits(root: Path, edits: list[dict]) -> list[tuple[str, str]]:
    """Apply edits in order. Each 'before' must occur exactly once at the time it is applied.

    Returns (file, original_text) for each touched file, first time only, so the
    caller can revert. Line endings are normalized to LF before matching so a
    Windows checkout (CRLF) behaves the same as Linux.
    """
    originals: dict[str, str] = {}
    for e in edits:
        p = root / e["file"]
        raw = p.read_bytes().decode("utf-8")
        originals.setdefault(e["file"], raw)
        text = raw.replace("\r\n", "\n")
        n = text.count(e["before"])
        if n != 1:
            raise CatalogError(f"{e['file']}: edit anchor found {n} times (need exactly 1): {e['before'][:60]!r}")
        p.write_bytes(text.replace(e["before"], e["after"], 1).encode("utf-8"))
    return list(originals.items())


def revert(root: Path, originals: list[tuple[str, str]]) -> None:
    for name, raw in originals:
        (root / name).write_bytes(raw.encode("utf-8"))


def all_edits(fault: Fault) -> list[dict]:
    return [e for ph in fault.phases for e in ph.get("edits", [])]


def final_edits(fault: Fault) -> list[dict]:
    """Edits in effect at the end of the fault (after the last revert)."""
    eff: list[dict] = []
    for ph in fault.phases:
        if ph.get("revert"):
            eff = []
        eff += ph.get("edits", [])
    return eff


def check_fault(fault: Fault) -> list[str]:
    """Static checks that need no Terraform or AWS. Returns problems."""
    d, gt, errs = fault.data, fault.data.get("ground_truth", {}), []
    for k in ("id", "name", "split", "kinds", "title", "phases", "load", "symptom", "ground_truth"):
        if k not in d:
            errs.append(f"missing {k}")
    if errs:
        return errs
    if d["split"] not in SPLITS:
        errs.append(f"split {d['split']!r} not in {sorted(SPLITS)}")
    bad = set(d["kinds"]) - KINDS
    if bad:
        errs.append(f"unknown kinds {sorted(bad)}")
    is_control = "control" in d["kinds"]
    if is_control != bool(gt.get("expect_no_fault")):
        errs.append("control faults (and only they) set expect_no_fault")
    if not is_control and not gt.get("faults"):
        errs.append("no ground-truth faults")
    if not is_control and not d["phases"]:
        errs.append("no phases")
    for ph in d["phases"]:
        for a in ph.get("aws", []):
            if a["action"] not in AWS_ACTIONS.get(fault.app, set()):
                errs.append(f"aws action {a['action']} not supported by the {fault.app} driver")
        if ph.get("revert") and (ph.get("edits") or ph.get("aws")):
            errs.append("a revert phase can't also edit")
    has_edit = bool(final_edits(fault))
    has_aws = any(ph.get("aws") for ph in d["phases"])
    if gt.get("expect_no_iac_change") and has_edit:
        errs.append("expect_no_iac_change but the final state has Terraform edits")
    if has_aws and not has_edit and not gt.get("expect_no_iac_change"):
        errs.append("out-of-band only fault should set expect_no_iac_change")
    for gf in gt.get("faults", []):
        extra = set(gf) - GT_FAULT_KEYS
        if extra:
            errs.append(f"ground truth {gf.get('id')}: unknown keys {sorted(extra)}")
        if not gf.get("root_cause_all") or not gf.get("iac_resources"):
            errs.append(f"ground truth {gf.get('id')}: needs root_cause_all and iac_resources")
        if has_edit and not gt.get("expect_no_iac_change") and not (gf.get("fix_add_any") or gf.get("fix_remove_any")):
            errs.append(f"ground truth {gf.get('id')}: needs fix_add_any or fix_remove_any")
        for k in ("root_cause_all", "localize_any", "fix_remove_any", "fix_add_any", "wrong_fix_any"):
            for rx in gf.get(k, []):
                try:
                    re.compile(rx, re.I)
                except re.error as e:
                    errs.append(f"ground truth {gf.get('id')}.{k}: bad regex {rx!r}: {e}")
    for k in ("red_herring_regex", "no_fault_regex"):
        if gt.get(k):
            try:
                re.compile(gt[k], re.I)
            except re.error as e:
                errs.append(f"{k}: {e}")
    for dc in gt.get("decoys", []):
        for rx in dc.get("root_cause_all", []):
            re.compile(rx, re.I)
    return errs


def check_edits(fault: Fault, work: Path) -> list[str]:
    """Apply every phase's edits to a scratch copy: anchors unique, revert exact,
    removal regexes match the injected text and addition regexes don't match it."""
    errs = []
    root = copy_app(fault.app, work)
    healthy = {p.name: p.read_text(encoding="utf-8") for p in root.glob("*.tf")}
    originals: list[tuple[str, str]] = []
    try:
        for ph in fault.phases:
            if ph.get("revert"):
                revert(root, originals)
                originals = []
                continue
            if ph.get("edits"):
                got = apply_edits(root, ph["edits"])
                seen = {n for n, _ in originals}
                originals += [(n, t) for n, t in got if n not in seen]
    except CatalogError as e:
        return [str(e)]
    injected = "\n".join(p.read_text(encoding="utf-8") for p in root.glob("*.tf")).lower()
    touched = "\n".join(e["after"] for e in final_edits(fault)).lower()
    for gf in fault.gt.get("faults", []):
        if not gf.get("fix_add_may_match_injected"):
            for rx in gf.get("fix_add_any", []):
                if touched.strip() and re.search(rx, touched, re.I):
                    errs.append(f"{gf['id']}: fix_add_any {rx!r} already matches the injected change")
        rem = gf.get("fix_remove_any", [])
        if rem and final_edits(fault) and not any(re.search(rx, injected, re.I) for rx in rem):
            errs.append(f"{gf['id']}: no fix_remove_any regex matches the injected files")
    revert(root, originals)
    after = {p.name: p.read_text(encoding="utf-8") for p in root.glob("*.tf")}
    if after != healthy:
        errs.append("revert did not restore the healthy files exactly")
    return errs


def injected_copy(fault: Fault, work: Path) -> Path:
    """A copy of the app with the fault's final edits applied (what a deploy would ship)."""
    root = copy_app(fault.app, work)
    apply_edits(root, final_edits(fault))
    return root


def terraform_check(root: Path, tf: str = "terraform", env: dict | None = None) -> list[str]:
    """terraform init (no backend) + validate + fmt -check in root."""
    import os
    import subprocess

    e = dict(os.environ, **(env or {}))
    e.setdefault("CHECKPOINT_DISABLE", "1")
    errs = []
    for args in (["init", "-backend=false", "-input=false", "-no-color"], ["validate", "-no-color"], ["fmt", "-check", "-diff", "-no-color"]):
        r = subprocess.run([tf, *args], cwd=root, env=e, capture_output=True, text=True)
        if r.returncode != 0:
            errs.append(f"terraform {args[0]} failed:\n{(r.stdout + r.stderr)[-1500:]}")
            break
    return errs

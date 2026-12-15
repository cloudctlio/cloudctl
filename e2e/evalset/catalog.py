"""Fault catalog: load, check and apply the faults in catalog/*.json.

A fault is a list of phases. Each phase applies IaC edits (exact text
replacements in the app's IaC files) and/or out-of-band AWS actions, or
reverts every edit made so far. Edits are applied to a per-fault working copy
of the app, never to the files in this repo.

Every app exists in four IaC tools: Terraform (apps/<app>/) and CloudFormation,
AWS CDK (Python) and Pulumi (Python) under ports/<tool>/<app>/. All four deploy the
same resources under the same names. A fault's "iac" says which tool it runs on
(default terraform). Its Terraform edits and ground truth are always there; a fault
that runs on another tool also has "ports": {"<tool>": {"phases": [...], "ground_truth":
{"<fault id>": {...}}}} with that tool's own edits, resource addresses and fix regexes.
load() hands out faults already resolved to the tool they run on.

Blind faults (blind/catalog/*.json, ids b01-b10) were written without seeing the combined
engine's code, rules or results. Their answers (split, kinds, title, ground truth, and each
port's ground truth) are kept apart in blind/sealed/answers.json. load(set="blind",
answers=False) hands out a fault with no answers at all, for recording; answered(fault)
merges the sealed answers in for scoring, after every engine has run.
"""
from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

import hintfree

HERE = Path(__file__).resolve().parent
APPS = HERE / "apps"
CATALOG = HERE / "catalog"
BLIND = HERE / "blind"
BLIND_CATALOG = BLIND / "catalog"
SEALED_KEY = BLIND / "sealed" / "answers.json"
SETS = ("main", "blind", "all")

KINDS = {
    "control", "iam", "config", "network", "drift", "timeouts", "limits", "throttling",
    "multi-fault", "red-herring", "stale-incident", "delayed-telemetry", "silent", "deploy-noise",
}
SPLITS = {"tune", "holdout"}
AWS_ACTIONS = {
    "orders": {"disable_event_source_mapping", "set_lambda_env", "set_stage_throttle", "hog_account_concurrency"},
    "worker": {"delete_route", "set_service_count", "send_job_burst"},
    "pipeline": {"disable_rule", "put_function_concurrency", "start_extra_uploads"},
}
# fix_alternatives: other fixes that are just as right, each {"fix_remove_any": [...], "fix_add_any": [...]}.
# optional_fix_any: for a fault with no IaC change, an IaC change that is still a fair fix (more
# capacity for a traffic burst); the ground truth then sets iac_change_optional.
GT_FAULT_KEYS = {"id", "root_cause_all", "localize_any", "iac_resources", "fix_remove_any", "fix_add_any",
                 "wrong_fix_any", "fix_add_may_match_injected", "tf_resources", "fix_alternatives",
                 "optional_fix_any"}
IAC_TOOLS = ("terraform", "cloudformation", "cdk", "pulumi")
PORTS = HERE / "ports"
# Per-fault keys a port may set for a ground-truth fault. localize_any is added to the
# Terraform list (naming the deployed resource works in any tool); the rest replace it.
PORT_GT_REPLACE = ("iac_resources", "fix_remove_any", "fix_add_any", "wrong_fix_any", "fix_add_may_match_injected",
                   "fix_alternatives", "optional_fix_any")


class CatalogError(ValueError):
    pass


@dataclass
class Fault:
    app: str
    data: dict
    raw: dict | None = None     # the catalog entry before it was resolved to one IaC tool

    def __getattr__(self, k):
        try:
            return self.data[k]
        except KeyError:
            raise AttributeError(k) from None

    @property
    def gt(self) -> dict:
        return self.data["ground_truth"]

    @property
    def iac(self) -> str:
        return self.data.get("iac") or "terraform"


def resolve(data: dict, iac: str | None = None) -> dict:
    """The fault as it runs on one IaC tool (default: the tool the catalog assigns it).

    Phases keep their AWS actions, reverts and waits; their edits become the tool's own.
    Each ground-truth fault keeps its Terraform addresses as tf_resources (the scorer reads
    the deployed names from them) and takes the tool's addresses and fix regexes."""
    import copy  # noqa: PLC0415

    tool = iac or data.get("iac") or "terraform"
    if tool not in IAC_TOOLS:
        raise CatalogError(f"{data.get('id')}: unknown IaC tool {tool!r}")
    out = copy.deepcopy(data)
    ports = out.pop("ports", {}) or {}
    out["iac"] = tool
    out["resolved"] = True
    gt = out.get("ground_truth", {})
    for gf in gt.get("faults", []):
        gf.setdefault("tf_resources", list(gf.get("iac_resources", [])))
    if tool == "terraform":
        return out
    port = ports.get(tool)
    if port is None:
        if any(ph.get("edits") for ph in out.get("phases", [])) or gt.get("faults"):
            raise CatalogError(f"{data.get('id')}: no {tool} port (its edits and ground truth are Terraform only)")
        return out
    pphases = port.get("phases") or [{} for _ in out.get("phases", [])]
    if len(pphases) != len(out.get("phases", [])):
        raise CatalogError(f"{data.get('id')}: the {tool} port has {len(pphases)} phases, the fault has "
                           f"{len(out.get('phases', []))}")
    for ph, pp in zip(out.get("phases", []), pphases):
        if ph.get("edits") or pp.get("edits"):
            ph["edits"] = pp.get("edits", [])
            if not ph["edits"]:
                ph.pop("edits")
    for gf in gt.get("faults", []):
        over = (port.get("ground_truth") or {}).get(gf["id"], {})
        for k in PORT_GT_REPLACE:
            if k in over:
                gf[k] = over[k]
        gf["localize_any"] = list(gf.get("localize_any", [])) + list(over.get("localize_any", []))
    if port.get("blamed_resource"):
        gt["blamed_resource"] = port["blamed_resource"]
    return out


def sealed_answers() -> dict:
    """The blind faults' answer key, by fault id. Harness only: no engine reads it."""
    if not SEALED_KEY.exists():
        return {}
    return json.loads(SEALED_KEY.read_text(encoding="utf-8")).get("faults", {})


def merge_answers(visible: dict, key: dict) -> dict:
    """A blind fault with its sealed answers put back: what the main catalog's faults carry."""
    import copy  # noqa: PLC0415

    out = copy.deepcopy(visible)
    for k in ("split", "kinds", "tags", "title", "ground_truth"):
        if k in key:
            out[k] = copy.deepcopy(key[k])
    for tool, pgt in (key.get("ports_ground_truth") or {}).items():
        out.setdefault("ports", {}).setdefault(tool, {})["ground_truth"] = copy.deepcopy(pgt)
    out["blind"] = True
    return out


def unanswered(visible: dict) -> dict:
    """A blind fault as the recorder sees it: what to deploy, break and watch for, and no answers.
    The title is its plain name; kinds and ground truth are empty until scoring."""
    import copy  # noqa: PLC0415

    out = copy.deepcopy(visible)
    out.update(title=out.get("name") or out["id"], kinds=[], split="holdout", ground_truth={},
               blind=True, answers_sealed=True)
    return out


def _entries(set_: str):
    if set_ not in SETS:
        raise CatalogError(f"unknown fault set {set_!r} (one of {SETS})")
    dirs = ([CATALOG] if set_ in ("main", "all") else []) + ([BLIND_CATALOG] if set_ in ("blind", "all") else [])
    for d in dirs:
        for path in sorted(d.glob("*.json")):
            cfg = json.loads(path.read_text(encoding="utf-8"))
            for f in cfg["faults"]:
                yield cfg["app"], f, d == BLIND_CATALOG


def load(apps: list[str] | None = None, split: str | None = None, ids: list[str] | None = None,
         iac: str | None = None, raw: bool = False, set: str = "main", answers: bool = True) -> list[Fault]:  # noqa: A002
    """Faults from catalog/*.json (set="main", the default), blind/catalog/*.json (set="blind")
    or both (set="all"), resolved to the IaC tool each runs on (iac= forces one tool for every
    fault that has it; raw=True leaves them unresolved). A blind fault comes with its sealed
    answers merged in, or with none at all when answers=False (for recording)."""
    out = []
    key = sealed_answers() if set in ("blind", "all") and answers else {}
    for app, f, blind in _entries(set):
        if apps and app not in apps:
            continue
        if blind:
            if answers and f["id"] not in key:
                raise CatalogError(f"{f['id']}: no answers in {SEALED_KEY.name}")
            f = merge_answers(f, key[f["id"]]) if answers else unanswered(f)
        if split and f.get("split") != split:
            continue
        if ids and f["id"] not in ids:
            continue
        out.append(Fault(app, f, f) if raw else Fault(app, resolve(f, iac), f))
    return out


def answered(fault: Fault) -> Fault:
    """The fault with its answers, resolved to the tool it ran on, for scoring. A main-catalog
    fault is returned as it is; a blind one gets its sealed answers merged in here, never earlier."""
    if not fault.data.get("answers_sealed"):
        return fault
    key = sealed_answers().get(fault.id)
    if key is None:
        raise CatalogError(f"{fault.id}: no answers in {SEALED_KEY.name}")
    visible = {k: v for k, v in (fault.raw or fault.data).items() if k not in ("answers_sealed",)}
    merged = merge_answers(visible, key)
    return Fault(fault.app, resolve(merged, fault.iac), merged)


def peers(fault: Fault) -> list[dict]:
    """The other faults of the same app, unresolved and with answers, for the scorer's
    "blamed another planted fault" check: the main catalog's for a main fault, the blind set's
    for a blind one."""
    return [x.data for x in load(apps=[fault.app], raw=True, set="blind" if fault.data.get("blind") else "main")]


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


_INLINE = re.compile(r"^([ \t]*)# @inline (src/[\w./-]+)[ \t]*$", re.M)


def render_inline(root: Path) -> list[str]:
    """CloudFormation ports keep Lambda code and the worker script in src/, and the template
    says where with a "# @inline src/<file>" line inside a YAML block scalar. Put each file's
    text there, indented like the marker, so the template deploys on its own."""
    done = []
    for tpl in sorted(root.glob("*.yaml")):
        text = tpl.read_text(encoding="utf-8")

        def put(m: re.Match) -> str:
            body = (root / m.group(2)).read_text(encoding="utf-8").replace("\r\n", "\n").rstrip("\n")
            done.append(m.group(2))
            return "\n".join((m.group(1) + line) if line.strip() else "" for line in body.split("\n"))

        new = _INLINE.sub(put, text)
        if new != text:
            tpl.write_text(new, encoding="utf-8")
    return done


def app_source(app: str, iac: str = "terraform") -> Path:
    return APPS / app if iac == "terraform" else PORTS / iac / app


def copy_app(app: str, dest: Path, iac: str = "terraform") -> Path:
    """Copy an app's IaC (no state, no build output) to dest, with LF line endings, so what
    deploys is byte-for-byte the same on Windows and Linux. Ports get the app's src/ next to
    them; a CloudFormation template gets that code inlined and then no src/ (the template
    is the whole app, as it would be in a real CloudFormation repo)."""
    if iac not in IAC_TOOLS:
        raise CatalogError(f"unknown IaC tool {iac!r}")
    if dest.exists():
        shutil.rmtree(dest)
    ignore = shutil.ignore_patterns(".terraform", ".build", "*.tfstate", "*.tfstate.*", ".terraform.lock.hcl",
                                    "cdk.out", "__pycache__", ".pulumi", "Pulumi.*.yaml")
    shutil.copytree(app_source(app, iac), dest, ignore=ignore)
    if iac != "terraform":
        shutil.copytree(APPS / app / "src", dest / "src", ignore=ignore)
    normalize_eol(dest)
    if iac == "cloudformation":
        render_inline(dest)
        shutil.rmtree(dest / "src")
    return dest


def iac_files(root: Path, iac: str = "terraform") -> dict[str, str]:
    """The IaC source files of a copied app (not its Lambda/container code), by name."""
    pats = {"terraform": ["*.tf"], "cloudformation": ["*.yaml", "*.yml", "*.json"],
            "cdk": ["*.py", "cdk.json"], "pulumi": ["*.py", "Pulumi.yaml"]}[iac]
    out = {}
    for pat in pats:
        for p in sorted(root.glob(pat)):
            out[p.name] = p.read_text(encoding="utf-8")
    return out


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
        errs.append("expect_no_iac_change but the final state has IaC edits")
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
        alts = gf.get("fix_alternatives", [])
        for alt in alts:
            if not isinstance(alt, dict) or set(alt) - {"fix_remove_any", "fix_add_any"} or not alt:
                errs.append(f"ground truth {gf.get('id')}: each fix_alternatives entry is "
                            "{fix_remove_any, fix_add_any}")
        if gf.get("optional_fix_any") and not gt.get("iac_change_optional"):
            errs.append(f"ground truth {gf.get('id')}: optional_fix_any needs iac_change_optional")
        if gt.get("iac_change_optional") and not gt.get("expect_no_iac_change"):
            errs.append("iac_change_optional only applies with expect_no_iac_change")
        rx_lists = [(k, gf.get(k, [])) for k in ("root_cause_all", "localize_any", "fix_remove_any", "fix_add_any",
                                                 "wrong_fix_any", "optional_fix_any")]
        rx_lists += [(f"fix_alternatives[{i}].{k}", alt.get(k, [])) for i, alt in enumerate(alts)
                     if isinstance(alt, dict) for k in ("fix_remove_any", "fix_add_any")]
        for k, rxs in rx_lists:
            for rx in rxs:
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
    # The symptom is all an engine is told: no word about a deploy or hand change, no changed part named.
    errs += [f"symptom {p}" for p in hintfree.symptom_problems(getattr(fault, "raw", None) or d)]
    return errs


def check_ports(data: dict) -> list[str]:
    """The fault's tool and ports are well formed, and it resolves on its own tool."""
    errs = []
    tool = data.get("iac") or "terraform"
    if tool not in IAC_TOOLS:
        return [f"iac {tool!r} not in {IAC_TOOLS}"]
    gt_ids = {g.get("id") for g in data.get("ground_truth", {}).get("faults", [])}
    for name, port in (data.get("ports") or {}).items():
        if name not in IAC_TOOLS or name == "terraform":
            errs.append(f"ports: {name!r} is not another IaC tool")
            continue
        if "phases" in port and len(port["phases"]) != len(data.get("phases", [])):
            errs.append(f"ports.{name}: {len(port['phases'])} phases, the fault has {len(data.get('phases', []))}")
        for gid, over in (port.get("ground_truth") or {}).items():
            if gid not in gt_ids:
                errs.append(f"ports.{name}.ground_truth: no fault {gid!r}")
            extra = set(over) - set(PORT_GT_REPLACE) - {"localize_any"}
            if extra:
                errs.append(f"ports.{name}.ground_truth.{gid}: unknown keys {sorted(extra)}")
            for k in ("localize_any", "fix_remove_any", "fix_add_any", "wrong_fix_any"):
                for rx in over.get(k, []):
                    try:
                        re.compile(rx, re.I)
                    except re.error as e:
                        errs.append(f"ports.{name}.ground_truth.{gid}.{k}: bad regex {rx!r}: {e}")
        for gid in gt_ids - set(port.get("ground_truth") or {}):
            errs.append(f"ports.{name}: no ground truth for fault {gid} (its iac_resources are Terraform addresses)")
    try:
        resolve(data)
    except CatalogError as e:
        errs.append(str(e))
    return errs


def check_edits(fault: Fault, work: Path) -> list[str]:
    """Apply every phase's edits to a scratch copy: anchors unique, revert exact,
    removal regexes match the injected text and addition regexes don't match it."""
    errs = []
    root = copy_app(fault.app, work, fault.iac)
    healthy = iac_files(root, fault.iac)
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
    injected = "\n".join(iac_files(root, fault.iac).values()).lower()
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
    after = iac_files(root, fault.iac)
    if after != healthy:
        errs.append("revert did not restore the healthy files exactly")
    return errs


def injected_copy(fault: Fault, work: Path) -> Path:
    """A copy of the app with the fault's final edits applied (what a deploy would ship)."""
    root = copy_app(fault.app, work, fault.iac)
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

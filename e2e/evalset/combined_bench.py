"""Offline check of the combined investigation on every catalog fault.

Runs with no model, no cloud account and no IaC binary:
  * each fault's edits are applied to a copy of its app, on the IaC tool the
    catalog gives it (and, with --all-terraform, on Terraform too); the
    untouched copy stands in for the IaC's previous version (git history);
  * hand-change faults get the live drift their driver action leaves, written
    out here because there is no live account. The changed setting is synthetic,
    but it goes through the same compare step live runs use, and the IaC side
    holds it only when the fault's IaC declares it (until Dec 15 the bench handed
    the drift straight to the engine, which hid a gap live runs had: p04);
  * the engine gets only the user's symptom, never the written root cause;
  * results are scored with the evalset scorer (score.py), the same one live
    runs use, and every source fix is checked with `git apply`.
  * --noise adds harmless changes (tags, a raised memory size, a longer log
    retention) as extra change records, to see whether they pull the answer away.

NOT AN ACCURACY NUMBER, live or otherwise: the faults were known when the need
rules were written, there is no telemetry, drift is synthetic and the previous
IaC is an untouched copy. It is a regression check for the frozen engine. Since
Dec 15 it no longer reads the answer key to place the synthetic drift.

    python e2e/evalset/combined_bench.py [--all-terraform] [--noise] [--out FILE] [--json FILE]
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent))

import catalog
import score

from cloudctl.debug.combined import investigate, to_result
from cloudctl.debug.spg.model import IAC_CHANGE, OUT_OF_BAND, Delta
from cloudctl.debug.trace import flowmap

# Terraform address of what each driver action touches, the setting it changes,
# and the value the IaC declares (None when the IaC leaves it unset).
_TF_FN = "aws_lambda_function.{}"


def _rows(act: str, args: dict, prefix: str) -> list[tuple[str, str, object, object]]:
    if act == "disable_event_source_mapping":
        return [("aws_lambda_event_source_mapping.worker", "enabled", True, False)]
    if act == "set_lambda_env":
        fn = _TF_FN.format(args["function_output"].replace("_function", ""))
        return [(fn, f"environment.variables.{k}", None, v.replace("{prefix}", prefix)) for k, v in args["vars"].items()]
    if act == "set_stage_throttle":
        return [("aws_apigatewayv2_stage.default", "default_route_settings.throttling_rate_limit", 30, args["rate"]),
                ("aws_apigatewayv2_stage.default", "default_route_settings.throttling_burst_limit", 60, args["burst"])]
    if act == "delete_route":
        return [("aws_route.internet", "(resource)", "exists", None)]
    if act == "set_service_count":
        return [("aws_ecs_service.worker", "desired_count", 1, args["count"])]
    if act == "disable_rule":
        return [("aws_cloudwatch_event_rule.uploads", "state", "ENABLED", "DISABLED")]
    if act == "put_function_concurrency":
        fn = _TF_FN.format(args["function_output"].replace("_function", ""))
        return [(fn, "reserved_concurrent_executions", None, args["reserved"])]
    return []


def _to_tool(tf_addr: str, fault, fm) -> str:
    """The tool's own address for a Terraform address: the node whose name and kind
    match. (Until Dec 15 this read the answer key's port mapping first.)"""
    if tf_addr in fm.nodes:
        return tf_addr
    rtype, name = tf_addr.split(".", 1)
    want = flowmap.norm_type(rtype)
    kind = re.split(r"[_.]", want)[-1]
    words = {w for w in re.split(r"[_\-]", name) if w}
    best = None
    for a, t in fm.rtypes.items():
        got = flowmap.norm_type(t)
        # Same type, or the same kind of resource under another tool's service name
        # (Terraform's apigatewayv2 stage is CDK's apigw stage).
        if got != want and re.split(r"[_.]", got)[-1] != kind:
            continue
        low = re.sub(r"([a-z])([A-Z])", r"\1 \2", a).lower()
        if words <= set(re.split(r"[^a-z0-9]+", low)):
            best = best or a
    return best or tf_addr


def _declared_value(fm, key: str):
    """What the IaC sets an environment variable to (a drift detector reads it from the deployed state)."""
    for t in fm.files.values():
        m = re.search(rf"""^\s*["']?{re.escape(key)}["']?\s*[:=]\s*(.+?)\s*,?\s*$""", t, re.MULTILINE)
        if m:
            return m.group(1)
    return None


def _nest(path: str, value) -> dict:
    out: dict = {}
    cur = out
    parts = path.split(".")
    for k in parts[:-1]:
        cur = cur.setdefault(k, {})
    cur[parts[-1]] = value
    return out


def drift_for(fault, fm) -> list[Delta]:
    """The drift a live run would report for the driver's hand change. Only the
    setting is synthetic: it goes through the same compare step live runs use
    (normalize.compare_configs), with the expected side holding the setting only
    when the fault's IaC declares it. So a setting the IaC leaves unset is seen
    only if the compare step itself catches it (the p04 gap), as live."""
    from cloudctl.debug.diff_first.normalize import compare_configs
    from cloudctl.debug.spg.fixgen import declares
    prefix = f"cctl-ev-{fault.id}"
    out = []
    for ph in fault.phases:
        for a in ph.get("aws", []):
            for addr, setting, before, after in _rows(a["action"], a.get("args", {}), prefix):
                tool_addr = _to_tool(addr, fault, fm)
                src = "live drift (synthetic: from the driver action, through the compare step)"
                if setting == "(resource)":
                    out.append(Delta(tool_addr, setting, before, after, OUT_OF_BAND, tool=fault.iac, source=src))
                    continue
                if before is None and setting.startswith("environment.variables."):
                    before = _declared_value(fm, setting.rsplit(".", 1)[1])
                body = (fm.decls.get(tool_addr) or {}).get("text") or ""
                expected = {"_id": tool_addr}
                if before is not None and declares(body, setting):
                    expected.update(_nest(setting, before))
                live = {"_id": tool_addr, **_nest(setting, after)}
                fields, _ = compare_configs(expected, live)
                for f in fields:
                    out.append(Delta(tool_addr, f["field"], f["expected"], f["live"], OUT_OF_BAND,
                                     tool=fault.iac, source=src))
    return out


def live_names_for(fm, prefix: str) -> list[str]:
    """The names the deploy gives resources, as the account would list them."""
    from cloudctl.debug.combined.needs import _LITERAL, norm_name
    out = set()
    for t in list(fm.files.values()) + [d.get("text") or "" for d in fm.decls.values()]:
        for m in _LITERAL.finditer(t):
            n = norm_name(m.group(2))
            if n.count("<p>") == 1 and " " not in n:
                out.add(n.replace("<p>", prefix))
    return sorted(out)


def noise_for(fm) -> list[Delta]:
    """Harmless changes: a raised memory size, a tag, a longer log retention."""
    out = []
    comp = [a for a, r in fm.nodes.items() if r == flowmap.COMPUTE]
    obs = [a for a, r in fm.nodes.items() if r == flowmap.OBSERVER]
    store = [a for a, r in fm.nodes.items() if r == flowmap.STORE]
    if comp:
        out.append(Delta(comp[0], "memory_size", 256, 1024, OUT_OF_BAND, source="noise"))
        out.append(Delta(comp[-1], "tags.owner", "team-a", "team-b", IAC_CHANGE, source="noise"))
    if obs:
        out.append(Delta(obs[0], "retention_in_days", 1, 14, IAC_CHANGE, source="noise"))
    if store:
        out.append(Delta(store[0], "tags.cost_center", None, "42", OUT_OF_BAND, source="noise"))
    return out


def apply_check(patch: str, inj: Path, base: Path, work: Path) -> dict | None:
    if not patch:
        return None
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(inj, work)
    subprocess.run(["git", "init", "-q"], cwd=work, check=True)
    pf = work.parent / (work.name + ".diff")
    pf.write_text(patch, encoding="utf-8")
    ok = subprocess.run(["git", "apply", str(pf)], cwd=work, capture_output=True).returncode == 0
    touched = {ln[6:].strip() for ln in patch.splitlines() if ln.startswith("+++ b/")}
    flat = lambda x: re.sub(r"[ \t]+", " ", x)
    same = ok and all(flat((work / t).read_text(encoding="utf-8")) == flat((base / t).read_text(encoding="utf-8"))
                      for t in touched if (base / t).exists())
    return {"applies": ok, "restores": same}


def run_one(fault, raw: dict, peers: list[dict], tmp: Path, noise: bool) -> dict:
    base = catalog.copy_app(fault.app, tmp / "base", fault.iac)
    inj = catalog.copy_app(fault.app, tmp / "inj", fault.iac)
    catalog.apply_edits(inj, catalog.final_edits(fault))
    fm = flowmap.from_source(inj)
    drift = drift_for(fault, fm)
    if noise:
        drift += noise_for(fm)
    v = investigate(inj, fault.symptom, baseline=base, drift=drift,
                    live_names=live_names_for(fm, f"cctl-ev-{fault.id}"))
    res = to_result(v, fm.rtypes)
    sc = score.score_one(fault.data, res, {"iac": fault.iac, "mode": "offline", "app": fault.app}, peers)
    return {"id": fault.id, "iac": fault.iac, "kinds": fault.kinds, "verdict": sc["verdict"],
            "classes": sc["classes"], "root_cause_ok": sc["root_cause_ok"], "fix_ok": sc.get("iac_fix_ok"),
            "resource_ok": sc.get("iac_resource_ok"), "drift_safe": sc["drift_safe"],
            "confidence": res["confidence"], "status": v.status,
            "causes": [f"{c.address} {c.deltas[0].setting} ({c.need.kind}, {c.need.level})" for c in v.causes],
            "changes": len(v.considered), "patch": apply_check(v.patch, inj, base, tmp / "apply"),
            "root_cause": res.get("root_cause", ""), "seconds": v.elapsed_s}


def run(all_tf: bool, noise: bool) -> list[dict]:
    rows = []
    variants = [None] + (["terraform"] if all_tf else [])
    for iac in variants:
        faults = catalog.load(iac=iac) if iac else catalog.load()
        by_app: dict[str, list[dict]] = {}
        for f in faults:
            by_app.setdefault(f.app, []).append(f.data)
        for f in faults:
            if iac and f.iac != iac:
                continue
            with tempfile.TemporaryDirectory() as t:
                try:
                    r = run_one(f, f.raw, by_app[f.app], Path(t), noise)
                except Exception as exc:  # noqa: BLE001
                    r = {"id": f.id, "iac": f.iac, "verdict": "ERROR", "classes": [repr(exc)[:200]]}
                r["variant"] = iac or "own tool"
                rows.append(r)
    return rows


def summary_md(rows: list[dict], noise: bool) -> str:
    out = ["# Combined investigation: offline check", "",
           "**NOT AN ACCURACY NUMBER.** A regression check only: the need rules were written with these faults in "
           "view, the bench writes each hand change itself (from the driver action) and hands the engine an "
           "untouched copy of the app as the previous IaC, and there is no telemetry. Hint-free numbers come only "
           "from `evalset.py engines` rows marked hint-free.", "",
           "No model, no cloud account, no IaC binary. The symptom only. Scored with e2e/evalset/score.py."
           + (" Noise: harmless extra changes added to every fault." if noise else ""), ""]
    for var in dict.fromkeys(r["variant"] for r in rows):
        sel = [r for r in rows if r["variant"] == var]
        faulty = [r for r in sel if r.get("kinds") and r["id"][1:] != "00"]
        ctrl = [r for r in sel if r["id"][1:] == "00"]
        p = sum(r["verdict"] == "PASS" for r in faulty)
        rc = sum(bool(r.get("root_cause_ok")) for r in faulty)
        fx = sum(bool(r.get("fix_ok")) for r in faulty)
        pa = [r for r in faulty if r.get("patch")]
        out += [f"## {var}", "",
                f"- Faults: {len(faulty)}. Pass: **{p}**. Right cause: {rc}. Right fix: {fx}.",
                f"- Source patches: {len(pa)}; apply with git: {sum(r['patch']['applies'] for r in pa)}; "
                f"file then matches the healthy one (spacing aside): {sum(r['patch']['restores'] for r in pa)}.",
                f"- Controls (no fault) passed: {sum(r['verdict'] == 'PASS' for r in ctrl)}/{len(ctrl)}.",
                "- Confidence on passes: " + ", ".join(f"{k} {sum(1 for r in faulty if r['verdict'] == 'PASS' and r.get('confidence') == k)}"
                                                       for k in ("HIGH", "MEDIUM", "LOW")),
                "", "| fault | tool | verdict | cause | fix | confidence | picked | misses |", "|---|---|---|---|---|---|---|---|"]
        for r in sel:
            out.append(f"| {r['id']} | {r['iac']} | {r['verdict']} | {'yes' if r.get('root_cause_ok') else 'no'} | "
                       f"{'yes' if r.get('fix_ok') else 'no'} | {r.get('confidence', '-')} | "
                       f"{'; '.join(r.get('causes') or [])[:110]} | {', '.join(r.get('classes') or [])} |")
        out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--all-terraform", action="store_true")
    ap.add_argument("--noise", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--json")
    a = ap.parse_args()
    rows = run(a.all_terraform, a.noise)
    md = summary_md(rows, a.noise)
    if a.out:
        Path(a.out).write_text(md, encoding="utf-8")
    if a.json:
        Path(a.json).write_text(json.dumps(rows, indent=1, default=str), encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

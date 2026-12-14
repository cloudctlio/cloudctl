"""`cloudctl debug --engine combined`: gather what can be read (the IaC, its
previous version, and the live config through today's drift step), run the
combined investigation, show the result. Read-only; no model is called.

Every input but the IaC itself is optional. What could not be read is listed
under "Couldn't read" and lowers the confidence; nothing has to be turned on in
the account."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path


def default_baseline(iac_root: str) -> tuple[str | None, str]:
    """The IaC's previous version: the commit before HEAD when the IaC is in git.
    (None, reason) when there is none."""
    try:
        top = subprocess.run(["git", "-C", iac_root, "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, timeout=10)
        if top.returncode != 0:
            return None, "the IaC root is not in git, so there is no previous version to compare with"
        prev = subprocess.run(["git", "-C", iac_root, "rev-parse", "--verify", "-q", "HEAD~1"],
                              capture_output=True, text=True, timeout=10)
        if prev.returncode != 0:
            return None, "the IaC repo has only one commit, so there is no previous version to compare with"
        return "HEAD~1", "compared the IaC with its previous commit (HEAD~1); pass --baseline for another"
    except Exception as exc:  # noqa: BLE001
        return None, f"git unavailable ({type(exc).__name__})"


def to_address(key: str, items: list[dict], nodes) -> str:
    """A drift item's resource key as the flow map names it, for any IaC tool:
    Terraform type.name, a CloudFormation/CDK stack/LogicalId, a Pulumi URN."""
    nodes = set(nodes or ())
    if key in nodes:
        return key
    for it in items:
        if it.get("resource_key") == key and it.get("resource_type", "").count("_") and it.get("resource_name"):
            a = f"{it['resource_type']}.{it['resource_name']}"
            if a in nodes or not nodes:
                return a
    for cand in (key.rsplit("::", 1)[-1], key.rsplit("/", 1)[-1], key.rsplit(".", 1)[-1]):
        if cand in nodes:
            return cand
    return key


def live_drift(account: str | None, region: str | None, iac_root: str, nodes=None, unread: list | None = None
               ) -> tuple[list, list[str], str | None]:
    """Live config vs the IaC, from today's drift step (diff_first). Returns
    (drift deltas, live resource names, the reason it couldn't be read or None).
    IaC resources whose live config couldn't be read are appended to ``unread``."""
    from cloudctl.debug.diff_first.run import run_for_agent  # noqa: PLC0415
    from cloudctl.debug.spg.live import from_diff_first  # noqa: PLC0415
    df = run_for_agent(account, region or "us-east-1", iac_root)
    if df.get("error"):
        return [], [], df["error"]

    def addr(key: str) -> str:
        return to_address(key, df.get("drift") or [], nodes)
    stats = df.get("drift_stats") or {}
    if unread is not None:
        unread.extend(addr(k) for k in stats.get("unreadable_keys") or [])
    names = sorted({str(it.get("resource_name")) for it in df.get("drift") or [] if it.get("resource_name")})
    why = None if stats.get("compared") else (
        df.get("expected_unavailable") or None)
    return from_diff_first(df.get("drift") or [], addr), names, why


def run_from_cli(issue: str, account: str | None, region: str | None, iac_root: str | None,
                 baseline: str | None, json_out: str | None, console, live: bool = True) -> dict:
    from cloudctl.debug.combined import investigate, to_result
    from cloudctl.debug.trace.flowmap import from_source

    if not iac_root:
        console.print("[red]--engine combined needs --iac-root (or CLOUDCTL_IAC_ROOT): it maps the request path "
                      "and reads the changes from your IaC.[/red]")
        return {}
    notes: list[str] = []
    baseline = baseline or os.environ.get("CLOUDCTL_SPG_BASELINE", "").strip() or None
    if not baseline:
        baseline, why = default_baseline(iac_root)
        notes.append(why)
    drift, names, unread = [], [], []
    if live:
        console.print("[dim]  reading the live config and comparing it with the IaC[/dim]")
        drift, names, why = live_drift(account, region, iac_root, from_source(iac_root).nodes, unread)
        if why:
            notes.append(f"live config not compared with the IaC: {why}")
    console.print(f"\n[bold]Investigating:[/bold] {issue}")
    v = investigate(iac_root, issue, baseline=baseline, drift=drift, live_names=names or None,
                    progress=lambda m: console.print(f"[dim]  {m}[/dim]"), unread=unread or None)
    res = to_result(v, from_source(iac_root).rtypes)
    res.setdefault("notes", []).extend(notes)
    render(res, console)
    if json_out:
        Path(json_out).write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
    return res


def render(res: dict, console) -> None:
    conf = res.get("confidence", "LOW")
    style = {"HIGH": "green", "MEDIUM": "yellow"}.get(conf, "red")
    if res.get("root_cause"):
        console.print(f"\n[bold]Root cause[/bold] ([{style}]{conf}[/{style}]): {res['root_cause']}")
    else:
        console.print(f"\n[bold]No cause found[/bold] ([{style}]{conf}[/{style}]): {res.get('status', '')}")
    for e in (res.get("evidence") or [])[:6]:
        console.print(f"  - {e}")
    fix = res.get("iac_fix") or {}
    if fix.get("diff"):
        console.print(f"\n[bold]Fix[/bold] ({fix.get('file')}:{fix.get('lines')}): {fix.get('summary', '')}")
        console.print(fix["diff"], markup=False, highlight=False)
    for s in res.get("remediation_steps") or []:
        console.print(f"  {s}", markup=False, highlight=False)
    missing = list(res.get("missing_data") or []) + list(res.get("notes") or [])
    if missing:
        console.print("\n[bold]Couldn't read / notes[/bold] (confidence is lower for what's missing):")
        for m in missing[:12]:
            console.print(f"  - {m}", markup=False, highlight=False)
    console.print(f"[dim]Model calls: 0. Took {res.get('_timing', {}).get('elapsed_s', 0):.1f} s.[/dim]")

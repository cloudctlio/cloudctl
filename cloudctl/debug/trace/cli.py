"""`cloudctl debug --engine trace`: build the source for the cloud, run the
engine, show the result. Read-only throughout; no model is called."""

from __future__ import annotations

import json
import os
from pathlib import Path


def make_source(cloud: str, fm, account: str | None, region: str | None, cfg=None):
    """The read-only source for one cloud. Raises RuntimeError with a plain
    reason when the cloud's SDK or credentials aren't there."""
    cloud = (cloud or "aws").lower()
    if cloud in ("aws", "all"):
        try:
            import boto3  # noqa: PLC0415
        except ImportError as exc:
            raise RuntimeError("the AWS engine needs boto3") from exc
        profile = account
        # An AWS profile or keys already in the environment win over the config's
        # first account, so a wrapper (CI, a test harness) reads the account it set.
        env_creds = os.environ.get("AWS_PROFILE") or os.environ.get("AWS_ACCESS_KEY_ID")
        if profile is None and cfg is not None and not env_creds:
            profiles = (getattr(cfg, "accounts", {}) or {}).get("aws", [])
            profile = profiles[0]["name"] if profiles else None
        from cloudctl.debug.trace.aws import AwsSource  # noqa: PLC0415
        stacks = [x for x in (os.environ.get("CLOUDCTL_CFN_STACK") or "").split(",") if x.strip()] or None
        return AwsSource(boto3.Session(profile_name=profile, region_name=region), fm, stacks=stacks)
    if cloud == "azure":
        try:
            from azure.identity import DefaultAzureCredential  # noqa: PLC0415
        except ImportError as exc:
            raise RuntimeError("the Azure engine needs azure-identity") from exc
        sub = account or os.environ.get("AZURE_SUBSCRIPTION_ID")
        if not sub:
            raise RuntimeError("pass the Azure subscription ID with --account")
        from cloudctl.debug.trace.clouds import AzureSource  # noqa: PLC0415
        return AzureSource(DefaultAzureCredential(), sub, fm)
    if cloud == "gcp":
        project = account or os.environ.get("GOOGLE_CLOUD_PROJECT")
        if not project:
            raise RuntimeError("pass the GCP project ID with --account")
        from cloudctl.debug.trace.clouds import GcpSource  # noqa: PLC0415
        return GcpSource(project, fm)
    raise RuntimeError(f"unknown cloud {cloud}")


def run_from_cli(issue: str, cloud: str, account: str | None, region: str | None, iac_root: str | None,
                 json_out: str | None, record: str | None, replay: str | None, console, cfg=None) -> dict:
    from cloudctl.debug.trace.engine import run_trace  # noqa: PLC0415
    from cloudctl.debug.trace.flowmap import from_source  # noqa: PLC0415
    from cloudctl.debug.trace.report import to_result  # noqa: PLC0415
    from cloudctl.debug.trace.source import RecordedSource, Recorder  # noqa: PLC0415

    if not iac_root:
        console.print("[red]--engine trace needs --iac-root (or CLOUDCTL_IAC_ROOT): it maps the request path "
                      "from your IaC.[/red]")
        return {}
    fm = from_source(iac_root)
    if replay:
        src = RecordedSource.load(replay)
    else:
        try:
            src = make_source(cloud, fm, account, region, cfg)
        except RuntimeError as exc:
            console.print(f"[red]{exc}[/red]")
            return {}
    if record:
        src = Recorder(src)
    console.print(f"\n[bold]Tracing:[/bold] {issue}")
    v = run_trace(src, flow_map=fm, progress=lambda m: console.print(f"[dim]  {m}[/dim]"))
    res = to_result(v, fm, src, symptom=issue)
    if record:
        src.save(record)
        console.print(f"[dim]Saved everything that was read to {record}; replay it with --replay.[/dim]")
    render(res, console)
    if json_out:
        Path(json_out).write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
    return res


def render(res: dict, console) -> None:
    conf = res.get("confidence", "NONE")
    style = {"HIGH": "green", "MEDIUM": "yellow"}.get(conf, "red")
    if res.get("root_cause"):
        console.print(f"\n[bold]Root cause[/bold] ([{style}]{conf}[/{style}]): {res['root_cause']}")
    else:
        console.print(f"\n[bold]No cause found[/bold] ([{style}]{conf}[/{style}]): "
                      f"{(res.get('trace') or {}).get('status', '')}")
    for e in (res.get("evidence") or [])[:6]:
        console.print(f"  - {e}")
    fix = res.get("iac_fix") or {}
    if fix.get("diff"):
        console.print(f"\n[bold]Fix[/bold] ({fix.get('file')}:{fix.get('lines')}): {fix.get('summary', '')}")
        console.print(fix["diff"])
    for s in res.get("remediation_steps") or []:
        console.print(f"  {s}")
    if res.get("missing_data"):
        console.print("\n[bold]Couldn't read[/bold] (confidence is lower for it):")
        for m in res["missing_data"][:12]:
            console.print(f"  - {m}")
    console.print(f"[dim]Model calls: 0. Took {res.get('_timing', {}).get('elapsed_s', 0):.1f} s.[/dim]")

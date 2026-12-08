"""cloudctl debug — AI-powered cloud infrastructure debugging."""
from __future__ import annotations

from datetime import datetime
from typing import Optional

import typer
from rich.markdown import Markdown
from rich.table import Table, box
from rich.text import Text

from cloudctl.commands._helpers import console, require_init
from cloudctl.output.formatter import warn

app = typer.Typer(help="AI-powered cloud infrastructure debugging.")

_CLOUD   = typer.Option("all",  "--cloud",   "-c", help="Cloud provider: aws | azure | gcp | all")
_ACCOUNT = typer.Option(None,   "--account", "-a", help="AWS profile | Azure subscription ID | GCP project ID")
_REGION  = typer.Option(None,   "--region",  "-r", help="Region to focus on")


def _probe_consent(plan: dict) -> dict:
    """Interactive consent gate for one reproduction probe. Shows the operator
    exactly what will run and why, then returns their decision. Runs under the
    probe module's lock, so prompts never overlap across parallel branches."""
    import os as _os  # noqa: PLC0415
    import sys as _sys  # noqa: PLC0415
    console.print()
    console.print("[bold yellow]⚠  Active reproduction requested[/bold yellow]")
    console.print(f"    [bold]{plan['method']}[/bold] {plan['url']}")
    if plan.get("body"):
        console.print(f"    body:   {plan['body']}")
    console.print(f"    why:    {plan['reason']}")
    console.print(f"    safety: [dim]{plan['safety']}[/dim]")
    # Explicit unattended auto-approve (CI / replay / batch) must be honored even
    # though the interactive handler is registered — otherwise the non-TTY branch
    # below silently declines and CLOUDCTL_PROBE_AUTO can never take effect. Safe
    # default is unchanged: absent this explicit opt-in, a non-TTY session still
    # declines.
    if _os.environ.get("CLOUDCTL_PROBE_AUTO", "").lower() in ("approve", "yes", "y"):
        console.print("[dim]    CLOUDCTL_PROBE_AUTO=approve — auto-approving[/dim]")
        return {"decision": "approve"}
    if not _sys.stdin.isatty():
        console.print("[dim]    non-interactive session — declining probe[/dim]")
        return {"decision": "skip", "reason": "non-interactive session"}
    try:
        ans = console.input(
            "    [a]pprove (cloudctl runs it)  /  "
            "[p] I'll run it (paste response)  /  [s]kip: "
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return {"decision": "skip", "reason": "operator interrupted"}

    if ans in ("a", "approve", "y", "yes"):
        return {"decision": "approve"}
    if ans in ("p", "paste"):
        console.print("    Run this from anywhere that can reach it, then paste "
                      "the response body (end with an empty line):")
        curl_cmd = f"curl -s -X {plan['method']} '{plan['url']}'"
        if plan.get("body"):
            curl_cmd += (" -H 'content-type: application/json' "
                         f"-d '{plan['body']}'")
        console.print(f"      [dim]{curl_cmd}[/dim]")
        lines: list[str] = []
        while True:
            try:
                line = input()
            except (EOFError, KeyboardInterrupt):
                break
            if line == "":
                break
            lines.append(line)
        return {"decision": "paste", "pasted": "\n".join(lines)}
    return {"decision": "skip", "reason": "operator skipped"}


def _enable_active_reproduction() -> None:
    """Opt in to active reproduction: turn the capability on, wire the
    interactive consent gate, and explain to the operator what it does before
    anything runs — never hidden."""
    import os as _os  # noqa: PLC0415
    from cloudctl.mcp.tools.probe import set_consent_handler  # noqa: PLC0415

    _os.environ["CLOUDCTL_ENABLE_PROBES"] = "1"
    set_consent_handler(_probe_consent)

    console.print(
        "\n[bold]Active reproduction is ON.[/bold] When passive telemetry can't "
        "settle the diagnosis, the agent may propose a [bold]read-only[/bold] "
        "HTTP probe (a single GET/HEAD, or a provably non-mutating query "
        "request) to see what the service actually returns."
        "\n  • Every probe is shown to you first — nothing runs without approval."
        "\n  • Approve to have cloudctl run it, or run it yourself and paste the "
        "response (useful when the endpoint isn't reachable from here), or skip."
        "\n  • Probes are bounded (timeout, size cap, no redirects) and can never "
        "mutate anything.\n"
    )


def _render_incident(finding, account: Optional[str]) -> None:
    cs        = finding.confidence
    cs_level  = cs.level if cs else "UNKNOWN"
    cs_reason = cs.reason if cs else ""
    sources   = finding.context_summary
    from datetime import timezone as _tz
    ts        = datetime.now(_tz.utc).strftime("%Y-%m-%d  %H:%M UTC")
    acct      = account or "—"
    data_pts  = sum(v if isinstance(v, int) else 0 for v in sources.values())
    src_names = "  +  ".join(k for k in sources if k not in ("aws",))

    cs_color     = {"HIGH": "green", "MEDIUM": "yellow", "LOW": "red"}.get(cs_level, "dim")
    affected     = finding.affected_resources[0] if finding.affected_resources else finding.issue[:60]
    deploy       = getattr(finding, "deployment_method", "unknown")
    fix_steps    = [s for s in finding.remediation_steps if "<" not in s]
    need_steps   = [s for s in finding.remediation_steps if "<" in s]

    t = Table(
        box=box.DOUBLE,
        show_header=False,
        padding=(0, 1),
        expand=True,
        show_edge=True,
    )
    t.add_column(style="bold cyan", no_wrap=True, min_width=14, max_width=14)
    t.add_column(overflow="fold")

    t.add_row(
        Text(""),
        Text(f"INCIDENT ANALYSIS  ·  {ts}  ·  account: {acct}", style="bold"),
        end_section=True,
    )

    t.add_row(
        Text("STATUS"),
        Text(f"DEGRADED  —  {affected}", style="bold red"),
        end_section=True,
    )

    if deploy and deploy != "unknown":
        t.add_row(
            Text("DEPLOYED VIA"),
            Text(deploy.upper(), style="bold blue"),
            end_section=True,
        )

    # Only show reason for non-HIGH (missing data is actionable; "300 resources" is noise)
    confidence_val = cs_level
    if cs_level != "HIGH" and cs_reason:
        confidence_val += f"  —  {cs_reason}"
    t.add_row(
        Text("CONFIDENCE"),
        Text(confidence_val, style=f"bold {cs_color}"),
        end_section=True,
    )

    import re as _re
    root_cause_text = (finding.root_cause or "").strip()
    # Normalize inline bullets: insert newline before '•' or '-' that aren't already on their own line
    root_cause_text = _re.sub(r'(?<!\n)\s*([•\-])\s+', r'\n- ', root_cause_text)
    root_cause_text = _re.sub(r'\n{3,}', '\n\n', root_cause_text)
    t.add_row(
        Text("ROOT CAUSE"),
        Markdown(root_cause_text),
        end_section=True,
    )

    if finding.confidence_notes:
        t.add_row(
            Text("NOTE", style="dim"),
            Text(finding.confidence_notes, style="dim"),
            end_section=True,
        )

    if fix_steps:
        t.add_row(
            Text("FIX NOW", style="bold cyan"),
            Text("\n".join(fix_steps)),
            end_section=True,
        )

    if need_steps:
        t.add_row(
            Text("NEED FIRST", style="bold yellow"),
            Text("\n".join(need_steps), style="yellow"),
            end_section=True,
        )

    t.add_row(
        Text(""),
        Text(f"{data_pts} data points  ·  {src_names}", style="dim"),
    )

    console.print(t)
    console.print()


def _render_explain(finding) -> None:
    """Show how cloudctl fetched and analyzed the incident (--explain output)."""
    console.print("\n[bold]HOW THIS ANALYSIS WORKS:[/bold]\n")

    console.print("  [bold]Step 1 — Data fetched (deterministic, read-only):[/bold]")
    for source, count in finding.context_summary.items():
        if source == "deployment_method":
            continue
        console.print(f"    - {source}: {count} items")

    console.print()
    console.print("  [bold]Step 2 — AI reasoning:[/bold]")
    deploy = getattr(finding, "deployment_method", "unknown")
    if deploy and deploy != "unknown":
        console.print(f"    - Deployment method detected: {deploy.upper()}")
        console.print(f"    - Remediation steps tailored to {deploy} tooling")
    else:
        console.print("    - Deployment method: not detected (remediation uses CLI commands)")

    console.print()
    cs = finding.confidence
    level = cs.level if cs else "UNKNOWN"
    console.print(f"  [bold]Confidence: {level}[/bold]")
    if finding.confidence_notes:
        console.print(f"    {finding.confidence_notes}")
    console.print()


def _render_diff_first_rows(t, d: dict) -> None:
    """Rows for the deterministic diff-first checks: the incident window, the
    causes they found, symptoms nothing explains, and changes ruled out."""
    df = d.get("diff_first") or {}
    if not df:
        return
    if df.get("ran") is False:
        t.add_row(Text("CHANGE CHECK"),
                  Text(f"did not run: {df.get('error')}", style="yellow"), end_section=True)
        return
    if df.get("recording_error"):
        t.add_row(Text("RECORDING"), Text(str(df["recording_error"]), style="yellow"),
                  end_section=True)
    w = df.get("window") or {}
    if w.get("onset"):
        t.add_row(Text("WINDOW"),
                  Text(f"last healthy {w.get('last_healthy')}  →  onset {w.get('onset')}  "
                       f"(expected state: {df.get('expected_state') or 'none'})"),
                  end_section=True)
    causes = df.get("causes") or []
    extra = d.get("additional_causes") or []
    if causes:
        lines = []
        for c in causes:
            flag = "  **(not in the diagnosis above)**" if c.get("summary") in extra else ""
            lines.append(f"- {c.get('summary')} → explains {', '.join(c.get('explains') or [])}{flag}")
        t.add_row(Text("CHANGE CHECK"), Markdown("\n".join(lines)), end_section=True)
    if df.get("monitor_drift"):
        t.add_row(Text("MONITOR DRIFT"),
                  Markdown("\n".join(f"- {s}" for s in df["monitor_drift"])), end_section=True)
    if df.get("unexplained"):
        t.add_row(Text("UNEXPLAINED"),
                  Markdown("\n".join(f"- {s}" for s in df["unexplained"])), end_section=True)
    if df.get("not_causes"):
        t.add_row(Text("RULED OUT"),
                  Markdown("\n".join(f"- {s}" for s in df["not_causes"])), end_section=True)


def _render_agent_result(d: dict, account: Optional[str]) -> None:
    """Render the structured JSON from debug_incident_agent in the same table format."""
    from datetime import timezone as _tz
    ts       = datetime.now(_tz.utc).strftime("%Y-%m-%d  %H:%M UTC")
    cs_level = d.get("confidence", "MEDIUM")
    cs_color = {"HIGH": "green", "MEDIUM": "yellow", "LOW": "red"}.get(cs_level, "dim")

    t = Table(box=box.DOUBLE, show_header=False, padding=(0, 1), expand=True, show_edge=True)
    t.add_column(style="bold cyan", no_wrap=True, min_width=14, max_width=14)
    t.add_column(overflow="fold")

    t.add_row(
        Text(""),
        Text(f"INCIDENT ANALYSIS  ·  {ts}  ·  account: {account or '—'}", style="bold"),
        end_section=True,
    )
    t.add_row(
        Text("STATUS"),
        Text(f"DEGRADED  —  {d.get('root_cause', '?')[:80]}", style="bold red"),
        end_section=True,
    )
    t.add_row(
        Text("CONFIDENCE"),
        Text(cs_level, style=f"bold {cs_color}"),
        end_section=True,
    )
    t.add_row(
        Text("ROOT CAUSE"),
        Markdown((d.get("root_cause") or "").strip()),
        end_section=True,
    )

    deploy = d.get("deployment_source", "")
    if deploy and deploy not in ("unknown", ""):
        t.add_row(
            Text("DEPLOYED VIA"),
            Text(deploy.upper(), style="bold blue"),
            end_section=True,
        )
    iac_hint = d.get("iac_file_hint", "")
    if iac_hint:
        t.add_row(
            Text("IaC HINT"),
            Text(iac_hint),
            end_section=True,
        )

    _render_diff_first_rows(t, d)

    evidence = d.get("evidence") or []
    # Provenance trail: under each evidence line, show the fetched-corpus key
    # (tool + identifying inputs) that sources it, so a human can trace the
    # claim back to the raw tool call. Compact: first key + count of others.
    prov_by_claim: dict = {}
    for p in d.get("provenance") or []:
        if isinstance(p, dict) and p.get("claim"):
            prov_by_claim.setdefault(str(p["claim"]).strip(), p)
    unsourced = [str(u).strip() for u in d.get("unsourced_claims") or []]
    if evidence:
        lines = []
        for e in evidence:
            e_str = str(e).strip()
            lines.append(f"- {e_str}")
            keys = [str(k) for k in (prov_by_claim.get(e_str) or {}).get("evidence_keys", []) if k]
            if keys:
                shown = keys[0] if len(keys[0]) <= 64 else keys[0][:61] + "..."
                more = f" (+{len(keys) - 1} more)" if len(keys) > 1 else ""
                lines.append(f"  - `src: {shown}`{more}")
            elif e_str in unsourced:
                lines.append("  - `src: none — not traceable to fetched data`")
        t.add_row(
            Text("EVIDENCE"),
            Markdown("\n".join(lines)),
            end_section=True,
        )

    # Unsourced claims that are not evidence items (root-cause sentences with
    # specifics that traced to no fetched source) get their own row.
    uns_extra = [u for u in unsourced
                 if u not in {str(e).strip() for e in evidence}]
    for u in d.get("unverified_claims") or []:
        if isinstance(u, str) and u.strip() and u.strip() not in uns_extra:
            uns_extra.append(u.strip())
    cc = d.get("claim_checks") or {}
    removed = [f"- {r.get('text', '')[:120]}  ({r.get('why', '')[:100]})"
               for r in cc.get("removed_from_root_cause") or [] if isinstance(r, dict)]
    removed += [f"- {r.get('claim', '')[:120]}  ({r.get('why', '')[:100]})"
                for r in d.get("refuted_claims") or [] if isinstance(r, dict)]
    if removed:
        if (cc.get("confidence") or {}).get("reason"):
            removed.append(cc["confidence"]["reason"])
        t.add_row(
            Text("REMOVED\n(contradicted)", style="bold red"),
            Text("\n".join(removed), style="red"),
            end_section=True,
        )
    if uns_extra:
        t.add_row(
            Text("UNVERIFIED", style="bold yellow"),
            Text("\n".join(f"- {u[:120]}" for u in uns_extra), style="yellow"),
            end_section=True,
        )

    fix_steps = d.get("remediation_steps") or []
    rc = d.get("remediation_check") or {}
    if rc and not d.get("remediation_confirmed", True):
        # Fail closed: the cause stands, the fix is not presented as the fix.
        lines = [f"Found the cause but couldn't confirm the fix: {rc.get('reason', 'unchecked')}."]
        if rc.get("candidates"):
            lines.append("Resources it could be:")
            lines += [f"  - {c}" for c in rc["candidates"]]
        unv = {u["step"]: u["reason"] for u in rc.get("unverified") or []}
        if fix_steps:
            lines.append("Unverified steps, check each before running:")
            for st in fix_steps:
                lines.append(f"  [unverified] {st}" + (f"  ({unv[st]})" if st in unv else ""))
        for f in rc.get("flagged") or []:
            lines.append(f"  [held back] {f['step']}  ({f['reason']})")
        t.add_row(
            Text("FIX NOT\nCONFIRMED", style="bold yellow"),
            Text("\n".join(lines), style="yellow"),
            end_section=True,
        )
    elif fix_steps:
        lines = list(fix_steps)
        for f in rc.get("flagged") or []:
            lines.append(f"[held back] {f['step']}  ({f['reason']})")
        t.add_row(
            Text("FIX NOW", style="bold cyan"),
            Text("\n".join(lines)),
            end_section=True,
        )

    investigated = d.get("resources_investigated") or []
    src_str = "  +  ".join(investigated) if investigated else "—"
    t.add_row(Text(""), Text(f"investigated: {src_str}", style="dim"))

    console.print(t)
    console.print()


def _render_iac_fix(fix: dict) -> None:
    """Show the read-only IaC fix suggestion, apart from the diagnosis. It
    never changes the diagnosis or its confidence."""
    from rich.panel import Panel  # noqa: PLC0415
    from rich.syntax import Syntax  # noqa: PLC0415
    from rich.console import Group  # noqa: PLC0415

    status = fix.get("status")
    where = ""
    if fix.get("resource"):
        where = f"{fix['resource']}  ({fix.get('file')}:{fix.get('lines')}), matched because {fix.get('how')}"
    if status == "suggested":
        check = fix.get("check") or {}
        if fix.get("verified"):
            label, style = "CHECKED: " + check.get("detail", ""), "green"
            note = "Well-formed, but not proven to fix the incident. Nothing was applied."
        elif check.get("status") == "failed":
            label, style = "CHECK FAILED", "red"
            note = check.get("detail", "")
        else:
            label, style = "UNVERIFIED", "yellow"
            note = f"Not checked ({check.get('detail', 'no check ran')}). Nothing was applied."
        body = [Text(where, style="dim")]
        if fix.get("summary"):
            body.append(Text(fix["summary"]))
        body.append(Syntax(fix.get("diff", ""), "diff", theme="ansi_dark", word_wrap=True))
        body.append(Text(note, style="dim"))
        for p in fix.get("rejected_edits") or []:
            body.append(Text(f"Ignored: {p}", style="dim yellow"))
        console.print(Panel(Group(*body), title=f"[bold]IaC FIX SUGGESTION — {label}[/bold]",
                            border_style=style, expand=True))
    else:
        msg = fix.get("detail", "")
        if status == "ambiguous":
            msg += "\n" + "\n".join(f"  - {c}" for c in fix.get("candidates") or [])
        elif status in ("not_found", "no_iac") and fix.get("searched_for"):
            msg += f"\nLooked for: {', '.join(fix['searched_for'])} under {fix.get('iac_root')}"
        if where:
            msg = where + "\n" + msg
        console.print(Panel(Text(msg), title="[bold]IaC FIX SUGGESTION — none[/bold]",
                            border_style="dim", expand=True))
    console.print()


def _check_claims(d: dict, all_fetched, spg, account: Optional[str], region: str,
                  deadline: Optional[float] = None, progress=None) -> None:
    """Claim checks (cloudctl.debug.claims). CLOUDCTL_CLAIM_CHECKS=0 turns
    them off; =offline checks against fetched data only, with no new reads.
    Reads stop at `deadline` (the command's time limit)."""
    import os as _os  # noqa: PLC0415
    mode = _os.environ.get("CLOUDCTL_CLAIM_CHECKS", "1")
    if mode == "0":
        return
    try:
        from cloudctl.debug.claims import check_report  # noqa: PLC0415
        reader = None
        if mode != "offline":
            from cloudctl.debug.claims.aws import AwsReader  # noqa: PLC0415
            from cloudctl.debug.claims.bounded import bounded_reader  # noqa: PLC0415
            reader = bounded_reader(AwsReader.from_profile(account, region), deadline, progress)
        check_report(d, all_fetched if isinstance(all_fetched, dict) else None, reader=reader, spg=spg)
    except Exception as exc:  # noqa: BLE001
        d["claim_checks"] = {"error": f"{type(exc).__name__}: {exc}"[:200]}


def _claims_note(d: dict) -> tuple[Optional[str], list[tuple[str, str]]]:
    """What the claim checks found, for the live progress."""
    from cloudctl.ai import progress as _p  # noqa: PLC0415
    cc = d.get("claim_checks") or {}
    if not isinstance(cc, dict) or cc.get("error"):
        return ("could not run" if cc else None), []
    sm = cc.get("summary") or {}
    items: list[tuple[str, str]] = []
    for r in cc.get("removed_from_root_cause") or []:
        items.append((_p.RULED_OUT, "Removed from the root cause, contradicted by the data: "
                      + _p._short(r.get("text") if isinstance(r, dict) else r, 160)))
    conf = cc.get("confidence")
    if isinstance(conf, dict) and conf.get("from") != conf.get("to"):
        items.append((_p.FINDING, f"Confidence {conf.get('from')} -> {conf.get('to')}"))
    note = ", ".join(f"{sm[k]} {k.replace('_', ' ')}" for k in
                     ("supported", "refuted", "unbacked", "not_checkable") if sm.get(k))
    return note or None, items


def _ground_remediation(d: dict, fix: Optional[dict], iac_root: Optional[str], all_fetched) -> None:
    """Check the fix steps against the resolved resource before they are
    shown (see cloudctl.debug.remediation_check). Steps the IaC lookup wrote
    for the resolved resource replace the agent's own; the originals are kept
    in remediation_steps_original. Never touches root cause or confidence."""
    import json as _json  # noqa: PLC0415
    from cloudctl.debug.remediation_check import (  # noqa: PLC0415
        check_remediation, iac_text_for, resolve_target,
    )
    original = list(d.get("remediation_steps") or [])
    steps = original
    if fix and fix.get("remediation_steps"):
        steps = list(fix["remediation_steps"])
        d["remediation_steps_original"] = original
    target = resolve_target(d, fix)
    try:
        fetched_text = _json.dumps(all_fetched or {}, default=str)[:3_000_000]
    except (TypeError, ValueError):
        fetched_text = ""
    rc = check_remediation(steps, d, target, iac_text_for(iac_root), fix, fetched_text)
    d["remediation_steps"] = rc["steps"]
    d["remediation_confirmed"] = rc["confirmed"]
    d["remediation_check"] = {k: rc[k] for k in ("reason", "flagged", "unverified", "candidates",
                                                  "replaced_with_iac_step", "target")}


def _spg_pass(d: dict, iac_root: str, issue: str, deadline: Optional[float] = None
              ) -> tuple[Optional[dict], Optional[dict]]:
    """The Setting Provenance Graph pass: set CLOUDCTL_SPG_BASELINE to the
    healthy IaC (a git revision of the IaC repo or a directory). It links the
    diagnosis to the settings that changed or drifted, checks each claim and
    compiles a fix at the owning line. Returns (the engine's result, its fix
    in iac_fix form or None when it proved none). Never fails the debug run."""
    import os as _os_spg  # noqa: PLC0415
    baseline = _os_spg.environ.get("CLOUDCTL_SPG_BASELINE", "").strip()
    if not baseline:
        return None, None
    try:
        from cloudctl.debug.spg import analyze  # noqa: PLC0415
        from cloudctl.debug.spg.live import from_diff_first  # noqa: PLC0415
        from cloudctl.debug.spg.signatures import SignatureModel  # noqa: PLC0415
        df = d.get("diff_first") or {}

        def addr(item_key: str) -> str:
            for it in df.get("drift") or []:
                if it.get("resource_key") == item_key and it.get("resource_type", "").count("_") and it.get("resource_name"):
                    return f"{it['resource_type']}.{it['resource_name']}"
            return item_key
        drift = from_diff_first(df.get("drift") or [], addr)
        text = " ".join([str(d.get("root_cause") or "")] + [str(e) for e in d.get("evidence") or []])
        sig_path = _os_spg.environ.get("CLOUDCTL_SPG_SIGNATURES", "")
        sig = SignatureModel.load(sig_path) if sig_path else None
        res = analyze(iac_root, text, issue or "", baseline=baseline, drift=drift, signatures=sig)
        from cloudctl.debug.spg.as_fix import to_iac_fix  # noqa: PLC0415
        try:
            fix = to_iac_fix(res, iac_root, deadline=deadline)
        except Exception as exc:  # noqa: BLE001
            fix = None
            out = res.to_dict()
            out["fix_error"] = f"{type(exc).__name__}: {exc}"[:300]
            return out, None
        return res.to_dict(), fix
    except Exception as exc:  # noqa: BLE001
        return {"error": f"{type(exc).__name__}: {exc}"[:300]}, None


def _iac_fix(diagnosis: dict, iac_dir: str, account: Optional[str], region: Optional[str],
            deadline: Optional[float] = None, spinner: bool = True) -> dict:
    from cloudctl.debug.iac_fix import suggest_fix  # noqa: PLC0415
    if not spinner:   # the live progress line is already showing this step
        return suggest_fix(diagnosis, iac_dir, profile=account, region=region or "us-east-1",
                           deadline=deadline)
    with console.status("[dim]Looking up the blamed resource in your IaC...[/dim]"):
        return suggest_fix(diagnosis, iac_dir, profile=account, region=region or "us-east-1",
                           deadline=deadline)


DEFAULT_POST_BUDGET_S = 45.0


def _fmt_clock(seconds: float) -> str:
    from cloudctl.ai.progress import fmt_s  # noqa: PLC0415
    return fmt_s(seconds)


def _command_deadline(t0: float) -> Optional[float]:
    """When the whole agent command must be done: the investigation's outer
    ceiling plus a short allowance for the steps after it (the IaC fix and its
    check). None when the time budget is off."""
    import os as _os  # noqa: PLC0415
    from cloudctl.ai import budget as _b  # noqa: PLC0415
    rb = _b.RunBudget.from_env()
    if not rb.bounded:
        return None
    try:
        post = float(_os.environ.get("CLOUDCTL_POST_BUDGET_S", "") or DEFAULT_POST_BUDGET_S)
    except ValueError:
        post = DEFAULT_POST_BUDGET_S
    return t0 + _b.ceiling_s(rb) + max(0.0, post)


def _exit_if_abandoned() -> None:
    """After a run the time ceiling stopped, leftover worker threads (a model or
    AWS call still in flight) would hold the process open until they finish.
    Everything is written by now, so end the process instead of waiting."""
    try:
        from cloudctl.ai.graph_agent import abandoned_work  # noqa: PLC0415
    except Exception:  # noqa: BLE001
        return
    import threading as _threading  # noqa: PLC0415
    # Any live worker can hold the exit: Python joins thread-pool workers at
    # exit even when they are daemon threads.
    others = [t for t in _threading.enumerate()
              if t is not _threading.main_thread() and t.is_alive()]
    if abandoned_work() and others:
        import os as _os  # noqa: PLC0415
        import sys as _sys  # noqa: PLC0415
        try:
            console.file.flush()
            _sys.stdout.flush()
            _sys.stderr.flush()
        finally:
            _os._exit(0)


@app.command()
def debug_issue(
    issue:    str           = typer.Argument(..., metavar="TEXT", help="Describe what's wrong, e.g. 'payments returning 502s'"),
    cloud:    str           = _CLOUD,
    account:  Optional[str] = _ACCOUNT,
    region:   Optional[str] = _REGION,
    include:  Optional[str] = typer.Option(
        None, "--include", "-i",
        help="Comma-separated data categories: compute,cost,security,database,storage",
    ),
    dry_run:  bool          = typer.Option(
        False, "--dry-run",
        help="Show what cloudctl will fetch without running the analysis (all operations are read-only)",
    ),
    explain:  bool          = typer.Option(
        False, "--explain",
        help="Show how cloudctl fetched and analyzed this incident after the result",
    ),
    agent:    bool          = typer.Option(
        False, "--agent",
        help="Agentic mode: Claude drives the investigation across parallel hypothesis branches",
    ),
    verdict:  Optional[str] = typer.Option(
        None, "--verdict", "-v",
        help="Skip prompt and feed verdict into the learning loop. One of: y, n, partial, skip. Use in CI/scripts.",
    ),
    correction: Optional[str] = typer.Option(
        None, "--correction",
        help="Free-text correction passed to live_learner when --verdict is n or partial.",
    ),
    resolve: bool = typer.Option(
        False, "--resolve",
        help="After a confirmed diagnosis, run the resolution agent to create a fix branch and PR.",
    ),
    iac_root: Optional[str] = typer.Option(
        None, "--iac-root",
        help="Local path to your IaC root (Terraform / CDK Python). With it, debug finds the "
             "blamed resource there and shows a read-only diff that would fix it (nothing is "
             "applied). Also read from CLOUDCTL_IAC_ROOT. Required when --resolve is set.",
    ),
    resolve_yes: bool = typer.Option(
        False, "--yes",
        help="With --resolve: skip the two operator prompts (fix plan, and "
             "diff+validation before push). The policy gate still runs before "
             "every push and is never skipped. Without this flag the agent stops "
             "at each prompt; non-interactive runs stop safely.",
    ),
    gate_env: Optional[str] = typer.Option(
        None, "--env",
        help="With --resolve: policy-gate environment for the fix (default: the one "
             "whose `match` block names --iac-root or the profile).",
    ),
    approval_id: Optional[str] = typer.Option(
        None, "--approval",
        help="With --resolve: id of a signed approval (`cloudctl gate approve <id>`), "
             "when the environment needs one.",
    ),
    base_branch: Optional[str] = typer.Option(
        None, "--base-branch",
        help="With --resolve: git branch to base the fix on (e.g. develop). "
             "Skips the interactive prompt; defaults to 'develop' if omitted.",
    ),
    json_out: Optional[str] = typer.Option(
        None, "--json-out",
        help="With --agent: also write the raw agent JSON (root_cause, evidence, "
             "confidence, etc.) to this file path, alongside the normal rendered "
             "table. For automated grading (tests/harness/scorer.py) — the "
             "rendered table is lossy, the raw JSON is the actual grading input.",
    ),
    progress_mode: Optional[str] = typer.Option(
        None, "--progress",
        help="With --agent: live progress while it analyzes. lines (default): the "
             "step, what it found so far and why a step is slow; verbose: also every "
             "cloud read; off: one status line only. Also CLOUDCTL_PROGRESS.",
    ),
    progress_json: Optional[str] = typer.Option(
        None, "--progress-json",
        help="With --agent: also write every progress event as one JSON object per "
             "line to this file ('-' for stderr), for wrappers and dashboards. Also "
             "CLOUDCTL_PROGRESS_JSON.",
    ),
    reproduce: bool = typer.Option(
        False, "--reproduce",
        help="Opt in to ACTIVE REPRODUCTION: allow the agent to propose bounded, "
             "read-only HTTP probes when passive telemetry can't settle the "
             "diagnosis. Every probe is shown to you for approval before it runs "
             "(approve / run-it-yourself-and-paste / skip). Off by default.",
    ),
) -> None:
    """
    Debug a cloud infrastructure issue using AI analysis of real data.

    Examples:
      cloudctl debug "payments returning 502s"
      cloudctl debug "Lambda timing out" --cloud aws
      cloudctl debug "checkout service degraded" --account my-profile
      cloudctl debug "something broke" --dry-run
    """
    cfg = require_init()

    if agent:
        import time as _time  # noqa: PLC0415
        _t_cmd0 = _time.monotonic()
        from cloudctl.ai.graph_agent import _ABANDONED  # noqa: PLC0415
        _ABANDONED.clear()
        import json as _json  # noqa: PLC0415
        from cloudctl.ai.graph_agent import debug_incident_graph  # noqa: PLC0415
        from cloudctl.ai.live_learner  import (  # noqa: PLC0415
            on_confirmed_correct, on_confirmed_wrong,
        )

        console.print(f"\n[bold]Agent investigating:[/bold] {issue}")
        import os as _os_iac  # noqa: PLC0415
        iac_root = iac_root or _os_iac.environ.get("CLOUDCTL_IAC_ROOT") or None

        if reproduce:
            _enable_active_reproduction()

        # Live progress: what step it is on, what it is checking, what it has
        # found so far, and a plain reason whenever a step runs long. One
        # stream for the investigation and the steps after it.
        from cloudctl.ai.progress import Progress  # noqa: PLC0415
        from cloudctl.output.progress_view import (  # noqa: PLC0415
            ProgressView, resolve_json_path, resolve_mode,
        )
        prog = Progress()
        _limit = _command_deadline(_t_cmd0)
        if _limit is not None:
            prog.set_limit(_limit)
        # Active reproduction pauses for interactive consent; a live status
        # line would draw over the prompt, so it runs with printed lines only.
        view = ProgressView(console, resolve_mode(progress_mode),
                            resolve_json_path(progress_json), live=not reproduce,
                            initial="Claude is driving the investigation (3 parallel branches)")
        view.attach(prog)
        prog.start_watchdog()
        fix = None
        try:
            with view:
                raw, all_fetched = debug_incident_graph(
                    symptom=issue,
                    profile=account,
                    region=region or "us-east-1",
                    iac_root=iac_root,
                    progress=prog,
                )
                d = _json.loads(raw)

                # Surface guardrail errors before rendering
                if "error" in d and len(d) == 1:
                    warn(d["error"])
                    raise typer.Exit(1)

                # Confidence is the verdict pipeline's alone. Past y/n answers matched
                # on question keywords must not raise it: that added no evidence and
                # put a non-evidence line into the evidence list.

                _deadline = _command_deadline(_t_cmd0)
                if iac_root and d.get("root_cause"):
                    if _deadline is not None:
                        # Whatever the investigation left, plus a floor so a fix can
                        # still be located and proposed after a run that used it all.
                        _deadline = max(_deadline, _time.monotonic() + 20)
                        prog.set_limit(_deadline)
                    prog.stage_start("iac_fix", deadline=_deadline)
                    # With a healthy baseline set, the Setting Provenance Graph picks
                    # the fix; the model-proposed edit is the fallback when it proves
                    # none (CLOUDCTL_SPG_PICK=0 keeps the old pick, the engine's result
                    # still goes in "spg"; CLOUDCTL_SPG_COMPARE=1 runs both and keeps
                    # the old one in "iac_fix_today").
                    import os as _os_pick  # noqa: PLC0415
                    spg, spg_fix = _spg_pass(d, iac_root, issue, deadline=_deadline)
                    if spg is not None:
                        d["spg"] = spg
                        # When the engine proved the very change the root cause names,
                        # that settles a contest the investigation left open.
                        try:
                            from cloudctl.debug.spg.confidence import apply as _spg_conf  # noqa: PLC0415
                            _spg_conf(d, spg)
                        except Exception:  # noqa: BLE001
                            pass
                    if _os_pick.environ.get("CLOUDCTL_SPG_PICK", "1") == "0":
                        spg_fix = None
                    compare = _os_pick.environ.get("CLOUDCTL_SPG_COMPARE", "") == "1"
                    today_fix = _iac_fix(d, iac_root, account, region, deadline=_deadline,
                                         spinner=False) \
                        if (spg_fix is None or compare) else None
                    if spg_fix is not None:
                        fix = spg_fix
                        if today_fix is not None:
                            d["iac_fix_today"] = today_fix
                    else:
                        fix = today_fix
                        if spg is not None and isinstance(fix, dict):
                            fix.setdefault("source", "today")
                    d["iac_fix"] = fix
                    # The located resource is better evidence of how it is deployed
                    # than CloudTrail (which lags and only covers 24 h): let --resolve
                    # use it instead of refusing on an unknown deployment source.
                    if fix.get("resource") and d.get("deployment_source") in (None, "", "unknown", "manual"):
                        d["deployment_source"] = fix.get("kind")
                        d["iac_file_hint"] = f"{fix.get('file')}:{fix.get('lines')} ({fix.get('resource')})"
                    _where = (f"{fix.get('resource')} in {fix.get('file')}:{fix.get('lines')}"
                              if isinstance(fix, dict) and fix.get("resource") else None)
                    prog.stage_end("iac_fix", _where or "no resource located")
                    if _where:
                        prog.finding(f"Fix goes in {_where}", "iac_fix")
                # Check every claim in the report against what cctl read, reading
                # more where a claim needs it ("workers were killed": how many are
                # running). Contradicted claims come out; confidence follows. Runs
                # after the engine's proof so a raise from it cannot undo a drop here.
                if d.get("root_cause"):
                    prog.stage_start("claim_checks", deadline=_deadline)
                    _check_claims(d, all_fetched, d.get("spg"), account, region or "us-east-1",
                                  deadline=_deadline, progress=prog)
                    _note, _items = _claims_note(d)
                    prog.stage_end("claim_checks", _note)
                    for _k, _m in _items:
                        prog.emit(_k, _m, "claim_checks")
                if d.get("root_cause"):
                    with prog.stage("remediation_check"):
                        _ground_remediation(d, fix, iac_root, all_fetched)
                prog.done(f"Analysis finished in {_fmt_clock(_time.monotonic() - _t_cmd0)}"
                          + (f", confidence {d.get('confidence')}" if d.get("root_cause") else ""))
                d["_progress"] = prog.summary()
        finally:
            prog.stop_watchdog()

        _render_agent_result(d, account)
        if fix is not None:
            _render_iac_fix(fix)
        elif d.get("root_cause"):
            console.print("[dim]Tip: add --iac-root <dir> to get a diff against your own "
                          "Terraform/CDK for this root cause.[/dim]\n")

        if json_out:
            from pathlib import Path as _Path  # noqa: PLC0415
            import os as _os_rp  # noqa: PLC0415
            if _os_rp.environ.get("CLOUDCTL_REPLAY"):
                # How much of this run was served from the recording, so an
                # offline replay can be judged comparable to the live run.
                from cloudctl.mcp.tools.recorder import MODEL_STATS, replay_fidelity  # noqa: PLC0415
                d["_replay"] = {**replay_fidelity(), "model": dict(MODEL_STATS)}
            _Path(json_out).write_text(_json.dumps(d, indent=2), encoding="utf-8")

        # y/n confirmation — feeds the live learning loop
        if verdict is not None:
            verdict_value = verdict.strip().lower()
        else:
            try:
                verdict_value = console.input(
                    "[dim]Was this diagnosis correct? [[bold]y[/bold]/[bold]n[/bold]/partial/skip]: [/dim]"
                ).strip().lower()
            except (EOFError, KeyboardInterrupt):
                verdict_value = "skip"

        if verdict_value in ("y", "yes"):
            meta = d.get("_guardrails", {})
            on_confirmed_correct(
                query=issue,
                fetched_data=all_fetched,
                agent_output=d,
                account_id=meta.get("account_id") or account or "",
                region=region or "us-east-1",
                turns_used=meta.get("turns_used", 0),
            )

            # ── Resolution agent ───────────────────────────────────────────
            if resolve:
                import os as _os  # noqa: PLC0415
                import sys as _sys  # noqa: PLC0415
                from cloudctl.ai.resolution_agent import run as _resolve_run  # noqa: PLC0415

                root = iac_root
                if not root:
                    try:
                        root = console.input(
                            "[dim]IaC root directory (Terraform/CDK): [/dim]"
                        ).strip()
                    except (EOFError, KeyboardInterrupt):
                        root = ""
                if not root or not _os.path.isdir(root):
                    warn("--iac-root is required and must be a valid directory. Skipping resolution.")
                else:
                    if base_branch:
                        base = base_branch          # --base-branch flag wins, no prompt
                    else:
                        base = "develop"
                        if _sys.stdin.isatty():
                            try:
                                base = console.input(
                                    "[dim]Base branch for fix PR [develop]: [/dim]"
                                ).strip() or "develop"
                            except (EOFError, KeyboardInterrupt):
                                pass

                    def _approve(stage: str, detail: str) -> bool:
                        """Two-gate operator approval: 'plan' before any file
                        write, 'push' before commit/push/PR."""
                        console.print(f"\n[bold yellow]— approval gate: {stage} —[/bold yellow]")
                        console.print(detail)
                        if resolve_yes:
                            console.print("[dim]--yes given: auto-approved[/dim]")
                            return True
                        if not _sys.stdin.isatty():
                            warn("Non-interactive run without --yes: stopping at "
                                 f"the '{stage}' gate. Re-run with --yes to proceed.")
                            return False
                        try:
                            ans = console.input(f"Approve {stage}? [y/N]: ").strip().lower()
                        except (EOFError, KeyboardInterrupt):
                            return False
                        return ans in ("y", "yes")

                    from cloudctl.gate.models import ConfigError as _GateConfigError  # noqa: PLC0415
                    try:
                        from cloudctl.gate.config import load_config as _load_gate  # noqa: PLC0415
                        from cloudctl.gate.gate import PolicyGate as _PolicyGate  # noqa: PLC0415
                        _gate = _PolicyGate.from_config(_load_gate())
                    except _GateConfigError as e:
                        _gate = None
                        warn(f"Not running the resolution agent: the policy gate is not usable ({e}). "
                             "Set it up with `cloudctl gate init`, then `cloudctl gate validate`.")
                    if _gate is None:
                        raise typer.Exit(1)

                    # No status spinner here: the approval gates prompt for
                    # input mid-run, which conflicts with a live status display.
                    console.print(f"\n[bold]Resolution agent starting (base: {base})...[/bold]")
                    console.print("[dim]Claude is drafting the fix (approval gates active)...[/dim]")
                    result = _resolve_run(
                        diagnosis=d,
                        iac_root=root,
                        base_branch=base,
                        profile=account,
                        region=region or "us-east-1",
                        approve=_approve,
                        gate=_gate,
                        gate_env=gate_env,
                        approval_id=approval_id,
                    )

                    status = result.get("status", "error")
                    if status == "success":
                        console.print(
                            f"\n[green bold]PR created:[/green bold] {result.get('pr_url', '—')}"
                        )
                        console.print(f"  Branch:  {result.get('branch', '—')}")
                        console.print(f"  Summary: {result.get('pr_summary', '—')}")
                    elif status == "manual_required":
                        console.print(
                            "\n[yellow bold]Manual steps required "
                            "(resource is not IaC-managed):[/yellow bold]"
                        )
                        for step in result.get("manual_steps", []):
                            console.print(f"  - {step}")
                    else:
                        warn(f"Resolution failed: {result.get('detail', 'unknown error')}")
                        if result.get("branch"):
                            console.print(f"  Branch (local): {result['branch']}")
                        if result.get("files_changed"):
                            console.print("  Edited but not pushed: "
                                          + ", ".join(result["files_changed"]))
                    for w in result.get("warnings") or []:
                        warn(w)

        elif verdict_value in ("n", "no", "partial"):
            if correction is not None:
                correction_value = correction.strip()
            else:
                try:
                    correction_value = console.input(
                        "[dim]What was wrong or missing? (Enter to skip): [/dim]"
                    ).strip()
                except (EOFError, KeyboardInterrupt):
                    correction_value = ""
            meta = d.get("_guardrails", {})
            on_confirmed_wrong(
                query=issue,
                fetched_data=all_fetched,
                agent_output=d,
                user_correction=correction_value,
                account_id=meta.get("account_id") or account or "",
                region=region or "us-east-1",
            )

        _exit_if_abandoned()
        return

    if dry_run:
        from cloudctl.debug.planner import plan_sources, extract_service_hints  # noqa: PLC0415
        sources = plan_sources(issue)
        hints   = extract_service_hints(issue)
        console.print("\n[bold]DRY RUN — no data will be fetched, no changes made[/bold]\n")
        console.print("This session would fetch (all operations are read-only):\n")
        source_descriptions = {
            "service_logs":    "application/service logs matching issue hints",
            "audit_logs":      "API call audit trail (last 2h)",
            "network_context": "network topology (VPCs/VNets, security groups, routing, load balancers)",
        }
        for src in sources:
            desc = source_descriptions.get(src, src)
            console.print(f"   - {src}: {desc}")
        if hints:
            console.print(f"\nResource hints extracted from issue: {', '.join(hints)}")
        console.print("\nRun without --dry-run to execute the analysis.")
        return

    try:
        from cloudctl.ai.factory import is_ai_configured  # noqa: PLC0415
    except ImportError:
        warn("AI module not installed. Run: [cyan]pip install 'cctl[ai]'[/cyan]")
        raise typer.Exit(1)

    if not is_ai_configured(cfg):
        warn("AI not configured. Run: [cyan]cloudctl config set ai.provider <provider>[/cyan]")
        raise typer.Exit(1)

    include_list = [s.strip() for s in include.split(",")] if include else None

    console.print(f"\n[bold]Diagnosing:[/bold] {issue}")

    from cloudctl.ai.debug_engine import DebugEngine  # noqa: PLC0415
    engine = DebugEngine(cfg)
    with console.status("[dim]Fetching real cloud data...[/dim]"):
        finding = engine.debug(
            symptom=issue,
            cloud=cloud,
            account=account,
            region=region,
            include=include_list,
        )

    _render_incident(finding, account)

    import os as _os_iac  # noqa: PLC0415
    iac_dir = iac_root or _os_iac.environ.get("CLOUDCTL_IAC_ROOT")
    if iac_dir and finding.root_cause:
        _render_iac_fix(_iac_fix({
            "root_cause": finding.root_cause,
            "affected_resources": finding.affected_resources,
            "remediation_steps": finding.remediation_steps,
        }, iac_dir, account, region))

    if explain:
        _render_explain(finding)

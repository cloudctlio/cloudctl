"""cloudctl MCP server — exposes cloud tools to Claude Desktop, Cursor, and MCP clients."""
from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

log = logging.getLogger(__name__)

# Tool schema helpers
def _schema(description: str, properties: dict, required: list | None = None) -> dict:
    return {
        "type": "object",
        "description": description,
        "properties": properties,
        "required": required or [],
    }

_CLOUD_PROP  = {"type": "string", "enum": ["aws", "azure", "gcp", "all"], "default": "all"}
_ACCOUNT_PROP = {"type": "string", "description": "AWS profile / Azure subscription ID / GCP project ID"}
_REGION_PROP  = {"type": "string", "description": "Cloud region to query"}
_DRY_RUN_PROP = {"type": "boolean", "description": "Dry run — describe action without executing", "default": True}

_SERVICE_TYPES = [
    "ecs", "lambda", "rds", "aurora", "redshift", "glue",
    "api_gateway", "dynamodb", "s3", "secrets_manager",
    "sns", "sqs", "elasticache", "kinesis", "eks",
]

_TOOLS = [
    # ── Debug tools ────────────────────────────────────────────
    {
        "name": "cloudctl_debug_incident",
        "description": (
            "Diagnose a cloud infrastructure incident end-to-end. "
            "Fetches logs, events, metrics, CloudTrail, and full service configs "
            "for ECS, Lambda, RDS, Aurora, Redshift, Glue, API Gateway, DynamoDB, "
            "S3, Secrets Manager, SNS, SQS, ElastiCache, Kinesis, and EKS. "
            "Correlates a causal timeline, scores confidence, then calls Bedrock "
            "Claude for root cause, evidence, and remediation steps. "
            "Takes several minutes; when the client sends a progress token it "
            "streams progress notifications: the step it is on, what it found so "
            "far, and why a step is taking longer than planned. "
            "Example: 'ECS service payment-api has 5xx errors since 14:30 UTC'"
        ),
        "inputSchema": _schema(
            "Run full incident diagnosis",
            {
                "symptom":     {"type": "string",  "description": "Plain-English incident description including service name, error type, and approximate time."},
                "aws_profile": {"type": "string",  "description": "AWS CLI profile name (optional)"},
                "region":      {"type": "string",  "description": "AWS region (default: us-east-1)", "default": "us-east-1"},
                "minutes":     {"type": "integer", "description": "Look-back window in minutes (default: 60)", "default": 60},
            },
            required=["symptom"],
        ),
    },
    {
        "name": "cloudctl_get_service_config",
        "description": (
            "Fetch detailed configuration for a specific AWS service resource. "
            "Returns full config: VPC, SGs, encryption, scaling, capacity, env var keys. "
            f"Supported: {', '.join(_SERVICE_TYPES)}."
        ),
        "inputSchema": _schema(
            "Fetch service configuration",
            {
                "service_type":  {"type": "string",  "enum": _SERVICE_TYPES, "description": "AWS service type"},
                "resource_hint": {"type": "string",  "description": "Name or partial name of the resource"},
                "aws_profile":   {"type": "string",  "description": "AWS CLI profile name (optional)"},
                "region":        {"type": "string",  "description": "AWS region (default: us-east-1)", "default": "us-east-1"},
            },
            required=["service_type", "resource_hint"],
        ),
    },
    {
        "name": "cloudctl_tail_logs",
        "description": (
            "Tail recent CloudWatch log events for a resource. "
            "Auto-discovers the log group from the resource hint. "
            "Works for Lambda, ECS, API Gateway, RDS, and any CW Logs resource."
        ),
        "inputSchema": _schema(
            "Tail CloudWatch logs",
            {
                "resource_hint": {"type": "string",  "description": "Resource name or log group prefix"},
                "minutes":       {"type": "integer", "description": "How many minutes back (default: 30)", "default": 30},
                "max_events":    {"type": "integer", "description": "Max events to return (default: 200)", "default": 200},
                "aws_profile":   {"type": "string",  "description": "AWS CLI profile name (optional)"},
                "region":        {"type": "string",  "description": "AWS region (default: us-east-1)", "default": "us-east-1"},
            },
            required=["resource_hint"],
        ),
    },
    {
        "name": "cloudctl_get_event_timeline",
        "description": (
            "Build a correlated event timeline for an incident. "
            "Fetches CloudTrail, CW Logs, ECS events, Lambda logs, RDS events, "
            "and CodePipeline. Detects the inflection point and correlation pct. "
            "Quick timeline without full AI analysis."
        ),
        "inputSchema": _schema(
            "Get correlated event timeline",
            {
                "symptom":     {"type": "string",  "description": "Incident description (used to extract service hints)"},
                "minutes":     {"type": "integer", "description": "Look-back window in minutes (default: 60)", "default": 60},
                "aws_profile": {"type": "string",  "description": "AWS CLI profile name (optional)"},
                "region":      {"type": "string",  "description": "AWS region (default: us-east-1)", "default": "us-east-1"},
            },
            required=["symptom"],
        ),
    },
    {
        "name": "cloudctl_list_resources",
        "description": (
            "List all resource names for a given AWS service type. "
            "Use this when cloudctl_get_service_config returns found=false — "
            "it shows exact names you can pass as resource_hint. "
            f"Supported: {', '.join(_SERVICE_TYPES)}."
        ),
        "inputSchema": _schema(
            "List AWS resources by service type",
            {
                "service_type": {"type": "string", "enum": _SERVICE_TYPES, "description": "AWS service type to list"},
                "aws_profile":  {"type": "string", "description": "AWS CLI profile name (optional)"},
                "region":       {"type": "string", "description": "AWS region (default: us-east-1)", "default": "us-east-1"},
            },
            required=["service_type"],
        ),
    },
    # ── Infra tools ────────────────────────────────────────────
    {
        "name": "cloudctl_list_accounts",
        "description": "List all configured cloud accounts and their clouds.",
        "inputSchema": _schema("List configured accounts", {}),
    },
    {
        "name": "cloudctl_get_inventory",
        "description": "Get full infrastructure inventory (compute, storage, databases, cost, security) for a cloud account.",
        "inputSchema": _schema("Get inventory",
            {"cloud": _CLOUD_PROP, "account": _ACCOUNT_PROP, "region": _REGION_PROP}),
    },
    {
        "name": "cloudctl_list_compute",
        "description": "List compute instances (EC2, Azure VMs, GCE) across clouds.",
        "inputSchema": _schema("List compute",
            {"cloud": _CLOUD_PROP, "account": _ACCOUNT_PROP, "region": _REGION_PROP}),
    },
    {
        "name": "cloudctl_list_storage",
        "description": "List storage buckets and accounts (S3, Azure Blob, GCS) across clouds.",
        "inputSchema": _schema("List storage",
            {"cloud": _CLOUD_PROP, "account": _ACCOUNT_PROP, "region": _REGION_PROP}),
    },
    {
        "name": "cloudctl_list_databases",
        "description": "List database instances (RDS, Azure SQL, Cloud SQL) across clouds.",
        "inputSchema": _schema("List databases",
            {"cloud": _CLOUD_PROP, "account": _ACCOUNT_PROP, "region": _REGION_PROP}),
    },
    {
        "name": "cloudctl_check_security",
        "description": "Run a security audit — public buckets, open security groups, IAM issues.",
        "inputSchema": _schema("Check security",
            {"cloud": _CLOUD_PROP, "account": _ACCOUNT_PROP}),
    },
    # ── Cost tools ─────────────────────────────────────────────
    {
        "name": "cloudctl_get_cost_summary",
        "description": "Get total cost summary for cloud accounts.",
        "inputSchema": _schema("Get cost summary",
            {"cloud": _CLOUD_PROP, "account": _ACCOUNT_PROP}),
    },
    {
        "name": "cloudctl_get_cost_by_service",
        "description": "Get cost breakdown by cloud service (AWS Cost Explorer).",
        "inputSchema": _schema("Get cost by service",
            {"cloud": {"type": "string", "enum": ["aws", "azure", "gcp"], "default": "aws"},
             "account": _ACCOUNT_PROP}),
    },
    # ── AI tools ───────────────────────────────────────────────
    {
        "name": "cloudctl_ask",
        "description": "Ask an AI question about your cloud infrastructure. Fetches real data first.",
        "inputSchema": _schema("Ask AI",
            {"question": {"type": "string", "description": "Your question about the cloud infrastructure"},
             "cloud": _CLOUD_PROP, "account": _ACCOUNT_PROP},
            required=["question"]),
    },
    {
        "name": "cloudctl_analyze_logs",
        "description": "Analyze cloud log data using AI.",
        "inputSchema": _schema("Analyze logs",
            {"logs": {"type": "string", "description": "Log content to analyze"},
             "context_json": {"type": "string", "description": "Optional JSON context string", "default": "{}"}},
            required=["logs"]),
    },
    # ── Action tools ───────────────────────────────────────────
    {
        "name": "cloudctl_stop_compute",
        "description": "Stop a compute instance. Defaults to dry_run=true — set dry_run=false to execute.",
        "inputSchema": _schema("Stop compute",
            {"instance_id": {"type": "string", "description": "Instance ID to stop"},
             "cloud": {"type": "string", "enum": ["aws", "azure", "gcp"], "default": "aws"},
             "account": _ACCOUNT_PROP, "region": _REGION_PROP, "dry_run": _DRY_RUN_PROP},
            required=["instance_id"]),
    },
    {
        "name": "cloudctl_start_compute",
        "description": "Start a compute instance. Defaults to dry_run=true — set dry_run=false to execute.",
        "inputSchema": _schema("Start compute",
            {"instance_id": {"type": "string", "description": "Instance ID to start"},
             "cloud": {"type": "string", "enum": ["aws", "azure", "gcp"], "default": "aws"},
             "account": _ACCOUNT_PROP, "region": _REGION_PROP, "dry_run": _DRY_RUN_PROP},
            required=["instance_id"]),
    },
]


def _dispatch(tool_name: str, args: dict, progress=None) -> str:
    """Route a tool call to the appropriate handler. `progress` (a
    cloudctl.ai.progress.Progress) gets the live status of a diagnosis."""
    # ── Debug ──
    if tool_name == "cloudctl_debug_incident":
        # Route IDE/MCP diagnosis through the SAME VERDICT+PRISM graph the CLI
        # uses (parallel hypotheses, symptom verification, causal discrimination),
        # so IDE-driven diagnostics are as accurate as `cloudctl debug --agent`.
        from cloudctl.ai.graph_agent import debug_incident_graph  # noqa: PLC0415
        raw, _fetched = debug_incident_graph(
            symptom=args["symptom"],
            profile=args.get("aws_profile") or None,
            region=args.get("region", "us-east-1"),
            minutes=int(args.get("minutes", 60)),
            progress=progress,
        )
        return raw
    if tool_name == "cloudctl_get_service_config":
        from cloudctl.mcp.tools.debug import get_service_config  # noqa: PLC0415
        return get_service_config(
            service_type=args["service_type"],
            resource_hint=args["resource_hint"],
            profile=args.get("aws_profile") or None,
            region=args.get("region", "us-east-1"),
        )
    if tool_name == "cloudctl_tail_logs":
        from cloudctl.mcp.tools.debug import tail_logs  # noqa: PLC0415
        return tail_logs(
            resource_hint=args["resource_hint"],
            minutes=int(args.get("minutes", 30)),
            profile=args.get("aws_profile") or None,
            region=args.get("region", "us-east-1"),
            max_events=int(args.get("max_events", 200)),
        )
    if tool_name == "cloudctl_get_event_timeline":
        from cloudctl.mcp.tools.debug import get_event_timeline  # noqa: PLC0415
        return get_event_timeline(
            symptom=args["symptom"],
            profile=args.get("aws_profile") or None,
            region=args.get("region", "us-east-1"),
            minutes=int(args.get("minutes", 60)),
        )
    if tool_name == "cloudctl_list_resources":
        from cloudctl.mcp.tools.debug import list_resources  # noqa: PLC0415
        return list_resources(
            service_type=args["service_type"],
            profile=args.get("aws_profile") or None,
            region=args.get("region", "us-east-1"),
        )
    # ── Infra ──
    if tool_name == "cloudctl_list_accounts":
        from cloudctl.mcp.tools.infra import list_accounts  # noqa: PLC0415
        return list_accounts()
    if tool_name == "cloudctl_get_inventory":
        from cloudctl.mcp.tools.infra import get_inventory  # noqa: PLC0415
        return get_inventory(**{k: args.get(k, "") for k in ("cloud", "account", "region")})
    if tool_name == "cloudctl_list_compute":
        from cloudctl.mcp.tools.infra import list_compute  # noqa: PLC0415
        return list_compute(**{k: args.get(k, "") for k in ("cloud", "account", "region")})
    if tool_name == "cloudctl_list_storage":
        from cloudctl.mcp.tools.infra import list_storage  # noqa: PLC0415
        return list_storage(**{k: args.get(k, "") for k in ("cloud", "account", "region")})
    if tool_name == "cloudctl_list_databases":
        from cloudctl.mcp.tools.infra import list_databases  # noqa: PLC0415
        return list_databases(**{k: args.get(k, "") for k in ("cloud", "account", "region")})
    if tool_name == "cloudctl_check_security":
        from cloudctl.mcp.tools.infra import check_security  # noqa: PLC0415
        return check_security(**{k: args.get(k, "") for k in ("cloud", "account")})
    # ── Cost ──
    if tool_name == "cloudctl_get_cost_summary":
        from cloudctl.mcp.tools.cost import get_cost_summary  # noqa: PLC0415
        return get_cost_summary(**{k: args.get(k, "") for k in ("cloud", "account")})
    if tool_name == "cloudctl_get_cost_by_service":
        from cloudctl.mcp.tools.cost import get_cost_by_service  # noqa: PLC0415
        return get_cost_by_service(**{k: args.get(k, "") for k in ("cloud", "account")})
    # ── AI ──
    if tool_name == "cloudctl_ask":
        from cloudctl.mcp.tools.ai_tools import ask_cloud  # noqa: PLC0415
        return ask_cloud(
            question=args["question"],
            cloud=args.get("cloud", "all"),
            account=args.get("account", ""),
        )
    if tool_name == "cloudctl_analyze_logs":
        from cloudctl.mcp.tools.ai_tools import analyze_logs  # noqa: PLC0415
        return analyze_logs(
            logs=args["logs"],
            context_json=args.get("context_json", "{}"),
        )
    # ── Actions ──
    if tool_name == "cloudctl_stop_compute":
        from cloudctl.mcp.tools.action import stop_compute  # noqa: PLC0415
        return stop_compute(
            instance_id=args["instance_id"],
            cloud=args.get("cloud", "aws"),
            account=args.get("account", ""),
            region=args.get("region", ""),
            dry_run=args.get("dry_run", True),
        )
    if tool_name == "cloudctl_start_compute":
        from cloudctl.mcp.tools.action import start_compute  # noqa: PLC0415
        return start_compute(
            instance_id=args["instance_id"],
            cloud=args.get("cloud", "aws"),
            account=args.get("account", ""),
            region=args.get("region", ""),
            dry_run=args.get("dry_run", True),
        )

    return json.dumps({"error": f"Unknown tool: {tool_name}"})


def _run_tool(name: str, arguments: dict | None, progress=None) -> str:
    """Dispatch one tool call; never leak exception text (it can carry ARNs,
    account IDs or credentials)."""
    try:
        if progress is not None:
            return _dispatch(name, arguments or {}, progress)
        return _dispatch(name, arguments or {})
    except Exception as e:  # noqa: BLE001
        log.error("Tool %s failed: %s", name, type(e).__name__)
        return json.dumps({"error": "Tool execution failed"})


# Tools that run long enough to need live progress (a diagnosis takes minutes).
_PROGRESS_TOOLS = frozenset({"cloudctl_debug_incident"})


def _sends_over_mcp(ev) -> bool:
    """Which progress events go to the client as notifications: milestones,
    slow notices and heartbeats; every cloud read only in verbose mode."""
    import os  # noqa: PLC0415
    from cloudctl.ai import progress as P  # noqa: PLC0415
    if ev.kind in (P.CHECK, P.CHECK_DONE):
        return os.environ.get("CLOUDCTL_PROGRESS", "").strip().lower() == "verbose"
    return True


async def _call_with_progress(name: str, arguments: dict | None, report) -> str:
    """Run a long tool off the event loop and stream its progress to the
    client: `report(progress, total, message)` is the SDK's progress sender
    (a no-op when the client sent no progress token). progress is seconds
    since the run started and total the run's hard time limit, so a client
    can draw a bar; message is the plain line a person reads."""
    from cloudctl.ai.progress import Progress  # noqa: PLC0415
    loop = asyncio.get_running_loop()
    prog = Progress()
    last = [0.0]

    def _swallow(fut) -> None:
        try:
            fut.exception()
        except BaseException:  # noqa: BLE001
            pass

    def sink(ev) -> None:
        if report is None or not _sends_over_mcp(ev):
            return
        p = max(last[0] + 0.001, round(ev.t, 3))     # must increase every time
        last[0] = p
        total = round(prog.limit_at - prog.t0, 1) if prog.limit_at else None
        try:
            fut = asyncio.run_coroutine_threadsafe(report(p, total, ev.message), loop)
            fut.add_done_callback(_swallow)
        except RuntimeError:                          # loop closed
            pass

    prog.add_sink(sink)
    prog.start_watchdog()
    try:
        return await asyncio.to_thread(_run_tool, name, arguments, prog)
    finally:
        prog.stop_watchdog()


def build_server():
    """Build the MCP server for whichever mcp SDK is installed.

    mcp 1.x registers handlers with decorators (server.list_tools()); mcp 2.x
    removed those and takes on_list_tools / on_call_tool callbacks in the
    constructor. Same tools and dispatch either way."""
    from mcp.server import Server  # noqa: PLC0415
    from mcp import types  # noqa: PLC0415

    def _tools() -> list:
        return [types.Tool(name=t["name"], description=t["description"],
                           inputSchema=t["inputSchema"]) for t in _TOOLS]

    if hasattr(Server, "list_tools"):            # mcp 1.x
        server = Server("cloudctl")

        @server.list_tools()
        async def list_tools() -> list:
            return _tools()

        @server.call_tool()
        async def call_tool(name: str, arguments: dict) -> list:
            if name in _PROGRESS_TOOLS:
                report = None
                try:
                    rc = server.request_context
                    token = getattr(rc.meta, "progressToken", None) if rc.meta else None
                    if token is not None:
                        async def report(p, total, message, _s=rc.session, _t=token):
                            try:
                                await _s.send_progress_notification(_t, p, total, message=message)
                            except TypeError:       # an SDK without message support
                                await _s.send_progress_notification(_t, p, total)
                except Exception:  # noqa: BLE001 — no request context: no progress
                    report = None
                text = await _call_with_progress(name, arguments, report)
            else:
                text = _run_tool(name, arguments)
            return [types.TextContent(type="text", text=text)]

        return server

    async def on_list_tools(ctx, params):           # mcp 2.x
        return types.ListToolsResult(tools=_tools())

    async def on_call_tool(ctx, params):
        if params.name in _PROGRESS_TOOLS:
            session = getattr(ctx, "session", None)
            report = getattr(session, "report_progress", None)
            text = await _call_with_progress(params.name, params.arguments, report)
        else:
            text = _run_tool(params.name, params.arguments)
        is_error = text.startswith('{"error"')
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)],
                                    isError=is_error)

    return Server("cloudctl", on_list_tools=on_list_tools, on_call_tool=on_call_tool)


async def main() -> None:
    """Run the cloudctl MCP server over stdio."""
    from mcp.server.stdio import stdio_server  # noqa: PLC0415

    server = build_server()
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


def sync_main() -> None:
    """Synchronous entry point for the cloudctl-mcp script."""
    asyncio.run(main())


if __name__ == "__main__":
    sync_main()

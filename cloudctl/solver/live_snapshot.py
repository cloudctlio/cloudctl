"""Live snapshot: read an app's resources from AWS (read-only), whatever IaC tool deployed them.

Resources are found by name prefix (functions, queues, tables, buckets, buses, rules, HTTP
APIs); everything else is found from those (roles and policies from functions, mappings and
permissions from functions, routes/integrations/stages from the API, targets from rules).
Addresses are `<type>.<name without the prefix>` so they read the same in every IaC tool.

The deployed code is read from the function itself (GetFunction's code link), not from
the IaC folder. Metrics come from CloudWatch.

Only read calls: list_*, get_*, describe_*. `clients(service)` returns a boto3 client (or a
fake with the same methods in tests).
"""
from __future__ import annotations

import io
import json
import re
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone

from .hcl_snapshot import Resource, Snapshot


def _sfx(name: str, prefix: str) -> str:
    s = name[len(prefix) + 1:] if name.startswith(prefix + "-") else name
    s = re.sub(r"-\d{12}$", "", s)            # account id at the end of a bucket name
    return re.sub(r"[^A-Za-z0-9_]+", "_", s).strip("_") or "x"


def _pages(fn, key, **kw):
    """All pages of a list call, whichever paging style the service uses."""
    out, args = [], dict(kw)
    for _ in range(1000):
        r = fn(**args)
        out += r.get(key, [])
        if r.get("NextToken"):
            args["NextToken"] = r["NextToken"]
        elif r.get("NextMarker"):
            args["Marker"] = r["NextMarker"]
        elif r.get("IsTruncated") and r.get("Marker"):
            args["Marker"] = r["Marker"]
        elif r.get("LastEvaluatedTableName"):
            args["ExclusiveStartTableName"] = r["LastEvaluatedTableName"]
        else:
            break
    return out


def _statements(doc) -> list:
    if isinstance(doc, str):
        doc = json.loads(doc)
    st = doc.get("Statement", [])
    return st if isinstance(st, list) else [st]


def snapshot_from_aws(clients, prefix: str, region: str, fetch_code=None) -> Snapshot:
    lam, sqs, ddb, s3 = clients("lambda"), clients("sqs"), clients("dynamodb"), clients("s3")
    iam, ev, apig, sts = clients("iam"), clients("events"), clients("apigatewayv2"), clients("sts")
    account = sts.get_caller_identity()["Account"]
    res: dict[str, Resource] = {}
    code: dict[str, str] = {}
    notes: list[str] = []

    def add(t, addr, attrs):
        a = f"{t}.{addr}"
        n = 2
        while a in res:
            a = f"{t}.{addr}_{n}"
            n += 1
        res[a] = Resource(t, a, attrs)
        return a

    # Lambda functions, their roles, mappings, permissions and code.
    fns = [f for f in _pages(lam.list_functions, "Functions") if f["FunctionName"].startswith(prefix + "-")]
    roles: dict[str, str] = {}
    for f in fns:
        name = f["FunctionName"]
        cfg = lam.get_function(FunctionName=name)
        c = cfg["Configuration"]
        rc = cfg.get("Concurrency", {}).get("ReservedConcurrentExecutions")
        handler = c.get("Handler", "")
        code_file = handler.split(".")[0] + ".py"
        add("aws_lambda_function", _sfx(name, prefix), {
            "name": name, "arn": c["FunctionArn"], "role_arn": c["Role"], "timeout": c.get("Timeout", 3),
            "memory": c.get("MemorySize", 128), "reserved_concurrency": -1 if rc is None else rc,
            "env": dict((c.get("Environment") or {}).get("Variables", {})), "handler": handler,
            "code_file": code_file, "state": c.get("State", "Active")})
        roles[c["Role"]] = name
        try:
            src = (fetch_code or _fetch_code)(cfg.get("Code", {}).get("Location"), code_file)
            if src is not None:
                code[code_file] = src
        except Exception as exc:  # noqa: BLE001
            notes.append(f"{name}: code not readable ({type(exc).__name__})")
        for m in _pages(lam.list_event_source_mappings, "EventSourceMappings", FunctionName=name):
            add("aws_lambda_event_source_mapping", _sfx(name, prefix), {
                "source_arn": m.get("EventSourceArn"), "function": m["FunctionArn"].split(":function:")[-1].split(":")[0],
                "batch_size": m.get("BatchSize", 10), "enabled": m.get("State") in ("Enabled", "Enabling", "Updating")})
        try:
            pol = json.loads(lam.get_policy(FunctionName=name)["Policy"])
        except Exception:  # noqa: BLE001  (no resource policy)
            pol = {"Statement": []}
        for i, st in enumerate(_statements(pol)):
            princ = st.get("Principal", {})
            princ = princ.get("Service", princ.get("AWS", "*")) if isinstance(princ, dict) else princ
            cond = st.get("Condition", {})
            src_arn = (cond.get("ArnLike", {}) or {}).get("AWS:SourceArn") or (cond.get("ArnEquals", {}) or {}).get("AWS:SourceArn")
            add("aws_lambda_permission", f"{_sfx(name, prefix)}_{i}", {
                "function": name, "principal": princ, "source_arn": src_arn,
                "action": st.get("Action") if isinstance(st.get("Action"), str) else (st.get("Action") or ["?"])[0]})

    for role_arn in roles:
        rname = role_arn.split("/")[-1]
        rsfx = _sfx(rname, prefix)
        add("aws_iam_role", rsfx, {"name": rname, "arn": role_arn})
        for pn in _pages(iam.list_role_policies, "PolicyNames", RoleName=rname):
            doc = iam.get_role_policy(RoleName=rname, PolicyName=pn)["PolicyDocument"]
            add("aws_iam_role_policy", _sfx(pn, prefix), {"role": rname, "name": pn, "statements": _statements(doc)})
        for ap in _pages(iam.list_attached_role_policies, "AttachedPolicies", RoleName=rname):
            p = iam.get_policy(PolicyArn=ap["PolicyArn"])["Policy"]
            v = iam.get_policy_version(PolicyArn=ap["PolicyArn"], VersionId=p["DefaultVersionId"])["PolicyVersion"]
            add("aws_iam_role_policy", f"{rsfx}_managed_{_sfx(ap['PolicyName'], prefix)}",
                {"role": rname, "name": ap["PolicyName"], "statements": _statements(v["Document"]), "managed": True})

    # SQS queues.
    for url in sqs.list_queues(QueueNamePrefix=prefix + "-").get("QueueUrls", []):
        at = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"])["Attributes"]
        red = json.loads(at["RedrivePolicy"]) if at.get("RedrivePolicy") else None
        name = url.rsplit("/", 1)[-1]
        add("aws_sqs_queue", _sfx(name, prefix), {
            "name": name, "arn": at["QueueArn"], "url": url, "delay_seconds": int(at.get("DelaySeconds", 0)),
            "visibility_timeout": int(at.get("VisibilityTimeout", 30)),
            "retention": int(at.get("MessageRetentionPeriod", 345600)),
            "max_receive_count": int(red["maxReceiveCount"]) if red else None,
            "dlq_arn": red["deadLetterTargetArn"] if red else None})

    # DynamoDB tables.
    for tn in _pages(ddb.list_tables, "TableNames"):
        if not tn.startswith(prefix + "-"):
            continue
        t = ddb.describe_table(TableName=tn)["Table"]
        mode = (t.get("BillingModeSummary") or {}).get("BillingMode", "PROVISIONED")
        pt = t.get("ProvisionedThroughput") or {}
        add("aws_dynamodb_table", _sfx(tn, prefix), {
            "name": tn, "arn": t["TableArn"], "billing_mode": mode,
            "rcu": 0 if mode == "PAY_PER_REQUEST" else pt.get("ReadCapacityUnits", 0),
            "wcu": 0 if mode == "PAY_PER_REQUEST" else pt.get("WriteCapacityUnits", 0)})

    # S3 buckets.
    for b in s3.list_buckets().get("Buckets", []):
        if b["Name"].startswith(prefix + "-"):
            add("aws_s3_bucket", _sfx(b["Name"], prefix), {"name": b["Name"], "arn": f"arn:aws:s3:::{b['Name']}"})

    # EventBridge: the app's buses plus the default bus; rules on the app's buses, and the
    # app's rules (by prefix) on the default bus.
    res["aws::default_event_bus"] = Resource("aws_cloudwatch_event_bus", "aws::default_event_bus",
                                             {"name": "default", "arn": f"arn:aws:events:{region}:{account}:event-bus/default"})
    buses = [b for b in ev.list_event_buses(NamePrefix=prefix + "-").get("EventBuses", [])]
    for b in buses:
        add("aws_cloudwatch_event_bus", _sfx(b["Name"], prefix), {"name": b["Name"], "arn": b["Arn"]})
    for bus in [b["Name"] for b in buses] + ["default"]:
        kw = {"EventBusName": bus} if bus != "default" else {"EventBusName": "default", "NamePrefix": prefix + "-"}
        for r in _pages(ev.list_rules, "Rules", **kw):
            pat = r.get("EventPattern")
            radd = add("aws_cloudwatch_event_rule", _sfx(r["Name"], prefix), {
                "name": r["Name"], "arn": r["Arn"], "bus": bus, "pattern": json.loads(pat) if pat else None,
                "state": r.get("State", "ENABLED")})
            for tg in _pages(ev.list_targets_by_rule, "Targets", Rule=r["Name"], EventBusName=bus):
                add("aws_cloudwatch_event_target", f"{radd.split('.', 1)[1]}_{_sfx(tg['Id'], prefix)}",
                    {"rule": r["Name"], "bus": bus, "target_arn": tg["Arn"]})

    # API Gateway HTTP APIs.
    for api in _pages(apig.get_apis, "Items"):
        if not api["Name"].startswith(prefix + "-") and api["Name"] != prefix:
            continue
        aid = api["ApiId"]
        add("aws_apigatewayv2_api", _sfx(api["Name"], prefix), {
            "id": aid, "name": api["Name"], "execution_arn": f"arn:aws:execute-api:{region}:{account}:{aid}",
            "protocol": api.get("ProtocolType")})
        for it in _pages(apig.get_integrations, "Items", ApiId=aid):
            uri = it.get("IntegrationUri", "")
            m = re.search(r"function:([^/:]+)", uri)
            fname = m.group(1) if m else uri
            add("aws_apigatewayv2_integration", _sfx(fname, prefix), {
                "id": it["IntegrationId"], "api_id": aid, "function": fname,
                "integration_type": it.get("IntegrationType")})
        for rt in _pages(apig.get_routes, "Items", ApiId=aid):
            key = rt["RouteKey"]
            add("aws_apigatewayv2_route", re.sub(r"[^A-Za-z0-9]+", "_", key).strip("_").lower() or "default", {
                "api_id": aid, "route_key": key, "integration_id": (rt.get("Target") or "").removeprefix("integrations/")})
        for st in _pages(apig.get_stages, "Items", ApiId=aid):
            drs = st.get("DefaultRouteSettings") or {}
            add("aws_apigatewayv2_stage", "default" if st["StageName"] == "$default" else _sfx(st["StageName"], prefix), {
                "api_id": aid, "name": st["StageName"],
                "rate_limit": float(drs.get("ThrottlingRateLimit", 10000)),
                "burst_limit": int(drs.get("ThrottlingBurstLimit", 5000))})

    limit = lam.get_account_settings()["AccountLimit"]["ConcurrentExecutions"]
    snap = Snapshot(res, {"lambda_concurrency_limit": limit}, code)
    snap.notes = notes + ["not read: log groups, alarms, bucket public access blocks (no meaning in this spike)"]
    return snap


def _fetch_code(url: str | None, code_file: str) -> str | None:
    """Read the handler's source out of the deployed function's zip (a link AWS signs for GetFunction)."""
    if not url:
        return None
    with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310  (AWS-signed https link)
        data = r.read()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for n in z.namelist():
            if n.rsplit("/", 1)[-1] == code_file:
                return z.read(n).decode("utf-8", "replace")
    return None


def metrics_from_cloudwatch(clients, snap: Snapshot, *, rate_window_s: int = 600, duration_window_s: int = 3600,
                            lag_s: int = 120, now: datetime | None = None) -> dict:
    """Measured ranges for the model: each function's run time, and the API's total request rate.

    Run time: Average and Maximum Duration over the last hour (before and during the problem).
    A function with no invocations gets [0, its timeout]: unknown, so it proves nothing.
    Request rate: the HTTP API's Count over the last 10 minutes (ending 2 minutes ago, for
    CloudWatch's delay), +/-20%; how it splits across routes is left to the solver.
    """
    cw = clients("cloudwatch")
    now = now or datetime.now(timezone.utc)
    out: dict = {"duration_s": {}, "_read": {}}

    def stat(ns, metric, dims, start, end, period, stats):
        r = cw.get_metric_statistics(Namespace=ns, MetricName=metric, Dimensions=dims, StartTime=start,
                                     EndTime=end, Period=period, Statistics=stats)
        return r.get("Datapoints", [])

    for f in snap.of_type("aws_lambda_function"):
        at = f.attrs
        dps = stat("AWS/Lambda", "Duration", [{"Name": "FunctionName", "Value": at["name"]}],
                   now - timedelta(seconds=duration_window_s), now, 60, ["Average", "Maximum", "SampleCount"])
        n = sum(d.get("SampleCount", 0) for d in dps)
        if n:
            mean = sum(d["Average"] * d.get("SampleCount", 0) for d in dps) / n / 1000
            mx = max(d["Maximum"] for d in dps) / 1000
            out["duration_s"][at["name"]] = {"mean": [round(mean * 0.8, 4), round(mean * 1.2, 4)],
                                             "max": [round(mx, 4), round(mx, 4)]}
        else:
            out["duration_s"][at["name"]] = {"mean": [0.0, float(at["timeout"])], "max": [0.0, float(at["timeout"])]}
        out["_read"][f"duration {at['name']}"] = {"invocations": n}

    total, apis = 0.0, snap.of_type("aws_apigatewayv2_api")
    for api in apis:
        end = now - timedelta(seconds=lag_s)
        dps = stat("AWS/ApiGateway", "Count", [{"Name": "ApiId", "Value": api.attrs["id"]}],
                   end - timedelta(seconds=rate_window_s), end, 60, ["Sum"])
        cnt = sum(d.get("Sum", 0) for d in dps)
        total += cnt / rate_window_s
        out["_read"][f"requests {api.attrs['id']}"] = {"count": cnt, "window_s": rate_window_s}
    if apis:
        out["api_total_rps"] = [round(total * 0.8, 4), round(total * 1.2, 4)]
    out["_read"]["at"] = now.isoformat()
    return out


def boto3_clients(region: str):
    import boto3  # noqa: PLC0415
    from botocore.config import Config  # noqa: PLC0415

    cfg = Config(retries={"max_attempts": 5, "mode": "adaptive"}, read_timeout=30)
    cache: dict = {}

    def get(service: str):
        if service not in cache:
            cache[service] = boto3.client(service, region_name=region, config=cfg)
        return cache[service]
    return get



"""Read-only AWS probes for the trace engine.

Everything here only reads. Nothing needs to be turned on in the account:
the probes use what AWS keeps by default (service settings and state, the
default CloudWatch metrics, the Lambda and ECS log groups the services
already write, Step Functions execution history, the CloudTrail event
history that every account has for 90 days). X-Ray traces are read only as
an extra signal, and only when they are already there.

Each answer may be partial. A call that is refused or fails is not an error
for the investigation: the probe notes what it couldn't read in
``Observation.missing`` and the engine lowers its confidence and says so.

How a hop is found in the account, in order:
  1. names the caller passes (``names={"live-name": "iac.address"}``)
  2. terraform.tfstate next to the IaC (local state only)
  3. CloudFormation stacks (CloudFormation and CDK): logical id -> physical id
  4. the name the IaC gives the resource (``name = "${var.prefix}-worker"``),
     matched against what the service lists

The optional ``cloud_check`` asks IAM's policy simulator for a second opinion
on a permission (read-only). Reachability Analyzer is never called: it creates
resources and costs money."""

from __future__ import annotations

import json
import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cloudctl.debug.trace.flowmap import FlowMap, _policies_of, norm_type
from cloudctl.debug.trace.model import ChangeRecord, Observation

_ERR_RX = re.compile(r"error|exception|denied|timed out|timeout|refused|unreachable|fail|throttl|"
                     r"Task timed out|REPORT RequestId|status code [45]\d\d", re.I)
_IAC_AGENT = re.compile(r"terraform|opentofu|cloudformation|pulumi|aws-cdk|cdktf|crossplane", re.I)
_AUTO_AGENT = re.compile(r"\.amazonaws\.com$|^AWS Internal$", re.I)
_ID_KEYS = {"functionName", "queueUrl", "groupId", "roleName", "policyName", "name", "tableName", "ruleName",
            "stateMachineArn", "service", "cluster", "bucketName", "uUID", "uuid", "apiId", "restApiId",
            "eventBusName", "parameterName", "Name", "GroupId", "FunctionName", "QueueUrl", "SecurityGroupRuleIds",
            "securityGroupRuleIds", "policyArn", "logGroupName", "topicArn", "keyId"}
_READ_PREFIX = ("Get", "List", "Describe", "Head", "Lookup", "Search", "Select", "Scan", "Query", "Batch Get",
                "Decrypt", "Generate", "Assume", "Receive", "Poll", "Filter", "Test", "Simulate", "Validate")
_LOG_LIMIT = 200


def _iso(t: datetime | None) -> str | None:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def _err_code(exc: Exception) -> str:
    try:
        return exc.response["Error"]["Code"]  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        return type(exc).__name__


class AwsSource:
    """TraceSource over a boto3 session. Read-only."""

    def __init__(self, session, fm: FlowMap, names: dict[str, str] | None = None,
                 end: datetime | None = None, minutes: int = 30, lookback_hours: int = 24,
                 stacks: list[str] | None = None, use_simulator: bool = True):
        self.session = session
        self.fm = fm
        self.end = end or datetime.now(timezone.utc)
        self.start = self.end - timedelta(minutes=minutes)
        self.before_start = self.start - timedelta(minutes=minutes)
        self.lookback = self.end - timedelta(hours=lookback_hours)
        self.stacks = stacks
        self._given = dict(names or {})
        self._phys: dict[str, dict] | None = None
        self._clients: dict[str, Any] = {}
        self._cache: dict = {}
        self.cloud_check = self._simulate if use_simulator else None
        self.unreadable: list[str] = []

    # ---- plumbing -------------------------------------------------------
    def _c(self, svc: str):
        if svc not in self._clients:
            self._clients[svc] = self.session.client(svc)
        return self._clients[svc]

    def _try(self, what: str, fn, default=None, missing: list | None = None):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001
            note = f"{what}: couldn't read ({_err_code(exc)})"
            (missing if missing is not None else self.unreadable).append(note)
            return default

    # ---- names: IaC address <-> live resource ---------------------------
    def _resolve(self) -> dict[str, dict]:
        """{address: {"name":..., "arn":..., "id":...}} for every node it could find."""
        if self._phys is not None:
            return self._phys
        phys: dict[str, dict] = {}
        for live, addr in self._given.items():
            phys.setdefault(addr, {})["name"] = live
        self._from_tfstate(phys)
        if any(t in ("cloudformation", "cdk") for t in (self.fm.tools or [])) or self.stacks:
            self._from_stacks(phys)
        self._from_name_templates(phys)
        self._phys = phys
        return phys

    def _from_tfstate(self, phys: dict) -> None:
        if not self.fm.root:
            return
        sf = Path(self.fm.root) / "terraform.tfstate"
        if not sf.exists():
            return
        try:
            st = json.loads(sf.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        for r in st.get("resources") or []:
            if r.get("mode") != "managed":
                continue
            addr = f"{r.get('type')}.{r.get('name')}"
            if r.get("module"):
                addr = f"{r['module']}.{addr}"
            inst = (r.get("instances") or [{}])[0]
            a = inst.get("attributes") or {}
            if addr in self.fm.nodes and addr not in phys:
                phys[addr] = {"name": a.get("function_name") or a.get("name") or a.get("bucket") or a.get("id"),
                              "arn": a.get("arn"), "id": a.get("id"), "url": a.get("url")}

    def _from_stacks(self, phys: dict) -> None:
        cfn = self._c("cloudformation")
        names = self.stacks
        if not names:
            names = []
            pages = self._try("CloudFormation stacks", lambda: list(
                cfn.get_paginator("list_stacks").paginate(
                    StackStatusFilter=["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
                                       "IMPORT_COMPLETE"])), [])
            for p in pages or []:
                names += [s["StackName"] for s in p.get("StackSummaries", [])]
        wanted = {a for a in self.fm.nodes if "." not in a or a.count(".") == 0}
        best: tuple[int, list] = (0, [])
        for sn in names[:60]:
            res = self._try(f"stack {sn}", lambda sn=sn: [r for p in cfn.get_paginator("list_stack_resources")
                                                           .paginate(StackName=sn) for r in p["StackResourceSummaries"]],
                            [])
            hits = [r for r in res or [] if _logical_match(r["LogicalResourceId"], wanted)]
            if len(hits) > best[0]:
                best = (len(hits), res)
        for r in best[1]:
            addr = _logical_match(r["LogicalResourceId"], wanted)
            if addr and addr not in phys:
                phys[addr] = {"name": r.get("PhysicalResourceId"), "id": r.get("PhysicalResourceId"),
                              "type": r.get("ResourceType")}

    def _from_name_templates(self, phys: dict) -> None:
        from cloudctl.debug.trace.ruleout import declared_names  # noqa: PLC0415
        pats = declared_names(self.fm)
        listing: dict[str, list[tuple[str, dict]]] = {}
        for rx, addr in pats:
            if addr in phys or addr not in self.fm.nodes:
                continue
            kind = _service_of(self.fm.rtypes.get(addr, ""), addr)
            if not kind:
                continue
            if kind not in listing:
                listing[kind] = self._list(kind)
            hits = [(n, meta) for n, meta in listing[kind] if rx.match(n)]
            if len(hits) == 1:
                phys[addr] = {"name": hits[0][0], **hits[0][1]}

    def _list(self, kind: str) -> list[tuple[str, dict]]:
        out: list[tuple[str, dict]] = []
        def pages(svc, op, key, **kw):
            return [x for p in self._c(svc).get_paginator(op).paginate(**kw) for x in p.get(key, [])]
        if kind == "lambda":
            for f in self._try("Lambda functions", lambda: pages("lambda", "list_functions", "Functions"), []) or []:
                out.append((f["FunctionName"], {"arn": f.get("FunctionArn")}))
        elif kind == "sqs":
            for u in self._try("SQS queues", lambda: pages("sqs", "list_queues", "QueueUrls"), []) or []:
                out.append((u.rsplit("/", 1)[-1], {"url": u}))
        elif kind == "sfn":
            for m in self._try("state machines", lambda: pages("stepfunctions", "list_state_machines", "stateMachines"),
                               []) or []:
                out.append((m["name"], {"arn": m["stateMachineArn"]}))
        elif kind == "dynamodb":
            for t in self._try("DynamoDB tables", lambda: pages("dynamodb", "list_tables", "TableNames"), []) or []:
                out.append((t, {}))
        elif kind == "sg":
            for g in self._try("security groups", lambda: pages("ec2", "describe_security_groups", "SecurityGroups"),
                               []) or []:
                out.append((g["GroupName"], {"id": g["GroupId"]}))
        elif kind == "events_rule":
            for bus in ["default"] + [b["Name"] for b in (self._try(
                    "event buses", lambda: self._c("events").list_event_buses().get("EventBuses", []), []) or [])
                    if b["Name"] != "default"]:
                for r in self._try("event rules", lambda bus=bus: self._c("events").list_rules(
                        EventBusName=bus).get("Rules", []), []) or []:
                    out.append((r["Name"], {"arn": r.get("Arn"), "bus": bus}))
        elif kind == "ecs":
            for cl in self._try("ECS clusters", lambda: pages("ecs", "list_clusters", "clusterArns"), []) or []:
                for s in self._try("ECS services", lambda cl=cl: pages("ecs", "list_services", "serviceArns",
                                                                         cluster=cl), []) or []:
                    out.append((s.rsplit("/", 1)[-1], {"arn": s, "cluster": cl}))
        elif kind == "iam_role":
            for r in self._try("IAM roles", lambda: pages("iam", "list_roles", "Roles"), []) or []:
                out.append((r["RoleName"], {"arn": r["Arn"]}))
        elif kind == "ssm":
            for p in self._try("SSM parameters", lambda: pages("ssm", "describe_parameters", "Parameters"), []) or []:
                out.append((p["Name"], {}))
        elif kind == "s3":
            for b in self._try("S3 buckets", lambda: self._c("s3").list_buckets().get("Buckets", []), []) or []:
                out.append((b["Name"], {}))
        elif kind == "apigw2":
            for a in self._try("HTTP APIs", lambda: self._c("apigatewayv2").get_apis().get("Items", []), []) or []:
                out.append((a["Name"], {"id": a["ApiId"]}))
        return out

    def names(self) -> dict[str, str]:
        out = {}
        for addr, p in self._resolve().items():
            for k in ("name", "arn", "id", "url"):
                v = p.get(k)
                if v:
                    out[str(v)] = addr
                    if k == "url":
                        out[str(v).rsplit("/", 1)[-1]] = addr
        return out

    def window(self) -> dict:
        return {"start": _iso(self.start), "end": _iso(self.end), "last_healthy": None}

    # ---- observe ---------------------------------------------------------
    def observe(self, node: str) -> Observation:
        obs = Observation(node=node)
        p = self._resolve().get(node)
        kind = _service_of(self.fm.rtypes.get(node, ""), node)
        if not kind:
            obs.missing.append("no probe for this kind of resource yet")
            return obs
        if not p or not p.get("name") and not p.get("id"):
            obs.missing.append("couldn't find this resource in the account (no state file, stack or matching name)")
            return obs
        fn = getattr(self, f"_obs_{kind}", None)
        if fn is None:
            obs.missing.append(f"no probe for {kind} yet")
            return obs
        fn(obs, p)
        return obs

    def _metric(self, ns: str, name: str, dims: dict, stat: str = "Sum", before: bool = False,
                missing: list | None = None) -> float | None:
        s, e = (self.before_start, self.start) if before else (self.start, self.end)
        cw = self._c("cloudwatch")
        def run():
            r = cw.get_metric_data(
                MetricDataQueries=[{"Id": "m", "MetricStat": {
                    "Metric": {"Namespace": ns, "MetricName": name,
                               "Dimensions": [{"Name": k, "Value": v} for k, v in dims.items()]},
                    "Period": max(60, int((e - s).total_seconds())), "Stat": stat}, "ReturnData": True}],
                StartTime=s, EndTime=e)
            vals = r["MetricDataResults"][0].get("Values") or []
            if not vals:
                return 0.0 if stat == "Sum" else None
            return float(sum(vals)) if stat == "Sum" else float(max(vals))
        return self._try(f"metric {name}", run, None, missing)

    def _logs(self, obs: Observation, group: str, pattern: str | None = None) -> None:
        logs = self._c("logs")
        def run():
            kw = {"logGroupName": group, "startTime": int(self.start.timestamp() * 1000),
                  "endTime": int(self.end.timestamp() * 1000), "limit": 1000}
            if pattern:
                kw["filterPattern"] = pattern
            r = logs.filter_log_events(**kw)
            return r.get("events", [])
        evs = self._try(f"log group {group}", run, None, obs.missing)
        if evs is None:
            return
        obs.read.append("recent log lines")
        picked = [e for e in evs if _ERR_RX.search(e.get("message", ""))][-_LOG_LIMIT:]
        ok = [e for e in evs if not _ERR_RX.search(e.get("message", ""))]
        if ok:
            picked.append(ok[-1])        # one healthy line keeps last_ok honest
        for e in sorted(picked, key=lambda e: e.get("timestamp", 0)):
            obs.lines.append({"time": _iso(datetime.fromtimestamp(e["timestamp"] / 1000, timezone.utc)),
                              "text": e.get("message", "").strip()[:2000], "source": "logs"})

    def _obs_lambda(self, obs: Observation, p: dict) -> None:
        name = p.get("name") or p.get("id")
        lam = self._c("lambda")
        cfg = self._try("function configuration", lambda: lam.get_function_configuration(FunctionName=name),
                        {}, obs.missing)
        if cfg:
            obs.read.append("function configuration")
            obs.config["timeout"] = cfg.get("Timeout")
            obs.metrics["timeout_s"] = cfg.get("Timeout")
            obs.config["role"] = cfg.get("Role")
            sgs = (cfg.get("VpcConfig") or {}).get("SecurityGroupIds") or []
            if sgs:
                obs.config["security_groups"] = sgs
            if cfg.get("State") not in (None, "Active"):
                obs.lines.append({"time": _iso(self.end), "text": f"function state {cfg.get('State')}: "
                                  f"{cfg.get('StateReason', '')}", "source": "state"})
        d = {"FunctionName": name}
        for key, metric in (("errors", "Errors"), ("in", "Invocations")):
            obs.metrics[f"{key}_now"] = self._metric("AWS/Lambda", metric, d, missing=obs.missing)
            obs.metrics[f"{key}_before"] = self._metric("AWS/Lambda", metric, d, before=True, missing=obs.missing)
        obs.metrics["throttles_now"] = self._metric("AWS/Lambda", "Throttles", d, missing=obs.missing)
        obs.read += ["Errors", "Invocations", "Throttles"]
        self._logs(obs, f"/aws/lambda/{name}")
        durs = []
        for ln in obs.lines:
            m = re.search(r"REPORT RequestId.*?Duration: ([\d.]+) ms", ln["text"])
            if m:
                durs.append(float(m.group(1)))
        if durs:
            obs.metrics["durations_ms"] = durs
            obs.read.append("REPORT lines")
        obs.metrics = {k: v for k, v in obs.metrics.items() if v is not None}

    def _obs_sqs(self, obs: Observation, p: dict) -> None:
        sqs = self._c("sqs")
        url = p.get("url") or self._try("queue url", lambda: sqs.get_queue_url(QueueName=p["name"])["QueueUrl"],
                                        None, obs.missing)
        if not url:
            return
        name = url.rsplit("/", 1)[-1]
        attrs = self._try("queue attributes", lambda: sqs.get_queue_attributes(
            QueueUrl=url, AttributeNames=["All"])["Attributes"], {}, obs.missing)
        is_dlq = self._is_dlq(obs.node, name)
        if attrs:
            obs.read.append("queue attributes")
            depth = int(attrs.get("ApproximateNumberOfMessages", 0))
            obs.metrics["dlq_now" if is_dlq else "backlog_now"] = depth
            if attrs.get("RedrivePolicy"):
                obs.config["redrive"] = attrs["RedrivePolicy"]
        d = {"QueueName": name}
        before = self._metric("AWS/SQS", "ApproximateNumberOfMessagesVisible", d, stat="Maximum", before=True,
                              missing=obs.missing)
        if before is not None:
            obs.metrics["dlq_before" if is_dlq else "backlog_before"] = before
        if not is_dlq:
            for key, metric in (("in", "NumberOfMessagesSent"), ("out", "NumberOfMessagesDeleted")):
                obs.metrics[f"{key}_now"] = self._metric("AWS/SQS", metric, d, missing=obs.missing)
                obs.metrics[f"{key}_before"] = self._metric("AWS/SQS", metric, d, before=True, missing=obs.missing)
            obs.read += ["NumberOfMessagesSent", "NumberOfMessagesDeleted"]
        obs.metrics = {k: v for k, v in obs.metrics.items() if v is not None}

    def _is_dlq(self, node: str, name: str) -> bool:
        if re.search(r"dlq|dead", f"{node} {name}", re.I):
            return True
        text = " ".join(self.fm.texts.get(a, "") for a in self.fm.nodes if a != node)
        return bool(re.search(rf"deadLetterTargetArn[^\n]*{re.escape(node.rsplit('.', 1)[-1])}", text))

    def _obs_ecs(self, obs: Observation, p: dict) -> None:
        ecs = self._c("ecs")
        cluster = p.get("cluster")
        name = p.get("arn") or p.get("name")
        if not cluster:
            for cl in self._try("ECS clusters", lambda: ecs.list_clusters().get("clusterArns", []), [], obs.missing):
                svcs = self._try("ECS services", lambda cl=cl: ecs.describe_services(cluster=cl, services=[name])
                                 .get("services", []), [], obs.missing)
                if svcs:
                    cluster = cl
                    break
        if not cluster:
            obs.missing.append("couldn't find the service's cluster")
            return
        svcs = self._try("service", lambda: ecs.describe_services(cluster=cluster, services=[name])["services"],
                         [], obs.missing)
        if not svcs:
            return
        s = svcs[0]
        obs.read.append("service running count")
        obs.metrics["running"], obs.metrics["desired"] = s.get("runningCount"), s.get("desiredCount")
        for ev in (s.get("events") or [])[:20]:
            t = ev.get("createdAt")
            if t and t >= self.start - timedelta(minutes=30):
                obs.lines.append({"time": _iso(t), "text": ev.get("message", ""), "source": "service events"})
        sgs = (((s.get("networkConfiguration") or {}).get("awsvpcConfiguration") or {}).get("securityGroups") or [])
        if sgs:
            obs.config["security_groups"] = sgs
        td = self._try("task definition", lambda: ecs.describe_task_definition(
            taskDefinition=s["taskDefinition"])["taskDefinition"], {}, obs.missing)
        if td.get("taskRoleArn"):
            obs.config["role"] = td["taskRoleArn"]
        for c in td.get("containerDefinitions") or []:
            lc = (c.get("logConfiguration") or {}).get("options") or {}
            if lc.get("awslogs-group"):
                self._logs(obs, lc["awslogs-group"])
                break
        # finished work: messages taken off the queue it reads, when the flow map knows it
        for q in sorted(self.fm.refs.get(obs.node, set())):
            if norm_type(self.fm.rtypes.get(q, "")).endswith("sqs_queue") and not self._is_dlq(q, q):
                qp = self._resolve().get(q) or {}
                qn = (qp.get("url") or qp.get("name") or "").rsplit("/", 1)[-1]
                if qn:
                    obs.metrics["out_now"] = self._metric("AWS/SQS", "NumberOfMessagesDeleted", {"QueueName": qn},
                                                          missing=obs.missing)
                    obs.metrics["out_before"] = self._metric("AWS/SQS", "NumberOfMessagesDeleted",
                                                             {"QueueName": qn}, before=True, missing=obs.missing)
                    obs.read.append("NumberOfMessagesDeleted")
                break
        obs.metrics = {k: v for k, v in obs.metrics.items() if v is not None}

    def _obs_sfn(self, obs: Observation, p: dict) -> None:
        sfn = self._c("stepfunctions")
        arn = p.get("arn") or p.get("id")
        if not arn or not arn.startswith("arn:"):
            hit = [a for n, m in self._list("sfn") for a in [m.get("arn")] if n == p.get("name")]
            arn = hit[0] if hit else None
        if not arn:
            obs.missing.append("couldn't find the state machine")
            return
        failed = self._try("failed executions", lambda: sfn.list_executions(
            stateMachineArn=arn, statusFilter="FAILED", maxResults=50).get("executions", []), [], obs.missing)
        ok = self._try("succeeded executions", lambda: sfn.list_executions(
            stateMachineArn=arn, statusFilter="SUCCEEDED", maxResults=100).get("executions", []), [], obs.missing)
        obs.read.append("failed executions")
        recent = [e for e in failed if e.get("startDate") and e["startDate"] >= self.start]
        for e in recent[:10]:
            hist = self._try("execution history", lambda e=e: sfn.get_execution_history(
                executionArn=e["executionArn"], reverseOrder=True, maxResults=5).get("events", []), [], obs.missing)
            fail = next((h for h in hist if h.get("type") == "ExecutionFailed"), {})
            det = fail.get("executionFailedEventDetails") or {}
            obs.lines.append({"time": _iso(e.get("stopDate") or e.get("startDate")),
                              "text": f"Execution FAILED: errorType={det.get('error', '')} "
                                      f"errorMessage='{(det.get('cause') or '')[:500]}'", "source": "executions"})
        obs.metrics["errors_now"] = len(recent)
        obs.metrics["errors_before"] = len([e for e in failed if e.get("startDate")
                                            and self.before_start <= e["startDate"] < self.start])
        obs.metrics["out_now"] = len([e for e in ok if e.get("startDate") and e["startDate"] >= self.start])
        obs.metrics["out_before"] = len([e for e in ok if e.get("startDate")
                                         and self.before_start <= e["startDate"] < self.start])
        good = [e.get("stopDate") for e in ok if e.get("stopDate")]
        if good:
            obs.metrics["last_ok"] = _iso(max(good))

    def _obs_dynamodb(self, obs: Observation, p: dict) -> None:
        name = p.get("name") or p.get("id")
        t = self._try("table", lambda: self._c("dynamodb").describe_table(TableName=name)["Table"], {}, obs.missing)
        if t:
            obs.read.append("table status")
            if t.get("TableStatus") != "ACTIVE":
                obs.lines.append({"time": _iso(self.end), "text": f"table status {t.get('TableStatus')}",
                                  "source": "state"})
        d = {"TableName": name}
        obs.metrics["throttles_now"] = self._metric("AWS/DynamoDB", "ThrottledRequests", d, missing=obs.missing)
        obs.metrics["errors_now"] = self._metric("AWS/DynamoDB", "SystemErrors", d, missing=obs.missing)
        obs.metrics["errors_before"] = self._metric("AWS/DynamoDB", "SystemErrors", d, before=True,
                                                    missing=obs.missing)
        obs.metrics = {k: v for k, v in obs.metrics.items() if v is not None}

    def _obs_events_rule(self, obs: Observation, p: dict) -> None:
        ev = self._c("events")
        kw = {"Name": p.get("name") or p.get("id")}
        if p.get("bus") and p["bus"] != "default":
            kw["EventBusName"] = p["bus"]
        r = self._try("rule", lambda: ev.describe_rule(**kw), {}, obs.missing)
        if r:
            obs.read.append("rule state")
            obs.config["enabled"] = r.get("State") == "ENABLED"
            if r.get("State") != "ENABLED":
                obs.lines.append({"time": _iso(self.end), "text": f"rule state {r.get('State')}", "source": "state"})
        d = {"RuleName": kw["Name"]}
        if kw.get("EventBusName"):
            d["EventBusName"] = kw["EventBusName"]
        obs.metrics["in_now"] = self._metric("AWS/Events", "MatchedEvents", d, missing=obs.missing)
        obs.metrics["in_before"] = self._metric("AWS/Events", "MatchedEvents", d, before=True, missing=obs.missing)
        obs.metrics["errors_now"] = self._metric("AWS/Events", "FailedInvocations", d, missing=obs.missing)
        obs.metrics["errors_before"] = self._metric("AWS/Events", "FailedInvocations", d, before=True,
                                                    missing=obs.missing)
        obs.metrics = {k: v for k, v in obs.metrics.items() if v is not None}

    def _obs_apigw2(self, obs: Observation, p: dict) -> None:
        d = {"ApiId": p.get("id") or p.get("name")}
        obs.metrics["errors_now"] = self._metric("AWS/ApiGateway", "5xx", d, missing=obs.missing)
        obs.metrics["errors_before"] = self._metric("AWS/ApiGateway", "5xx", d, before=True, missing=obs.missing)
        obs.metrics["in_now"] = self._metric("AWS/ApiGateway", "Count", d, missing=obs.missing)
        obs.metrics["in_before"] = self._metric("AWS/ApiGateway", "Count", d, before=True, missing=obs.missing)
        obs.read += ["5xx", "Count"]
        obs.metrics = {k: v for k, v in obs.metrics.items() if v is not None}

    def _obs_sg(self, obs: Observation, p: dict) -> None:
        obs.config.update(self.config(obs.node))
        if obs.config.get("egress") is not None:
            obs.read.append("security group rules")

    def _obs_sg_rule(self, obs: Observation, p: dict) -> None:
        self._obs_sg(obs, p)

    def _obs_ssm(self, obs: Observation, p: dict) -> None:
        obs.config.update(self.config(obs.node))

    def _obs_s3(self, obs: Observation, p: dict) -> None:
        obs.missing.append("S3 keeps no request metrics unless they're turned on; failures show on the caller's side")

    def _obs_iam_role(self, obs: Observation, p: dict) -> None:
        obs.missing.append("a role has no state of its own; it's checked through the hops that use it")

    def _obs_esm(self, obs: Observation, p: dict) -> None:
        uid = p.get("id")
        if not uid:
            obs.missing.append("couldn't find the event source mapping")
            return
        m = self._try("event source mapping", lambda: self._c("lambda").get_event_source_mapping(UUID=uid),
                      {}, obs.missing)
        if m:
            obs.read.append("mapping state")
            obs.config["enabled"] = m.get("State") in ("Enabled", "Enabling", "Updating")
            obs.config["batch_size"] = m.get("BatchSize")
            res = m.get("LastProcessingResult") or ""
            if res and res not in ("OK", "No records processed"):
                obs.lines.append({"time": _iso(m.get("LastModified")), "text": f"last processing result: {res}",
                                  "source": "state"})

    # ---- config / policies ---------------------------------------------
    def config(self, node: str) -> dict:
        key = ("config", node)
        if key in self._cache:
            return self._cache[key]
        out: dict = {}
        p = self._resolve().get(node) or {}
        kind = _service_of(self.fm.rtypes.get(node, ""), node)
        if kind == "sg" and (p.get("id") or p.get("name")):
            gid = p.get("id") if str(p.get("id", "")).startswith("sg-") else None
            kw = {"GroupIds": [gid]} if gid else {"Filters": [{"Name": "group-name", "Values": [p.get("name")]}]}
            gs = self._try("security group rules", lambda: self._c("ec2").describe_security_groups(**kw)
                           .get("SecurityGroups", []), [])
            if gs:
                out["egress"] = _egress(gs[0].get("IpPermissionsEgress") or [])
        elif kind == "sg_rule":
            # a rule resource: the group it belongs to holds the live rules
            for g in sorted(self.fm.refs.get(node, set())):
                if _service_of(self.fm.rtypes.get(g, ""), g) == "sg" and g != node:
                    out = self.config(g)
                    break
        elif kind == "lambda":
            name = p.get("name")
            cfg = self._try("function configuration", lambda: self._c("lambda").get_function_configuration(
                FunctionName=name), {}) if name else {}
            if cfg:
                out["timeout"] = cfg.get("Timeout")
                out["role"] = cfg.get("Role")
                sgs = (cfg.get("VpcConfig") or {}).get("SecurityGroupIds") or []
                if sgs:
                    out["egress"] = self._egress_of(sgs)
        elif kind == "ecs" and p:
            out.update(self._ecs_settings(p))
        elif kind == "ssm" and p.get("name"):
            v = self._try("parameter", lambda: self._c("ssm").get_parameter(Name=p["name"])["Parameter"], {})
            if v:
                out["value"] = v.get("Value")
        self._cache[key] = out
        return out

    def _ecs_settings(self, p: dict) -> dict:
        ecs = self._c("ecs")
        cl = p.get("cluster")
        if not cl:
            return {}
        svcs = self._try("service", lambda: ecs.describe_services(cluster=cl, services=[p.get("arn") or p["name"]])
                         ["services"], [])
        if not svcs:
            return {}
        out: dict = {}
        sgs = (((svcs[0].get("networkConfiguration") or {}).get("awsvpcConfiguration") or {}).get("securityGroups")
               or [])
        if sgs:
            out["egress"] = self._egress_of(sgs)
        td = self._try("task definition", lambda: ecs.describe_task_definition(
            taskDefinition=svcs[0]["taskDefinition"])["taskDefinition"], {})
        if td.get("taskRoleArn"):
            out["role"] = td["taskRoleArn"]
        return out

    def _egress_of(self, sg_ids: list[str]) -> list[dict]:
        gs = self._try("security group rules", lambda: self._c("ec2").describe_security_groups(GroupIds=sg_ids)
                       .get("SecurityGroups", []), [])
        rules: list[dict] = []
        for g in gs or []:
            rules += _egress(g.get("IpPermissionsEgress") or [])
        return rules

    def policies(self, node: str) -> list:
        """The policy documents of the role the hop runs as: inline and attached."""
        key = ("pol", node)
        if key in self._cache:
            return self._cache[key]
        role_arn = self.config(node).get("role")
        if not role_arn:
            for pol in sorted(_policies_of(self.fm, node)):
                pp = self._resolve().get(pol) or {}
                if pp.get("name") and _service_of(self.fm.rtypes.get(pol, ""), pol) == "iam_role":
                    role_arn = pp.get("arn") or pp["name"]
                    break
        docs: list = []
        if role_arn:
            role = role_arn.rsplit("/", 1)[-1]
            iam = self._c("iam")
            for pn in self._try("role policies", lambda: iam.list_role_policies(RoleName=role)["PolicyNames"], []):
                doc = self._try("role policy", lambda pn=pn: iam.get_role_policy(RoleName=role, PolicyName=pn)
                                ["PolicyDocument"], None)
                if doc:
                    docs.append(_doc(doc))
            for ap in self._try("attached policies", lambda: iam.list_attached_role_policies(RoleName=role)
                                ["AttachedPolicies"], []):
                pol = self._try("policy", lambda ap=ap: iam.get_policy(PolicyArn=ap["PolicyArn"])["Policy"], {})
                if pol:
                    v = self._try("policy version", lambda ap=ap, pol=pol: iam.get_policy_version(
                        PolicyArn=ap["PolicyArn"], VersionId=pol["DefaultVersionId"])["PolicyVersion"]["Document"],
                                  None)
                    if v:
                        docs.append(_doc(v))
            self._cache[("role", node)] = role_arn
        self._cache[key] = docs
        return docs

    def _simulate(self, what: str, **kw) -> dict:
        """Second opinion from IAM's policy simulator. Read-only."""
        if what != "iam":
            return {"result": "not_checked", "why": "no read-only cloud check for this"}
        role = next((v for (k, n), v in self._cache.items() if k == "role"), None)
        if not role or not str(role).startswith("arn:"):
            return {"result": "not_checked", "why": "the role's ARN wasn't known"}
        r = self._try("policy simulator", lambda: self._c("iam").simulate_principal_policy(
            PolicySourceArn=role, ActionNames=[kw["action"]], ResourceArns=[kw["target"]]), None)
        if not r:
            return {"result": "not_checked", "why": "the policy simulator couldn't be called"}
        dec = (r.get("EvaluationResults") or [{}])[0].get("EvalDecision", "")
        return {"result": "allowed" if dec == "allowed" else "denied", "decision": dec, "check": "IAM policy simulator"}

    # ---- changes ---------------------------------------------------------
    def changes(self, start: str | None = None, end: str | None = None) -> list[ChangeRecord]:
        ct = self._c("cloudtrail")
        s = datetime.fromisoformat(start.replace("Z", "+00:00")) if start else self.lookback
        e = datetime.fromisoformat(end.replace("Z", "+00:00")) if end else self.end
        rows: list[dict] = []
        def run():
            pag = ct.get_paginator("lookup_events")
            for page in pag.paginate(LookupAttributes=[{"AttributeKey": "ReadOnly", "AttributeValue": "false"}],
                                     StartTime=s, EndTime=e, PaginationConfig={"MaxItems": 3000}):
                rows.extend(page.get("Events", []))
            return rows
        self._try("CloudTrail event history", run, [])
        out: list[ChangeRecord] = []
        for r in rows:
            try:
                ev = json.loads(r.get("CloudTrailEvent") or "{}")
            except ValueError:
                continue
            out += change_records(ev)
        out.sort(key=lambda c: c.time or "")
        return out


# ---- helpers -----------------------------------------------------------------
def change_records(ev: dict) -> list[ChangeRecord]:
    """One CloudTrail management event as setting-level change records."""
    name = ev.get("eventName", "")
    if ev.get("errorCode") or name.startswith(_READ_PREFIX) or ev.get("readOnly") is True:
        return []
    ua = ev.get("userAgent") or ""
    ident = ev.get("userIdentity") or {}
    actor = (ident.get("sessionContext") or {}).get("sessionIssuer", {}).get("userName") or ident.get("userName") \
        or ident.get("invokedBy") or ident.get("type") or ""
    route = "iac" if _IAC_AGENT.search(ua) else (
        "automation" if _AUTO_AGENT.search(ident.get("invokedBy") or "") or ident.get("type") == "AWSService"
        else "manual" if ua else "unknown")
    req = ev.get("requestParameters") or {}
    ids = _identifiers(req)
    res = ", ".join(dict.fromkeys(ids)) or ",".join(r.get("ARN", "") for r in ev.get("resources") or []) or name
    settings = list(_leaves(req))
    t = ev.get("eventTime")
    base = {"resource": res, "time": t, "actor": actor, "route": route, "source": "audit_log", "event": name}
    if not settings:
        return [ChangeRecord(setting="", **base)]
    return [ChangeRecord(setting=k, after=v, **base) for k, v in settings]


def _identifiers(req: dict) -> list[str]:
    out = []
    def walk(d, depth=0):
        if depth > 4 or not isinstance(d, dict):
            return
        for k, v in d.items():
            if k in _ID_KEYS and isinstance(v, (str, int)):
                s = str(v)
                out.append(s.rsplit("/", 1)[-1] if k in ("queueUrl", "QueueUrl") else s)
            elif isinstance(v, dict):
                walk(v, depth + 1)
    walk(req)
    return out


def _leaves(req: dict, prefix: str = "", depth: int = 0):
    """(setting path, value) for what a call set. Identifiers are skipped;
    policy documents are parsed and kept whole; EC2's items wrappers and
    request wrappers are dropped; a repeated segment is folded."""
    if depth > 6:
        return
    for k, v in (req or {}).items():
        if k in _ID_KEYS and depth <= 1:
            continue
        seg = "" if (k == "items" or k.endswith("Request")) else k
        path = ".".join(x for x in (prefix, seg) if x)
        parts = path.split(".")
        if len(parts) >= 2 and parts[-1] == parts[-2]:
            path = ".".join(parts[:-1])
        if re.search(r"policy(Document)?$|^Policy$|AssumeRolePolicyDocument", k, re.I) and isinstance(v, str):
            yield path, _doc(v)
        elif isinstance(v, dict):
            yield from _leaves(v, path, depth + 1)
        elif isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
            if len(v) == 1:
                yield from _leaves(v[0], path, depth + 1)
            else:
                yield path, v
        elif k not in _ID_KEYS:
            yield path, v


def _doc(v):
    if isinstance(v, dict):
        return v
    s = urllib.parse.unquote(str(v))
    try:
        return json.loads(s)
    except ValueError:
        return s


def _egress(perms: list[dict]) -> list[dict]:
    out = []
    for p in perms:
        proto = p.get("IpProtocol", "-1")
        cidrs = [r.get("CidrIp") for r in p.get("IpRanges") or []] + \
                [r.get("CidrIpv6") for r in p.get("Ipv6Ranges") or []] + \
                [f"prefix-list:{r.get('PrefixListId')}" for r in p.get("PrefixListIds") or []] + \
                [f"sg:{r.get('GroupId')}" for r in p.get("UserIdGroupPairs") or []]
        for c in cidrs or [""]:
            out.append({"protocol": "all" if proto == "-1" else proto, "from_port": p.get("FromPort", -1),
                        "to_port": p.get("ToPort", -1), "cidr": c})
    return out


_SERVICE = (
    ("lambda_event_source_mapping", "esm"), ("eventsourcemapping", "esm"),
    ("lambda_function", "lambda"), ("lambda.function", "lambda"), ("lambda_", None),
    ("sqs_queue_policy", None), ("sqs_queue", "sqs"), ("sqs.queue", "sqs"),
    ("sfn_state_machine", "sfn"), ("stepfunctions", "sfn"), ("statemachine", "sfn"),
    ("dynamodb_table", "dynamodb"), ("dynamodb.table", "dynamodb"),
    ("security_group_egress_rule", "sg_rule"), ("security_group_rule", "sg_rule"), ("security_group", "sg"),
    ("securitygroup", "sg"),
    ("cloudwatch_event_rule", "events_rule"), ("events.rule", "events_rule"), ("events_rule", "events_rule"),
    ("ecs_service", "ecs"), ("ecs.service", "ecs"), ("fargateservice", "ecs"),
    ("iam_role_policy", None), ("iam_role", "iam_role"), ("iam.role", "iam_role"),
    ("ssm_parameter", "ssm"), ("ssm.parameter", "ssm"), ("stringparameter", "ssm"),
    ("s3_bucket", "s3"), ("s3.bucket", "s3"),
    ("apigatewayv2_api", "apigw2"), ("apigatewayv2.api", "apigw2"), ("httpapi", "apigw2"),
)


def _service_of(rtype: str, addr: str = "") -> str | None:
    t = norm_type(rtype or "").lower() + " " + (rtype or "").lower().replace("::", ".")
    for key, svc in _SERVICE:
        if key in t:
            return svc
    return None


def _logical_match(logical: str, wanted: set[str]) -> str | None:
    """A CloudFormation logical id to the node it declares. CDK appends an
    8-character hash to the construct path, so a prefix match is enough."""
    if logical in wanted:
        return logical
    m = re.match(r"^(.*?)([0-9A-F]{8})$", logical)
    if m and m.group(1) in wanted:
        return m.group(1)
    hits = [w for w in wanted if logical.startswith(w) and len(logical) - len(w) <= 10]
    return max(hits, key=len) if hits else None


def probe_all(source: AwsSource, nodes: list[str], workers: int = 8) -> dict[str, Observation]:
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return dict(zip(nodes, ex.map(source.observe, nodes)))


__all__ = ["AwsSource", "change_records", "probe_all"]

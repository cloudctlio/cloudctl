"""Offline stand-in for live reads: Terraform files -> a snapshot of deployed resources.

The real design reads every resource's live settings from the cloud. This spike has no
AWS access, so it evaluates the Terraform itself and fills in what AWS would report for
settings the code leaves out (the hidden defaults: an SQS queue's delay is 0, a rule is
ENABLED, a mapping is enabled, reserved concurrency is unset). Out-of-band changes (drift)
are applied to the snapshot afterwards, the way a live read would see them.

Only the HCL needed by plain app Terraform is supported: string interpolation, references,
lists, objects, jsonencode(). Anything else raises HclError rather than guessing.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

ACCOUNT = "123456789012"
REGION = "us-east-1"


class HclError(Exception):
    pass


# ── tiny HCL expression parser ───────────────────────────────────────────────


class _P:
    def __init__(self, s: str):
        self.s, self.i = s, 0

    def ws(self):
        while self.i < len(self.s) and self.s[self.i] in " \t\r\n,":
            self.i += 1

    def peek(self) -> str:
        self.ws()
        return self.s[self.i] if self.i < len(self.s) else ""

    def expr(self):
        c = self.peek()
        if c == '"':
            return self.string()
        if c == "[":
            self.i += 1
            items = []
            while self.peek() != "]":
                items.append(self.expr())
            self.i += 1
            return ("list", items)
        if c == "{":
            self.i += 1
            items = []
            while self.peek() != "}":
                k = self.string() if self.peek() == '"' else ("lit", self.ident())
                self.ws()
                if self.s[self.i] not in "=:":
                    raise HclError(f"expected = in object at {self.s[self.i:self.i + 30]!r}")
                self.i += 1
                items.append((k, self.expr()))
            self.i += 1
            return ("obj", items)
        m = re.match(r"-?\d+(\.\d+)?", self.s[self.i:])
        if m:
            self.i += m.end()
            return ("lit", float(m.group()) if "." in m.group() else int(m.group()))
        name = self.ident()
        if name in ("true", "false"):
            return ("lit", name == "true")
        if name == "null":
            return ("lit", None)
        if self.peek() == "(":
            self.i += 1
            args = []
            while self.peek() != ")":
                args.append(self.expr())
            self.i += 1
            return ("call", name, args)
        parts = [name]
        while self.i < len(self.s) and self.s[self.i] in ".[":
            if self.s[self.i] == ".":
                self.i += 1
                parts.append(self.ident())
            else:
                self.i += 1
                parts.append(self.expr())
                self.ws()
                self.i += 1  # ]
        return ("ref", parts)

    def ident(self) -> str:
        self.ws()
        m = re.match(r"[A-Za-z_][A-Za-z0-9_\-]*", self.s[self.i:])
        if not m:
            raise HclError(f"unsupported HCL near {self.s[self.i:self.i + 40]!r}")
        self.i += m.end()
        return m.group()

    def string(self):
        assert self.s[self.i] == '"'
        self.i += 1
        parts, buf = [], ""
        while True:
            ch = self.s[self.i]
            if ch == "\\":
                buf += self.s[self.i + 1]
                self.i += 2
            elif ch == '"':
                self.i += 1
                break
            elif self.s.startswith("${", self.i):
                if buf:
                    parts.append(("lit", buf))
                    buf = ""
                self.i += 2
                parts.append(self.expr())
                self.ws()
                if self.s[self.i] != "}":
                    raise HclError("unclosed interpolation")
                self.i += 1
            else:
                buf += ch
                self.i += 1
        if buf or not parts:
            parts.append(("lit", buf))
        return ("str", parts)


def parse_value(v):
    """hcl2's raw value -> AST."""
    if isinstance(v, str):
        s = v.strip()
        if s.startswith('"'):
            return _P(s).string()
        if s.startswith("${") and s.endswith("}"):
            p = _P(s[2:-1])
            out = p.expr()
            p.ws()
            if p.i != len(p.s):
                raise HclError(f"trailing text in {s[:60]!r}")
            return out
        return ("lit", s)
    if isinstance(v, list):
        return ("list", [parse_value(x) for x in v])
    if isinstance(v, dict):
        return ("obj", [(("lit", k.strip('"')), parse_value(x)) for k, x in v.items() if not k.startswith("__")])
    return ("lit", v)


# ── snapshot ─────────────────────────────────────────────────────────────────


@dataclass
class Resource:
    type: str
    address: str          # IaC address, e.g. aws_sqs_queue.orders
    attrs: dict = field(default_factory=dict)

    @property
    def rid(self) -> str:
        return self.address


@dataclass
class Snapshot:
    resources: dict[str, Resource]
    account: dict
    code: dict[str, str]  # file name -> source

    def of_type(self, t: str) -> list[Resource]:
        return [r for r in self.resources.values() if r.type == t]

    def clone(self) -> "Snapshot":
        return copy.deepcopy(self)

    def to_json(self) -> dict:
        return {"account": self.account,
                "resources": {a: {"type": r.type, **r.attrs} for a, r in sorted(self.resources.items())}}


def _short_id(s: str) -> str:
    return hashlib.sha1(s.encode()).hexdigest()[:8]


class _Evaluator:
    def __init__(self, app_dir: Path):
        import hcl2  # optional dependency (pip install cctl[solver])

        self.dir = app_dir
        self.vars: dict = {}
        self.memo: dict = {}
        self.blocks: dict[str, dict] = {}
        self.data: dict[str, dict] = {}
        for f in sorted(app_dir.glob("*.tf")):
            doc = hcl2.load(f.open())
            for v in doc.get("variable", []):
                for name, body in v.items():
                    d = body.get("default")
                    self.vars[name.strip('"')] = self.ev(parse_value(d)) if d is not None else None
            for r in doc.get("resource", []):
                for t, named in r.items():
                    for n, body in named.items():
                        self.blocks[f"{t.strip(chr(34))}.{n.strip(chr(34))}"] = body
            for d in doc.get("data", []):
                for t, named in d.items():
                    for n, body in named.items():
                        self.data[f"{t.strip(chr(34))}.{n.strip(chr(34))}"] = body
        self.memo: dict = {}

    # value evaluation
    def ev(self, ast):
        kind = ast[0]
        if kind == "lit":
            return ast[1]
        if kind == "str":
            vals = [self.ev(p) for p in ast[1]]
            return vals[0] if len(vals) == 1 and not isinstance(vals[0], str) else "".join(str(v) for v in vals)
        if kind == "list":
            return [self.ev(x) for x in ast[1]]
        if kind == "obj":
            return {(self.ev(k) if k[0] != "lit" else k[1]): self.ev(v) for k, v in ast[1]}
        if kind == "call":
            name, args = ast[1], [self.ev(a) for a in ast[2]]
            if name == "jsonencode":
                return json.dumps(args[0])
            raise HclError(f"function {name}() not supported")
        if kind == "ref":
            return self.ref(ast[1])
        raise HclError(f"bad ast {kind}")

    def ref(self, parts):
        if parts[0] == "var":
            return self.vars[parts[1]]
        if parts[0] == "path":
            return str(self.dir)
        if parts[0] == "data":
            key = f"{parts[1]}.{parts[2]}"
            if parts[1] == "aws_caller_identity":
                return ACCOUNT
            if parts[1] == "archive_file":
                src = self.ev(parse_value(self.data[key]["source_file"]))
                return {"output_path": f"code:{Path(src).name}", "output_base64sha256": _short_id(src)}[parts[3]]
            if parts[1] == "aws_iam_policy_document":
                return "{}"
            raise HclError(f"data source {key} not supported")
        addr = f"{parts[0]}.{parts[1]}"
        return self.attr(addr, parts[2])

    def raw(self, addr: str, name: str, default=None):
        body = self.blocks[addr]
        if name not in body:
            return default
        return self.ev(parse_value(body[name]))

    def block(self, addr: str, name: str) -> dict:
        b = self.blocks[addr].get(name)
        if not b:
            return {}
        b = b[0] if isinstance(b, list) else b
        return {k: self.ev(parse_value(v)) for k, v in b.items() if not k.startswith("__")}

    def attr(self, addr: str, a: str):
        key = (addr, a)
        if key not in self.memo:
            self.memo[key] = self._attr(addr, a)
        return self.memo[key]

    def _attr(self, addr: str, a: str):
        t = addr.split(".")[0]
        R, A = REGION, ACCOUNT
        if t == "aws_sqs_queue":
            name = self.raw(addr, "name")
            return {"name": name, "arn": f"arn:aws:sqs:{R}:{A}:{name}",
                    "url": f"https://sqs.{R}.amazonaws.com/{A}/{name}", "id": f"https://sqs.{R}.amazonaws.com/{A}/{name}"}[a]
        if t == "aws_dynamodb_table":
            name = self.raw(addr, "name")
            return {"name": name, "id": name, "arn": f"arn:aws:dynamodb:{R}:{A}:table/{name}"}[a]
        if t == "aws_s3_bucket":
            name = self.raw(addr, "bucket")
            return {"bucket": name, "id": name, "arn": f"arn:aws:s3:::{name}"}[a]
        if t == "aws_lambda_function":
            name = self.raw(addr, "function_name")
            arn = f"arn:aws:lambda:{R}:{A}:function:{name}"
            return {"function_name": name, "id": name, "arn": arn,
                    "invoke_arn": f"arn:aws:apigateway:{R}:lambda:path/2015-03-31/functions/{arn}/invocations"}[a]
        if t == "aws_iam_role":
            name = self.raw(addr, "name")
            return {"name": name, "id": name, "arn": f"arn:aws:iam::{A}:role/{name}"}[a]
        if t == "aws_cloudwatch_event_bus":
            name = self.raw(addr, "name")
            return {"name": name, "id": name, "arn": f"arn:aws:events:{R}:{A}:event-bus/{name}"}[a]
        if t == "aws_cloudwatch_event_rule":
            name = self.raw(addr, "name")
            bus = self.raw(addr, "event_bus_name", "default")
            arn = f"arn:aws:events:{R}:{A}:rule/{name}" if bus == "default" else f"arn:aws:events:{R}:{A}:rule/{bus}/{name}"
            return {"name": name, "id": name, "arn": arn}[a]
        if t == "aws_cloudwatch_log_group":
            name = self.raw(addr, "name")
            return {"name": name, "arn": f"arn:aws:logs:{R}:{A}:log-group:{name}"}[a]
        if t == "aws_apigatewayv2_api":
            api_id = _short_id(self.raw(addr, "name"))
            return {"id": api_id, "execution_arn": f"arn:aws:execute-api:{R}:{A}:{api_id}"}[a]
        if t in ("aws_apigatewayv2_integration", "aws_apigatewayv2_route", "aws_apigatewayv2_stage",
                 "aws_lambda_event_source_mapping"):
            if a in ("id", "uuid"):
                return _short_id(addr)
        if t == "aws_apigatewayv2_stage" and a == "invoke_url":
            return "https://example.invalid/"
        v = self.raw(addr, a)
        if v is None:
            raise HclError(f"attribute {addr}.{a} not known offline")
        return v


def _lambda_from_arn(v: str) -> str:
    """function name from a name, function ARN or API Gateway invoke ARN."""
    m = re.search(r"function:([^/:]+)", v)
    return m.group(1) if m else v


def snapshot_from_terraform(app_dir: str | Path) -> Snapshot:
    ev = _Evaluator(Path(app_dir))
    out: dict[str, Resource] = {}
    for addr in ev.blocks:
        t = addr.split(".")[0]
        g = lambda name, d=None: ev.raw(addr, name, d)  # noqa: E731
        A = lambda name: ev.attr(addr, name)  # noqa: E731
        if t == "aws_lambda_function":
            env = ev.block(addr, "environment").get("variables", {})
            handler = g("handler")
            rc = g("reserved_concurrent_executions", -1)
            attrs = {"name": A("function_name"), "arn": A("arn"), "role_arn": g("role"),
                     "timeout": g("timeout", 3), "memory": g("memory_size", 128),
                     "reserved_concurrency": -1 if rc is None else rc, "env": dict(env),
                     "handler": handler, "code_file": str(g("filename")).removeprefix("code:"), "state": "Active"}
        elif t == "aws_lambda_event_source_mapping":
            attrs = {"source_arn": g("event_source_arn"), "function": _lambda_from_arn(g("function_name")),
                     "batch_size": g("batch_size", 10), "enabled": g("enabled", True)}
        elif t == "aws_lambda_permission":
            attrs = {"function": _lambda_from_arn(g("function_name")), "principal": g("principal"),
                     "source_arn": g("source_arn"), "action": g("action")}
        elif t == "aws_sqs_queue":
            red = g("redrive_policy")
            red = json.loads(red) if red else None
            attrs = {"name": A("name"), "arn": A("arn"), "url": A("url"), "delay_seconds": g("delay_seconds", 0),
                     "visibility_timeout": g("visibility_timeout_seconds", 30),
                     "retention": g("message_retention_seconds", 345600),
                     "max_receive_count": red["maxReceiveCount"] if red else None,
                     "dlq_arn": red["deadLetterTargetArn"] if red else None}
        elif t == "aws_dynamodb_table":
            attrs = {"name": A("name"), "arn": A("arn"), "billing_mode": g("billing_mode", "PROVISIONED"),
                     "rcu": g("read_capacity", 0), "wcu": g("write_capacity", 0)}
        elif t == "aws_s3_bucket":
            attrs = {"name": A("bucket"), "arn": A("arn")}
        elif t == "aws_cloudwatch_event_bus":
            attrs = {"name": A("name"), "arn": A("arn")}
        elif t == "aws_cloudwatch_event_rule":
            pat = g("event_pattern")
            attrs = {"name": A("name"), "arn": A("arn"), "bus": g("event_bus_name", "default"),
                     "pattern": json.loads(pat) if pat else None, "state": g("state", "ENABLED")}
        elif t == "aws_cloudwatch_event_target":
            attrs = {"rule": g("rule"), "bus": g("event_bus_name", "default"), "target_arn": g("arn")}
        elif t == "aws_apigatewayv2_api":
            attrs = {"id": A("id"), "name": g("name"), "execution_arn": A("execution_arn"), "protocol": g("protocol_type")}
        elif t == "aws_apigatewayv2_integration":
            attrs = {"id": A("id"), "api_id": g("api_id"), "function": _lambda_from_arn(g("integration_uri")),
                     "integration_type": g("integration_type")}
        elif t == "aws_apigatewayv2_route":
            target = g("target") or ""
            attrs = {"api_id": g("api_id"), "route_key": g("route_key"),
                     "integration_id": target.removeprefix("integrations/")}
        elif t == "aws_apigatewayv2_stage":
            drs = ev.block(addr, "default_route_settings")
            attrs = {"api_id": g("api_id"), "name": g("name"),
                     "rate_limit": float(drs.get("throttling_rate_limit", 10000)),
                     "burst_limit": int(drs.get("throttling_burst_limit", 5000))}
        elif t == "aws_iam_role":
            attrs = {"name": A("name"), "arn": A("arn")}
        elif t == "aws_iam_role_policy":
            pol = json.loads(g("policy"))
            st = pol["Statement"]
            attrs = {"role": g("role"), "name": g("name"), "statements": st if isinstance(st, list) else [st]}
        else:
            attrs = {"unmodeled": True}
        out[addr] = Resource(t, addr, attrs)

    # Implicit resources every account has: the default event bus.
    out["aws::default_event_bus"] = Resource("aws_cloudwatch_event_bus", "aws::default_event_bus",
                                             {"name": "default", "arn": f"arn:aws:events:{REGION}:{ACCOUNT}:event-bus/default"})
    code = {p.name: p.read_text() for p in (Path(app_dir) / "src").glob("*.py")}
    account = {"lambda_concurrency_limit": 1000}
    return Snapshot(out, account, code)


def apply_tf_edits(src_dir: Path, dst_dir: Path, edits: list[dict]) -> None:
    """Copy an app and apply catalog-style text edits (exact before -> after)."""
    import shutil

    src_dir, dst_dir = Path(src_dir), Path(dst_dir)
    if src_dir.resolve() != dst_dir.resolve():
        shutil.copytree(src_dir, dst_dir, dirs_exist_ok=True)
    for e in edits:
        p = dst_dir / e["file"]
        text = p.read_text()
        if e["before"] not in text:
            raise HclError(f"edit does not apply to {e['file']}")
        p.write_text(text.replace(e["before"], e["after"], 1))

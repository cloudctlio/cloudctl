"""Type meanings for the AWS resource types the orders app uses, and the AWS wiring checks.

Each meaning says, in general terms, what a type's settings do to a request passing
through it. Nothing here names an app, a resource name or a test fault.

Covered: Lambda function, event source mapping, Lambda permission, SQS queue, DynamoDB
table, S3 bucket, EventBridge bus / rule / target, API Gateway HTTP API / integration /
route / stage, IAM role + inline policy, the account's Lambda concurrency pool.
Anything else is kept as an unmodeled resource and never appears in a proof.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field

import z3

from .code_calls import Call, CodeInfo, analyze
from .hcl_snapshot import Snapshot
from .model import Facts

ON_DEMAND_CAP = 40000.0      # DynamoDB on-demand per-table default limit (units/s)
APIGW_SYNC_LIMIT_S = 30.0    # HTTP API integration timeout ceiling


def _as_list(v):
    return v if isinstance(v, list) else [v]


def _glob(pattern: str, value: str, case=False) -> bool:
    if case:
        return fnmatch.fnmatchcase(value.lower(), pattern.lower())
    return fnmatch.fnmatchcase(value, pattern)


def statement_matches(st: dict, action: str, arn: str) -> bool | None:
    """True/False if the statement applies to (action, arn); None if it uses what we don't model."""
    if any(k in st for k in ("Condition", "NotAction", "NotResource", "Principal", "NotPrincipal")):
        return None
    acts = _as_list(st.get("Action", []))
    res = _as_list(st.get("Resource", []))
    return any(_glob(a, action, case=True) for a in acts) and any(_glob(r, arn) for r in res)


def pattern_matches(pattern: dict | None, event: dict) -> bool | None:
    """EventBridge pattern vs an event's source/detail-type. None if the pattern uses other keys."""
    if not pattern:
        return False
    fields = {"source": event.get("source"), "detail-type": event.get("detail_type")}
    for k, allowed in pattern.items():
        if k not in fields or not isinstance(allowed, list) or not all(isinstance(a, str) for a in allowed):
            return None
        if fields[k] not in allowed:
            return False
    return True


@dataclass
class Ctx:
    snap: Snapshot
    facts: Facts
    metrics: dict
    targets: dict
    code: dict[str, CodeInfo] = field(default_factory=dict)       # function address -> code
    unmodeled: list[str] = field(default_factory=list)
    rates: dict = field(default_factory=dict)                      # function address -> [rate vars]
    table_load: dict = field(default_factory=dict)                 # (table addr, kind) -> [rate exprs]
    stage_load: dict = field(default_factory=dict)                 # api id -> [rate exprs]


class AwsModel:
    def __init__(self, snap: Snapshot, metrics: dict, targets: dict):
        self.c = Ctx(snap, Facts(), metrics, targets)
        self.F = self.c.facts
        self.S = snap
        self.goals: dict[str, z3.BoolRef] = {}
        self._compile_settings()
        self._read_code()

    # ── settings ────────────────────────────────────────────────────────────
    def _compile_settings(self):
        F, S = self.F, self.S
        fns = self.S.of_type("aws_lambda_function")
        self.fn_names = [f.address for f in fns]
        self.queues = [q.address for q in S.of_type("aws_sqs_queue")]
        self.tables = [t.address for t in S.of_type("aws_dynamodb_table")]
        self.buckets = [b.address for b in S.of_type("aws_s3_bucket")]
        self.buses = [b.address for b in S.of_type("aws_cloudwatch_event_bus")]
        self.rules = [r.address for r in S.of_type("aws_cloudwatch_event_rule")]
        self.integrations = [i.address for i in S.of_type("aws_apigatewayv2_integration")]

        F.number("account.lambda_concurrency_limit", S.account["lambda_concurrency_limit"], lo=0)
        self._src("account.lambda_concurrency_limit", "account", "lambda_concurrency_limit")
        for f in fns:
            a, at = f.address, f.attrs
            F.boolean(f"{a}.active", at["state"] == "Active", iac=a)
            F.number(f"{a}.timeout", at["timeout"], iac=a, lo=1, hi=900)
            F.number(f"{a}.reserved_concurrency", at["reserved_concurrency"], iac=a, lo=-1)
            self._src(f"{a}.active", a, "state")
            self._src(f"{a}.timeout", a, "timeout")
            self._src(f"{a}.reserved_concurrency", a, "reserved_concurrency")
        for m in S.of_type("aws_lambda_event_source_mapping"):
            a, at = m.address, m.attrs
            F.boolean(f"{a}.enabled", bool(at["enabled"]), iac=a)
            F.ref(f"{a}.function", self._fn_by(at["function"]), self.fn_names, iac=a, shown=at["function"])
            F.ref(f"{a}.event_source", self._by_attr(self.queues, "arn", at["source_arn"]), self.queues, iac=a,
                  shown=at["source_arn"])
            self._src(f"{a}.enabled", a, "enabled")
            self._src(f"{a}.function", a, "function")
            self._src(f"{a}.event_source", a, "source_arn")
        for q in S.of_type("aws_sqs_queue"):
            a, at = q.address, q.attrs
            F.number(f"{a}.delay_seconds", at["delay_seconds"], iac=a, lo=0, hi=900)
            F.number(f"{a}.visibility_timeout", at["visibility_timeout"], iac=a, lo=0, hi=43200)
            self._src(f"{a}.delay_seconds", a, "delay_seconds")
            self._src(f"{a}.visibility_timeout", a, "visibility_timeout")
        for t in S.of_type("aws_dynamodb_table"):
            a, at = t.address, t.attrs
            F.boolean(f"{a}.on_demand", at["billing_mode"] == "PAY_PER_REQUEST", iac=a)
            F.number(f"{a}.write_capacity", at["wcu"] or 0, iac=a, lo=0)
            F.number(f"{a}.read_capacity", at["rcu"] or 0, iac=a, lo=0)
            self._src(f"{a}.on_demand", a, "billing_mode")
            self._src(f"{a}.write_capacity", a, "wcu")
            self._src(f"{a}.read_capacity", a, "rcu")
        for r in S.of_type("aws_cloudwatch_event_rule"):
            a, at = r.address, r.attrs
            F.boolean(f"{a}.enabled", at["state"] == "ENABLED", iac=a)
            F.ref(f"{a}.event_bus", self._by_attr(self.buses, "name", at["bus"]), self.buses, iac=a, shown=at["bus"])
            self.F._new(f"{a}.event_pattern", "setting", at["pattern"], a)
            self.F.by_name[f"{a}.event_pattern"].shown = str(at["pattern"])
            self._src(f"{a}.enabled", a, "state")
            self._src(f"{a}.event_bus", a, "bus")
            self._src(f"{a}.event_pattern", a, "pattern")
        for t in S.of_type("aws_cloudwatch_event_target"):
            a, at = t.address, t.attrs
            F.ref(f"{a}.target", self._by_attr(self.fn_names, "arn", at["target_arn"]), self.fn_names, iac=a,
                  shown=at["target_arn"])
            self._src(f"{a}.target", a, "target_arn")
        for r in S.of_type("aws_apigatewayv2_route"):
            a, at = r.address, r.attrs
            self.F._new(f"{a}.route_key", "setting", at["route_key"], a)
            F.ref(f"{a}.integration", self._by_attr(self.integrations, "id", at["integration_id"]),
                  self.integrations, iac=a, shown=at["integration_id"])
            self._src(f"{a}.route_key", a, "route_key")
            self._src(f"{a}.integration", a, "integration_id")
        for i in S.of_type("aws_apigatewayv2_integration"):
            a, at = i.address, i.attrs
            F.ref(f"{a}.function", self._fn_by(at["function"]), self.fn_names, iac=a, shown=at["function"])
            self._src(f"{a}.function", a, "function")
        for s in S.of_type("aws_apigatewayv2_stage"):
            a, at = s.address, s.attrs
            F.number(f"{a}.throttle_rate", at["rate_limit"], iac=a, lo=0)
            self._src(f"{a}.throttle_rate", a, "rate_limit")
        for p in S.of_type("aws_lambda_permission"):
            self.F._new(f"{p.address}.grant", "setting", p.attrs, p.address,
                        shown=f"{p.attrs['principal']} from {p.attrs['source_arn']}")
            self._src(f"{p.address}.grant", p.address)
        for pol in S.of_type("aws_iam_role_policy"):
            for i, st in enumerate(pol.attrs["statements"]):
                sid = st.get("Sid") or str(i)
                self.F._new(f"{pol.address}.statement[{sid}]", "setting", st, pol.address,
                            shown=f"{st.get('Effect')} {st.get('Action')} on {st.get('Resource')}")
                self._src(f"{pol.address}.statement[{sid}]", pol.address, "statements", i)
        for r in S.resources.values():
            if r.attrs.get("unmodeled"):
                self.c.unmodeled.append(f"{r.address} (type {r.type} has no meaning yet)")

    def _src(self, name, addr, *path):
        self.F.by_name[name].src = (addr, *path)

    def _by_attr(self, addrs, attr, value):
        for a in addrs:
            if self.S.resources[a].attrs.get(attr) == value:
                return a
        return None

    def _fn_by(self, name_or_arn):
        for a in self.fn_names:
            at = self.S.resources[a].attrs
            if name_or_arn in (at["name"], at["arn"]):
                return a
        return None

    # ── code ────────────────────────────────────────────────────────────────
    def _read_code(self):
        for a in self.fn_names:
            at = self.S.resources[a].attrs
            src = self.S.code.get(at["code_file"])
            if src is None:
                self.c.unmodeled.append(f"{a}: code not readable")
                continue
            info = analyze(src, at["code_file"], at["handler"].split(".")[-1])
            self.c.code[a] = info
            for u in info.unread:
                self.c.unmodeled.append(f"{a} code: {u}")
            used = {c.target_env for cs in list(info.routes.values()) + [info.calls] for c in cs}
            for var, env in info.env_used.items():
                if env not in used:
                    self.c.unmodeled.append(f"{a}.env.{env}: read by the code but not used by a modeled call")

    # ── shared checks ───────────────────────────────────────────────────────
    def env_target(self, fn: str, call: Call, kind_addrs: list[str], attrs: tuple[str, ...]):
        """Ref fact for the resource an env var names (one per function and env var)."""
        name = f"{fn}.env.{call.target_env}"
        if name not in self.F.by_name:
            val = self.S.resources[fn].attrs["env"].get(call.target_env)
            hit = None
            for a in kind_addrs:
                ra = self.S.resources[a].attrs
                if val is not None and val in tuple(ra.get(x) for x in attrs):
                    hit = a
            self.F.ref(name, hit, kind_addrs, iac=fn, shown=repr(val) if val is not None else "(unset)")
            self._src(name, fn, "env", call.target_env)
        return name

    def perm(self, fn: str, action: str, arn: str) -> z3.BoolRef:
        """Authorization check: does the function's role allow `action` on `arn`?"""
        role_arn = self.S.resources[fn].attrs["role_arn"]
        role = next((r for r in self.S.of_type("aws_iam_role") if r.attrs["arn"] == role_arn), None)
        if role is None:
            self.c.unmodeled.append(f"{fn}: role {role_arn} not in snapshot")
            return z3.BoolVal(False)
        allows, denies = [], []
        for pol in self.S.of_type("aws_iam_role_policy"):
            if pol.attrs["role"] not in (role.attrs["name"], role.attrs["arn"]):
                continue
            for i, st in enumerate(pol.attrs["statements"]):
                fname = f"{pol.address}.statement[{st.get('Sid') or i}]"
                m = statement_matches(st, action, arn)
                key = ("match", action, arn)
                if m is None:
                    self.c.unmodeled.append(f"{fname}: uses a condition or element not modeled (left open)")
                    f = self.F.by_name[fname]
                    b = f.subs.setdefault(key, z3.Bool(f"{fname}~open~{action}~{arn}"))
                else:
                    b = self.F.sub(fname, key, m)
                (denies if st.get("Effect") == "Deny" else allows).append(b)
        return z3.And(z3.Or(allows) if allows else z3.BoolVal(False), *[z3.Not(d) for d in denies])

    def invoke_grant(self, fn: str, principal: str, source_arn: str) -> z3.BoolRef:
        """Resource policy on a function: may `principal` invoke it from `source_arn`?"""
        name = self.S.resources[fn].attrs["name"]
        out = []
        for p in self.S.of_type("aws_lambda_permission"):
            at = p.attrs
            if at["function"] != name:
                continue
            ok = at["principal"] == principal and _glob(at["source_arn"] or "*", source_arn) \
                and at["action"] in ("lambda:InvokeFunction", "lambda:*")
            out.append(self.F.sub(f"{p.address}.grant", ("invoke", principal, source_arn), ok))
        return z3.Or(out) if out else z3.BoolVal(False)

    def duration(self, fn: str, stat: str):
        name = f"metric:{stat}_duration_s[{self.S.resources[fn].attrs['name']}]"
        if name not in self.F.by_name:
            lo, hi = self.c.metrics["duration_s"][self.S.resources[fn].attrs["name"]][stat]
            self.F.interval(name, lo, hi)
        return self.F.by_name[name].var

    def fn_ok(self, fn: str, rate) -> z3.BoolRef:
        """Compute check: the function runs and finishes. Records its incoming rate for the capacity check."""
        self.c.rates.setdefault(fn, []).append(rate)
        F = self.F.by_name
        return z3.And(F[f"{fn}.active"].var,
                      F[f"{fn}.reserved_concurrency"].var != 0,
                      F[f"{fn}.timeout"].var >= self.duration(fn, "max"))

    # ── calls and what they lead to ─────────────────────────────────────────
    def calls_ok(self, fn: str, calls: list[Call], rate, delay, depth=0) -> z3.BoolRef:
        parts = []
        for c in calls:
            if not c.fatal:
                continue  # failure is caught by the code; not on the request's critical path
            r = z3.RealVal(0) if c.conditional else rate   # a conditional call's rate has lower bound 0
            parts.append(self.call_ok(fn, c, r, delay, depth))
        return z3.And(parts) if parts else z3.BoolVal(True)

    def call_ok(self, fn, c: Call, rate, delay, depth) -> z3.BoolRef:
        F = self.F
        if c.service == "dynamodb":
            ref = self.env_target(fn, c, self.tables, ("name", "arn"))
            branches = []
            for t in self.tables:
                arn = self.S.resources[t].attrs["arn"]
                self.c.table_load.setdefault((t, c.kind), []).append(z3.If(F.is_(ref, t), rate, 0))
                branches.append(z3.And(F.is_(ref, t), self.perm(fn, c.action, arn)))
            return z3.Or(branches) if branches else z3.BoolVal(False)
        if c.service == "s3":
            ref = self.env_target(fn, c, self.buckets, ("name", "arn"))
            key = (c.key_prefix or "") + "x"
            return z3.Or([z3.And(F.is_(ref, b), self.perm(fn, c.action, f"{self.S.resources[b].attrs['arn']}/{key}"))
                          for b in self.buckets] or [z3.BoolVal(False)])
        if c.service == "sqs":
            ref = self.env_target(fn, c, self.queues, ("url", "arn", "name"))
            return z3.Or([z3.And(F.is_(ref, q), self.perm(fn, c.action, self.S.resources[q].attrs["arn"]),
                                 self.delivered_queue(q, rate, delay, depth))
                          for q in self.queues] or [z3.BoolVal(False)])
        if c.service == "events":
            if c.target_env:
                ref = self.env_target(fn, c, self.buses, ("name", "arn"))
                chosen = lambda b: F.is_(ref, b)  # noqa: E731
            else:
                lit = c.target_literal or "default"
                chosen = lambda b: z3.BoolVal(self.S.resources[b].attrs["name"] == lit)  # noqa: E731
            ev_fact = f"code:{self.S.resources[fn].attrs['code_file']}:L{c.line} event"
            if ev_fact not in F.by_name:
                F._new(ev_fact, "code", c.event, None, shown=str(c.event))
            ok_event = F.sub(ev_fact, "known", bool(c.event and c.event.get("source") and c.event.get("detail_type")))
            return z3.Or([z3.And(chosen(b), self.perm(fn, c.action, self.S.resources[b].attrs["arn"]), ok_event,
                                 self.delivered_event(b, c.event or {}, ev_fact, rate, delay, depth))
                          for b in self.buses] or [z3.BoolVal(False)])
        self.c.unmodeled.append(f"{fn}: call {c.label} has no meaning yet")
        return z3.BoolVal(True)

    def consumers(self, entry: str):
        return [a for a, info in self.c.code.items() if info.entry == entry]

    def deadline_ok(self, delay, fn):
        tgt = self.c.targets.get("async_completion_s")
        if tgt is None:
            return z3.BoolVal(True)
        name = "declared:async_completion_s"
        if name not in self.F.by_name:
            self.F.number(name, tgt, kind="declared")
        return delay + self.duration(fn, "max") <= self.F.by_name[name].var

    def delivered_queue(self, q: str, rate, delay, depth) -> z3.BoolRef:
        """Event wiring + compute + deadline: a message on queue q is consumed and handled in time."""
        if depth > 6:
            return z3.BoolVal(True)
        F = self.F.by_name
        qd = F[f"{q}.delay_seconds"].var
        out = []
        for m in self.S.of_type("aws_lambda_event_source_mapping"):
            ma = m.address
            for g in self.consumers("records"):
                arr = delay + qd
                out.append(z3.And(
                    self.F.is_(f"{ma}.function", g), self.F.is_(f"{ma}.event_source", q), F[f"{ma}.enabled"].var,
                    self.perm(g, "sqs:ReceiveMessage", self.S.resources[q].attrs["arn"]),
                    F[f"{q}.visibility_timeout"].var >= F[f"{g}.timeout"].var,
                    self.fn_ok(g, rate), self.deadline_ok(arr, g),
                    self.calls_ok(g, self.c.code[g].calls, rate, arr + self.duration(g, "max"), depth + 1)))
        return z3.Or(out) if out else z3.BoolVal(False)

    def delivered_event(self, bus: str, event: dict, ev_fact: str, rate, delay, depth) -> z3.BoolRef:
        if depth > 6:
            return z3.BoolVal(True)
        F = self.F.by_name
        out = []
        for r in self.rules:
            ra = self.S.resources[r].attrs
            m = pattern_matches(ra["pattern"], event)
            pf = f"{r}.event_pattern"
            if m is None:
                self.c.unmodeled.append(f"{pf}: pattern uses keys not modeled (left open)")
                match = F[pf].subs.setdefault(("match", ev_fact), z3.Bool(f"{pf}~open~{ev_fact}"))
            else:
                match = self.F.sub(pf, ("match", ev_fact), m)
            for t in self.S.of_type("aws_cloudwatch_event_target"):
                if t.attrs["rule"] != ra["name"] or t.attrs["bus"] != ra["bus"]:
                    continue
                for g in self.consumers("eventbridge"):
                    out.append(z3.And(
                        self.F.is_(f"{r}.event_bus", bus), F[f"{r}.enabled"].var, match,
                        self.F.is_(f"{t.address}.target", g),
                        self.invoke_grant(g, "events.amazonaws.com", ra["arn"]),
                        self.fn_ok(g, rate), self.deadline_ok(delay, g),
                        self.calls_ok(g, self.c.code[g].calls, rate, delay + self.duration(g, "max"), depth + 1)))
        return z3.Or(out) if out else z3.BoolVal(False)

    def http_reach(self, route_key: str, fn: str, rate) -> z3.BoolRef:
        """API Gateway HTTP API: some route with this key -> integration -> fn, invoke allowed, within the stage throttle."""
        out = []
        for r in self.S.of_type("aws_apigatewayv2_route"):
            at = r.attrs
            api = next(x for x in self.S.of_type("aws_apigatewayv2_api") if x.attrs["id"] == at["api_id"])
            key_ok = self.F.sub(f"{r.address}.route_key", ("matches", route_key),
                                at["route_key"] in (route_key, "$default"))
            for i in self.integrations:
                src = f"{api.attrs['execution_arn']}/*/{route_key.split(' ')[0]}{route_key.split(' ', 1)[-1]}"
                out.append(z3.And(key_ok, self.F.is_(f"{r.address}.integration", i),
                                  self.F.is_(f"{i}.function", fn),
                                  self.invoke_grant(fn, "apigateway.amazonaws.com", src)))
            self.c.stage_load.setdefault(at["api_id"], [])
        for s in self.S.of_type("aws_apigatewayv2_stage"):
            self.c.stage_load.setdefault(s.attrs["api_id"], []).append(rate)
        return z3.Or(out) if out else z3.BoolVal(False)

    # ── build all goals ─────────────────────────────────────────────────────
    def build(self):
        F = self.F
        per_route = self.c.metrics.get("route_rps") or {}
        total = self.c.metrics.get("api_total_rps")   # live: only the API's total is measured
        split = []
        for fn, info in self.c.code.items():
            if info.entry != "http":
                continue
            for key, calls in info.routes.items():
                if key in per_route or total is None:
                    lo, hi = per_route.get(key, (0.0, 0.0))
                    rate = F.interval(f"metric:request_rate[{key}]", lo, hi)
                else:
                    # Split across routes unknown: any split whose sum matches the measured total.
                    rate = z3.Real(f"request_rate[{key}]")
                    F.hard.append(rate >= 0)
                    split.append(rate)
                self.goals[f"request {key}"] = z3.And(
                    self.http_reach(key, fn, rate), self.fn_ok(fn, rate),
                    self.duration(fn, "max") <= APIGW_SYNC_LIMIT_S,
                    self.calls_ok(fn, calls, rate, z3.RealVal(0)))
        if split:
            t = F.interval("metric:api_requests_per_s", total[0], total[1])
            F.hard.append(z3.Sum(split) == t)
        # Consumers nothing in the app feeds are entries of their own (their source is outside the app).
        fed = {c.service for info in self.c.code.values() for cs in list(info.routes.values()) + [info.calls]
               for c in cs}
        for kind, svc in (("records", "sqs"), ("eventbridge", "events")):
            if svc not in fed:
                for g in self.consumers(kind):
                    self.c.unmodeled.append(f"{g}: fed from outside the app; entry not modeled in this spike")
        self._capacity_goals()
        return self

    def _capacity_goals(self):
        F = self.F.by_name
        limit = F["account.lambda_concurrency_limit"].var
        for fn, rates in self.c.rates.items():
            rc = F[f"{fn}.reserved_concurrency"].var
            others = [z3.If(F[f"{g}.reserved_concurrency"].var > 0, F[f"{g}.reserved_concurrency"].var, 0)
                      for g in self.fn_names if g != fn]
            avail = z3.If(rc >= 0, rc, limit - z3.Sum(others) if others else limit)
            need = z3.Sum(rates) * self.duration(fn, "mean")
            self.goals[f"capacity {self.S.resources[fn].attrs['name']} concurrency"] = need <= avail
        for (t, kind), loads in self.c.table_load.items():
            cap_name = "write_capacity" if kind == "write" else "read_capacity"
            cap = z3.If(F[f"{t}.on_demand"].var, ON_DEMAND_CAP, F[f"{t}.{cap_name}"].var)
            self.goals[f"capacity {t} {kind}s"] = z3.Sum(loads) <= cap
        for api_id, loads in self.c.stage_load.items():
            for s in self.S.of_type("aws_apigatewayv2_stage"):
                if s.attrs["api_id"] == api_id and loads:
                    self.goals[f"capacity {s.address} requests"] = z3.Sum(loads) <= F[f"{s.address}.throttle_rate"].var

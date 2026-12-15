"""What a function's code does to cloud resources, read statically from its Python source.

Settings say what a function is *allowed* to call; this pass says what it *does* call:
which SDK operation, on the resource named by which environment variable, with which
literal key prefix or event fields, on which entry (HTTP route, queue records, events),
and whether the call is conditional or wrapped so its failure is non-fatal.

General for boto3 handlers written in the plain style (module-level clients, env vars
read with os.environ, literal or f-string arguments). Anything it can't read is listed in
`unread`, never guessed. It is not tied to any app.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field

# SDK operation -> (IAM action, access kind). Kind feeds the capacity model.
OPS = {
    ("dynamodb", "put_item"): ("dynamodb:PutItem", "write"),
    ("dynamodb", "update_item"): ("dynamodb:UpdateItem", "write"),
    ("dynamodb", "delete_item"): ("dynamodb:DeleteItem", "write"),
    ("dynamodb", "get_item"): ("dynamodb:GetItem", "read"),
    ("dynamodb", "query"): ("dynamodb:Query", "read"),
    ("dynamodb", "scan"): ("dynamodb:Scan", "read"),
    ("s3", "put_object"): ("s3:PutObject", "write"),
    ("s3", "get_object"): ("s3:GetObject", "read"),
    ("sqs", "send_message"): ("sqs:SendMessage", "send"),
    ("events", "put_events"): ("events:PutEvents", "send"),
    ("sns", "publish"): ("sns:Publish", "send"),
}
# kwarg that names the target resource, per service
TARGET_KW = {"s3": "Bucket", "sqs": "QueueUrl", "sns": "TopicArn", "events": "EventBusName"}


@dataclass
class Call:
    service: str
    op: str
    action: str
    kind: str
    target_env: str | None          # env var whose value names the target resource
    target_literal: str | None = None
    key_prefix: str | None = None    # S3 object key prefix, e.g. "receipts/"
    event: dict | None = None        # put_events: {"source":..., "detail_type":...}
    conditional: bool = False
    fatal: bool = True
    line: int = 0

    @property
    def label(self) -> str:
        return f"{self.service}.{self.op}@L{self.line}"


@dataclass
class CodeInfo:
    file: str
    entry: str                       # "http" | "records" | "eventbridge" | "unknown"
    routes: dict[str, list[Call]] = field(default_factory=dict)   # http only
    calls: list[Call] = field(default_factory=list)               # non-http entries
    env_used: dict[str, str] = field(default_factory=dict)        # module var -> env var
    unread: list[str] = field(default_factory=list)


def _env_name(node) -> str | None:
    """os.environ["X"] / os.environ.get("X", ...) -> "X"."""
    if isinstance(node, ast.Subscript) and ast.unparse(node.value) == "os.environ":
        s = node.slice
        return s.value if isinstance(s, ast.Constant) else None
    if isinstance(node, ast.Call) and ast.unparse(node.func) == "os.environ.get" and node.args:
        a = node.args[0]
        return a.value if isinstance(a, ast.Constant) else None
    return None


def _key_prefix(node) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        pre = ""
        for v in node.values:
            if isinstance(v, ast.Constant):
                pre += v.value
            else:
                break
        return pre
    return None


def analyze(source: str, file: str, handler: str = "handler") -> CodeInfo:
    tree = ast.parse(source)
    env: dict[str, str] = {}
    clients: dict[str, str] = {}     # var -> service
    tables: dict[str, str | None] = {}  # var -> env var naming the table
    funcs: dict[str, ast.FunctionDef] = {}
    unread: list[str] = []

    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            funcs[node.name] = node
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name, val = node.targets[0].id, node.value
            src = ast.unparse(val)
            e = _env_name(val)
            if e is None and isinstance(val, ast.Call) and val.args and not src.startswith("boto3."):
                e = _env_name(val.args[0])   # int(os.environ.get(...))
            if e:
                env[name] = e
                continue
            if src.startswith("boto3.client(") and isinstance(val.args[0], ast.Constant):
                clients[name] = val.args[0].value
            elif src.startswith("boto3.resource(") and ".Table(" in src:
                arg = val.args[0] if val.args else None
                tables[name] = _env_name(arg) if arg is not None else None
                if tables[name] is None and arg is not None and isinstance(arg, ast.Name):
                    tables[name] = env.get(arg.id)

    def target_of(service, kw_node) -> tuple[str | None, str | None]:
        if isinstance(kw_node, ast.Name):
            return env.get(kw_node.id), None
        e = _env_name(kw_node)
        if e:
            return e, None
        if isinstance(kw_node, ast.Constant):
            return None, str(kw_node.value)
        return None, None

    def calls_in(fn: ast.FunctionDef):
        """(boto calls, local function calls) with conditional / fatal flags."""
        found, local = [], []

        def walk(stmts, cond, fatal):
            for st in stmts:
                for node in ast.walk(st) if not isinstance(st, (ast.If, ast.Try, ast.For, ast.With)) else []:
                    visit(node, cond, fatal)
                if isinstance(st, ast.If):
                    for node in ast.walk(st.test):
                        visit(node, cond, fatal)
                    walk(st.body, True, fatal)
                    walk(st.orelse, True, fatal)
                elif isinstance(st, ast.Try):
                    walk(st.body, cond, fatal and not st.handlers)
                    walk(st.finalbody, cond, fatal)
                elif isinstance(st, ast.For):
                    walk(st.body, cond, fatal)
                elif isinstance(st, ast.With):
                    walk(st.body, cond, fatal)

        def visit(node, cond, fatal):
            if not isinstance(node, ast.Call):
                return
            f = node.func
            if isinstance(f, ast.Name) and f.id in funcs:
                local.append((f.id, cond, fatal))
                return
            if not (isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name)):
                return
            var, op = f.value.id, f.attr
            kw = {k.arg: k.value for k in node.keywords if k.arg}
            if var in tables:
                if ("dynamodb", op) in OPS:
                    action, kind = OPS[("dynamodb", op)]
                    found.append(Call("dynamodb", op, action, kind, tables[var], conditional=cond,
                                      fatal=fatal, line=node.lineno))
                return
            if var not in clients:
                return
            svc = clients[var]
            if (svc, op) not in OPS:
                unread.append(f"{svc}.{op} at line {node.lineno}: operation not in the model")
                return
            action, kind = OPS[(svc, op)]
            c = Call(svc, op, action, kind, None, conditional=cond, fatal=fatal, line=node.lineno)
            if svc == "events":
                entries = kw.get("Entries")
                if isinstance(entries, ast.List) and entries.elts and isinstance(entries.elts[0], ast.Dict):
                    d = {k.value: v for k, v in zip(entries.elts[0].keys, entries.elts[0].values)
                         if isinstance(k, ast.Constant)}
                    c.target_env, c.target_literal = target_of(svc, d.get("EventBusName")) if "EventBusName" in d \
                        else (None, "default")
                    c.event = {"source": getattr(d.get("Source"), "value", None),
                               "detail_type": getattr(d.get("DetailType"), "value", None)}
            else:
                tk = TARGET_KW.get(svc)
                if tk in kw:
                    c.target_env, c.target_literal = target_of(svc, kw[tk])
                if svc == "s3" and "Key" in kw:
                    c.key_prefix = _key_prefix(kw["Key"])
            if c.target_env is None and c.target_literal is None:
                unread.append(f"{c.label}: target resource not readable")
            found.append(c)

        walk(fn.body, False, True)
        return found, local

    per_fn = {name: calls_in(fn) for name, fn in funcs.items()}

    def closure(name, cond=False, fatal=True, seen=()):
        out = []
        if name in seen or name not in per_fn:
            return out
        found, local = per_fn[name]
        for c in found:
            c2 = Call(**{**c.__dict__})
            c2.conditional = c.conditional or cond
            c2.fatal = c.fatal and fatal
            out.append(c2)
        for (callee, cc, ff) in local:
            out += closure(callee, cond or cc, fatal and ff, seen + (name,))
        return out

    info = CodeInfo(file=file, entry="unknown", env_used=env, unread=unread)
    h = funcs.get(handler)
    if h is None:
        info.unread.append(f"handler {handler} not found")
        return info
    src = ast.unparse(h)
    route_vars = set()
    for node in ast.walk(h):
        if isinstance(node, ast.Assign) and "routeKey" in ast.unparse(node.value):
            route_vars |= {t.id for t in node.targets if isinstance(t, ast.Name)}
    if route_vars:
        info.entry = "http"
        for node in ast.walk(h):
            if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
                t = node.test
                if (isinstance(t.left, ast.Name) and t.left.id in route_vars and isinstance(t.ops[0], ast.Eq)
                        and isinstance(t.comparators[0], ast.Constant)):
                    key = t.comparators[0].value
                    calls = []
                    for st in node.body:
                        for n in ast.walk(st):
                            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in per_fn:
                                calls += closure(n.func.id)
                    info.routes[key] = calls
    elif '["Records"]' in src or "['Records']" in src:
        info.entry = "records"
        info.calls = closure(handler)
    elif '["detail"]' in src or "['detail']" in src:
        info.entry = "eventbridge"
        info.calls = closure(handler)
    else:
        info.calls = closure(handler)
    return info

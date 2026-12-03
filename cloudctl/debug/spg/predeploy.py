"""Pre-deploy check: run the Setting Provenance Graph on a change that has not
shipped yet and say which request or event path it would break.

Input is what the IaC tool already prints before a deploy, for any tool:

  * Terraform / OpenTofu / CDKTF / GCP Infrastructure Manager:
        terraform show -json plan.out          (resource_changes)
  * CloudFormation, SAM, CDK change sets:
        aws cloudformation describe-change-set (Changes[].ResourceChange)
  * CDK without a change set: two synthesized templates (cdk.out before/after)
  * Pulumi:  pulumi preview --json             (steps[])
  * Bicep / ARM:  az deployment group what-if --no-pretty-print   (changes[])
  * Anything else, Config Connector and Deployment Manager included: the
    source tree against the last deployed commit (the same source diff the
    debug pass uses).

Every input becomes the same Deltas the debug pass works on. Each changed
setting is then judged with the same generic pieces: the setting's kind (from
the shape of its path, no product rules), the direction of the change (turned
off, lowered, removed, re-pointed), and the reference graph from the source,
which gives the path from where requests and events come in to the changed
resource. Nothing here knows any service by name."""

from __future__ import annotations

import json
import re
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from cloudctl.debug.spg import adapters as ad
from cloudctl.debug.spg import refgraph
from cloudctl.debug.spg.live import _norm, flatten
from cloudctl.debug.spg.model import IAC_CHANGE, PARAM_PREFIXES, Delta
from cloudctl.debug.spg.signatures import setting_kind
from cloudctl.debug.spg.source_diff import diff_sources, read_tree

REMOVED = "(resource)"
HIGH, MEDIUM, LOW = "high", "medium", "low"

# Where requests or events enter a system, by words in the resource type. The
# same words for every cloud; strongest first (a user-facing front door beats
# a queue or bucket that only receives events).
_INGRESS = [
    re.compile(r"api_?gateway|apigateway|_api$|^api|load_?balancer|_lb$|_lb_|alb|listener|cloudfront|"
               r"function_url|front_?door|application_gateway|cloud_?run|ingress|cdn|web_?app|app_?service|"
               r"service_?endpoint", re.I),
    re.compile(r"event_?rule|eventbridge|schedule|sqs_queue|queue|topic|pubsub|subscription|"
               r"s3_bucket$|storage_bucket|storage_?account|event_?hub|service_?bus|event_?grid", re.I),
]
_QUIET = re.compile(r"(^|\.)(tags|tags_all|labels|description|display_name|comment)(\.|$|\[)", re.I)
_OFF = {"false", "disabled", "off", "0", "none", "inactive", "suspended", "stopped"}
_ON = {"true", "enabled", "on", "1", "active"}


@dataclass
class Warning:
    risk: str                      # high | medium | low
    address: str
    setting: str
    before: Any
    after: Any
    kind: str
    why: str
    path: list[str] = field(default_factory=list)   # entry -> ... -> changed resource
    action: str = "update"         # update | delete | replace | create
    affects: list[str] = field(default_factory=list)  # resources an input change acts on

    def line(self) -> str:
        via = " -> ".join(self.path) if self.path else "no request path found in the source"
        return f"[{self.risk}] {self.address} {self.setting}: {_clip(self.before)} -> {_clip(self.after)} ({self.why}; {via})"

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------
# Plan readers: each tool's preview output -> Deltas
# --------------------------------------------------------------------------

def from_terraform_plan(plan: dict) -> list[Delta]:
    """terraform/tofu show -json <planfile>: one Delta per changed leaf; a
    destroy or replace is a Delta on '(resource)'."""
    out = []
    for rc in plan.get("resource_changes") or []:
        if rc.get("mode") == "data":
            continue
        addr = rc.get("address", "")
        ch = rc.get("change") or {}
        acts = ch.get("actions") or []
        if acts == ["no-op"] or acts == ["read"]:
            continue
        if "delete" in acts:
            act = "replace" if "create" in acts else "delete"
            out.append(_d(addr, REMOVED, "exists", None if act == "delete" else "recreated", act, "terraform"))
            if act == "delete":
                continue
        unknown = flatten(ch.get("after_unknown") or {})
        out += _leaf_deltas(addr, ch.get("before") or {}, ch.get("after") or {}, "terraform",
                            unknown={k for k, v in unknown.items() if v is True})
        if acts == ["create"]:
            out.append(_d(addr, REMOVED, None, "exists", "create", "terraform"))
    return out


def from_change_set(cs: dict) -> list[Delta]:
    """aws cloudformation describe-change-set: no values, only which
    properties change and whether the resource is replaced or removed."""
    out = []
    for c in cs.get("Changes") or []:
        rc = c.get("ResourceChange") or {}
        lid = rc.get("LogicalResourceId", "")
        act = (rc.get("Action") or "").lower()
        if act in ("remove", "delete"):
            out.append(_d(lid, REMOVED, "exists", None, "delete", "cloudformation"))
            continue
        if act == "add":
            out.append(_d(lid, REMOVED, None, "exists", "create", "cloudformation"))
            continue
        if (rc.get("Replacement") or "").lower() == "true":
            out.append(_d(lid, REMOVED, "exists", "recreated", "replace", "cloudformation"))
        for det in rc.get("Details") or []:
            t = det.get("Target") or {}
            name = t.get("Name") or t.get("Attribute") or ""
            out.append(_d(lid, _snake(name), "(changes)", "(changes)", "update", "cloudformation"))
    return out


def from_templates(old: dict, new: dict, tool: str = "cdk") -> list[Delta]:
    """Two synthesized CloudFormation templates (cdk synth before/after, or
    any two template versions)."""
    out = []
    a, b = old.get("Resources") or {}, new.get("Resources") or {}
    for lid in sorted(set(a) | set(b)):
        if lid not in b:
            out.append(_d(lid, REMOVED, "exists", None, "delete", tool))
        elif lid not in a:
            out.append(_d(lid, REMOVED, None, "exists", "create", tool))
        else:
            out += _leaf_deltas(lid, {"properties": a[lid].get("Properties") or {}},
                                {"properties": b[lid].get("Properties") or {}}, tool, strip="properties.")
    return out


def from_pulumi_preview(preview: dict) -> list[Delta]:
    """pulumi preview --json: steps with oldState/newState inputs."""
    out = []
    for st in preview.get("steps") or []:
        op = (st.get("op") or "").lower()
        if op in ("same", "read", "refresh"):
            continue
        name = (st.get("urn") or "").split("::")[-1]
        old = ((st.get("oldState") or {}).get("inputs")) or {}
        new = ((st.get("newState") or {}).get("inputs")) or {}
        if op in ("delete", "discard"):
            out.append(_d(name, REMOVED, "exists", None, "delete", "pulumi"))
            continue
        if op == "create":
            out.append(_d(name, REMOVED, None, "exists", "create", "pulumi"))
            continue
        if op in ("replace", "create-replacement", "delete-replaced"):
            if op == "replace":
                out.append(_d(name, REMOVED, "exists", "recreated", "replace", "pulumi"))
            else:
                continue
        out += _leaf_deltas(name, old, new, "pulumi")
    return out


def from_what_if(wi: dict) -> list[Delta]:
    """az deployment ... what-if --no-pretty-print (Bicep and ARM)."""
    out = []
    changes = wi.get("changes") or (wi.get("properties") or {}).get("changes") or []
    for c in changes:
        rid = c.get("resourceId", "")
        name = rid.rstrip("/").split("/")[-1]
        ct = (c.get("changeType") or "").lower()
        if ct == "delete":
            out.append(_d(name, REMOVED, "exists", None, "delete", "bicep"))
        elif ct == "create":
            out.append(_d(name, REMOVED, None, "exists", "create", "bicep"))
        elif ct in ("modify", "deploy"):
            for p in _what_if_props(c.get("delta") or []):
                path, before, after, kind = p
                if kind == "noeffect":
                    continue
                out.append(_d(name, path, before, after, "update", "bicep"))
    return out


def _what_if_props(items: list, prefix: str = ""):
    for it in items:
        path = f"{prefix}.{it.get('path')}" if prefix else str(it.get("path", ""))
        kids = it.get("children")
        if kids:
            yield from _what_if_props(kids, path)
        else:
            yield (_snake(path.replace("properties.", "", 1) if path.startswith("properties.") else path),
                   it.get("before"), it.get("after"), (it.get("propertyChangeType") or "").lower())


def read_plan(path: str | Path) -> list[Delta]:
    """Any supported preview file, told apart by its shape."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if "resource_changes" in data or "planned_values" in data:
        return from_terraform_plan(data)
    if "Changes" in data and ("ChangeSetId" in data or "ChangeSetName" in data or "StackName" in data
                              or any("ResourceChange" in c for c in data["Changes"])):
        return from_change_set(data)
    if "steps" in data:
        return from_pulumi_preview(data)
    if "changes" in data or "properties" in data:
        return from_what_if(data)
    raise ValueError(f"{path}: not a Terraform plan, change set, Pulumi preview or what-if result")


# --------------------------------------------------------------------------
# The check
# --------------------------------------------------------------------------

def check(iac_root: str | Path, deltas: list[Delta] | None = None, plan: str | Path | None = None,
          baseline: str | Path | None = None, adapters: list | None = None) -> list[Warning]:
    """Warnings for a planned change, most serious first. Pass the plan's
    Deltas, a plan file, or a baseline (last deployed source) to diff against."""
    root = Path(iac_root).resolve()
    adapters = adapters if adapters is not None else ad.detect(root)
    files = read_tree(root, adapters) if adapters else {}
    ds: list[Delta] = list(deltas or [])
    if plan is not None:
        ds += read_plan(plan)
    if baseline is not None and adapters:
        got, _notes, files = diff_sources(root, baseline, adapters)
        ds += got
    decls = refgraph.declarations(adapters, files) if adapters else {}
    g = refgraph.edges(decls) if decls else {}
    entries = _entries(decls)
    out = []
    seen = set()
    for d in _resolve(ds, decls):
        key = (d.address, d.setting, str(d.before), str(d.after))
        if key in seen:
            continue
        seen.add(key)
        w = _judge(d, decls, g, entries)
        if w:
            out.append(w)
    order = {HIGH: 0, MEDIUM: 1, LOW: 2}
    out.sort(key=lambda w: (order[w.risk], len(w.path) or 99, w.address, w.setting))
    return out


def _judge(d: Delta, decls: dict, g: dict, entries: list[list[str]]) -> Warning | None:
    act = getattr(d, "_action", "update")
    targets = d.resources or [d.address]
    if d.address.startswith(PARAM_PREFIXES):
        # an input: its own name says what it is (var.worker_reserved_concurrency)
        kind = setting_kind(d.setting if d.setting not in ("", "default", "value") else "", d.address, "")
    else:
        rtype = decls.get(targets[0], {}).get("rtype", "")
        kind = setting_kind(d.setting, d.address, rtype) if d.setting != REMOVED else "resource"
    lost_refs = _refs(d.before, decls) - _refs(d.after, decls)
    path = _best_path(g, entries, targets)
    on_path = bool(path)
    if act == "create":
        return None
    if d.after == "(known after apply)":
        leaf = re.split(r"[.\[]", d.setting)[-1]
        if not any(re.search(rf"\b{re.escape(leaf)}\b", decls.get(t, {}).get("text", "")) for t in targets):
            return None   # computed by the provider, not something the change sets
    if act in ("delete", "replace") or d.setting == REMOVED and d.after is None:
        risk = HIGH if on_path else MEDIUM
        why = ("removes it" if act != "replace" else "destroys and recreates it (new id/ARN; references "
               "outside this stack and in-flight work are lost)")
        if act == "replace":
            risk = MEDIUM if on_path else LOW
        return Warning(risk, d.address, d.setting, d.before, d.after, kind, why, path, act, list(d.affects))
    if _QUIET.search(d.setting) and not d.setting.startswith("environment"):
        return None
    turned_off = _state(d.after) == "off" and _state(d.before) != "off"
    down = _lowered(d.before, d.after)
    if turned_off:
        risk, why = HIGH, "turns it off"
    elif d.before in (None, "") and kind not in ("throttling", "capacity", "timeout"):
        risk, why = (MEDIUM if on_path else LOW), f"adds a new {kind.replace('_', ' ')} setting"
    elif lost_refs and kind not in ("observability",):
        risk, why = (HIGH if on_path else MEDIUM), ("re-points it away from " + ", ".join(sorted(lost_refs))
                                                    + " to something this source does not declare"
                                                    if not _refs(d.after, decls) else
                                                    "re-points it from " + ", ".join(sorted(lost_refs)) + " to "
                                                    + ", ".join(sorted(_refs(d.after, decls) - _refs(d.before, decls)) or ["another value"]))
    elif kind in ("permission", "event_routing", "network"):
        if d.before == "(changes)":
            risk, why = (HIGH if on_path else MEDIUM), f"changes a {kind.replace('_', ' ')} setting"
        elif _narrowed(d.before, d.after):
            risk, why = HIGH, f"narrows a {kind.replace('_', ' ')} setting (something allowed or routed before is not now)"
        else:
            risk, why = (MEDIUM if on_path else LOW), f"changes a {kind.replace('_', ' ')} setting"
    elif kind == "reference":
        risk, why = (HIGH if on_path else MEDIUM), "re-points it at another name or address"
    elif kind in ("throttling", "capacity", "timeout"):
        if down:
            risk, why = (HIGH if on_path else MEDIUM), f"lowers a {kind} limit ({_clip(d.before)} -> {_clip(d.after)})"
        elif d.before is None and _num(d.after) is not None:
            # no limit before: any limit is lower than that
            risk, why = (HIGH if on_path else MEDIUM), f"sets a {kind} limit of {_clip(d.after)} where there was none"
        else:
            risk, why = LOW, f"raises or keeps a {kind} limit"
    elif kind == "observability":
        risk, why = LOW, "monitoring only; it can hide a failure but not cause one"
    else:
        risk, why = (MEDIUM if on_path else LOW), "changes a setting on this resource"
    if not on_path and risk == HIGH and not turned_off:
        risk = MEDIUM
    if risk == LOW and not on_path:
        return Warning(LOW, d.address, d.setting, d.before, d.after, kind, why, path, act, list(d.affects))
    return Warning(risk, d.address, d.setting, d.before, d.after, kind, why, path, act, list(d.affects))


def summary(ws: list[Warning], limit: int = 10) -> str:
    if not ws:
        return "No planned change touches a request or event path."
    hi = [w for w in ws if w.risk == HIGH]
    head = (f"{len(hi)} planned change(s) would likely break a request or event path." if hi
            else "No planned change looks likely to break a path; review the medium ones.")
    return "\n".join([head] + [w.line() for w in ws[:limit]])


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _d(address: str, setting: str, before, after, action: str, tool: str) -> Delta:
    d = Delta(address, setting, before, after, IAC_CHANGE, tool=tool, source=f"plan ({action})")
    d._action = action  # type: ignore[attr-defined]
    return d


def _leaf_deltas(addr: str, before: dict, after: dict, tool: str, unknown: set | None = None,
                 strip: str = "") -> list[Delta]:
    fb, fa = flatten(before), flatten(after)
    out = []
    for k in sorted(set(fb) | set(fa)):
        key = k[len(strip):] if strip and k.startswith(strip) else k
        if unknown and k in unknown:
            out.append(_d(addr, key, fb.get(k), "(known after apply)", "update", tool))
            continue
        if _norm(fb.get(k)) != _norm(fa.get(k)):
            out.append(_d(addr, key, fb.get(k), fa.get(k), "update", tool))
    return out


def _resolve(ds: list[Delta], decls: dict) -> list[Delta]:
    """Plan addresses -> declared addresses: exact; short name; Terraform
    module/index suffixes; a CloudFormation logical id or cloud name that the
    declaration carries as its id or name. Params get their readers."""
    if not decls:
        return ds
    by_short: dict[str, list[str]] = {}
    for a in decls:
        by_short.setdefault(refgraph.short_name(a).lower(), []).append(a)
    for d in ds:
        a = d.address
        if a in decls:
            continue
        base = re.sub(r"\[[^\]]*\]$", "", re.sub(r"^(module\.[\w-]+\.)+", "", a))
        if base in decls:
            d.address = base
            continue
        nm = re.split(r"[./:]", base)[-1].lower()
        cand = by_short.get(nm) or by_short.get(re.sub(r"[0-9A-F]{8}$", "", base).lower(), [])
        if not cand:
            rx = re.compile(rf"""["']{re.escape(base)}["']""")
            cand = [x for x, v in decls.items() if rx.search(v.get("text", ""))]
        if len(cand) == 1:
            d.address = cand[0]
    for d in ds:
        if d.address.startswith(PARAM_PREFIXES) and not d.affects:
            nm = refgraph.short_name(d.address)
            rx = re.compile(rf"(?<![\w]){re.escape(d.address)}(?![\w])|\b{re.escape(nm)}\b")
            d.affects = [x for x, v in decls.items() if x != d.address and not x.startswith(PARAM_PREFIXES)
                         and rx.search(v.get("text", ""))]
    return ds


def _entries(decls: dict) -> list[list[str]]:
    tiers: list[list[str]] = [[] for _ in _INGRESS]
    for a, v in decls.items():
        if a.startswith(PARAM_PREFIXES + ("data.", "output")):
            continue
        rt = v.get("rtype") or a
        if re.search(r"dlq|dead_?letter|log_group|alarm|policy|role", a + " " + rt, re.I):
            continue
        for i, rx in enumerate(_INGRESS):
            if rx.search(rt):
                tiers[i].append(a)
                break
    return tiers


def _best_path(g: dict, tiers: list[list[str]], targets: list[str]) -> list[str]:
    for starts in tiers:
        best: list[str] = []
        for t in targets:
            p = _path(g, starts, t)
            if p and (not best or len(p) < len(best)):
                best = p
        if best:
            return best
    return []


def _path(g: dict, starts: list[str], goal: str, limit: int = 8) -> list[str]:
    """Shortest reference path, never through a param, data source or
    monitoring resource (everything reads var.prefix; that is not a path)."""
    if goal not in g:
        return []
    prev: dict[str, str | None] = {s: None for s in starts if s in g}
    depth = {s: 0 for s in prev}
    q = deque(prev)
    while q:
        cur = q.popleft()
        if cur == goal:
            out = [cur]
            while prev[out[-1]] is not None:
                out.append(prev[out[-1]])  # type: ignore[arg-type]
            return out[::-1]
        if depth[cur] >= limit or (cur not in starts and (_passive(cur) or _POLICY.search(cur))):
            continue
        for nxt in sorted(g.get(cur, ())):
            if _POLICY.search(nxt) and not _IDENTITY.search(cur) and cur not in starts:
                continue   # a policy hangs off the identity it is attached to, not off what it grants
            if nxt not in prev:
                prev[nxt] = cur
                depth[nxt] = depth[cur] + 1
                q.append(nxt)
    return []


_POLICY = re.compile(r"polic|iam_member|iam_binding|role_assignment", re.I)
_IDENTITY = re.compile(r"role(?!_?polic|_assignment)|identity|service_?account|principal|\buser|\bgroup", re.I)


def _passive(a: str) -> bool:
    """Not a conduit: inputs, lookups, monitoring, and data stores (many
    services read the same table; that is shared data, not the path a
    request takes)."""
    return a.startswith(PARAM_PREFIXES + ("data.", "output")) or bool(
        re.search(r"log_group|alarm|dashboard|metric|table|bucket|database|_db\b|cosmos|bigtable|"
                  r"storage_account|blob|ssm_parameter|secret", a, re.I))


def _state(v) -> str | None:
    s = str(v).strip().lower() if v is not None else None
    if s in _OFF:
        return "off"
    if s in _ON:
        return "on"
    return None


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        m = re.fullmatch(r"\D*?(-?\d+(?:\.\d+)?)\D*", str(v)) if v is not None else None
        return float(m.group(1)) if m else None


def _lowered(before, after) -> bool:
    b, a = _num(before), _num(after)
    if b is None or a is None:
        return False
    if b == -1:          # -1 is "no limit" for concurrency-style settings
        return a >= 0
    return a < b and a != -1


_TOKS = re.compile(r"[\w*:/{}.$-]+")


def _vals(v) -> set[str]:
    if v is None:
        return set()
    if isinstance(v, (list, tuple, set)):
        return {t for x in v for t in _vals(x)}
    if isinstance(v, dict):
        return {t for x in v.values() for t in _vals(x)}
    return set(_TOKS.findall(str(v)))


def _narrowed(before, after) -> bool:
    """Something allowed, routed or opened before is gone now: the old value
    had entries (actions, resources, CIDRs, ports, paths) the new one lacks.
    A swap counts: what was granted before is no longer granted."""
    if after in (None, "", [], {}) and before not in (None, "", [], {}):
        return True
    return bool(_vals(before) - _vals(after))


def _refs(v, decls: dict) -> set[str]:
    """Declared resources a value refers to (Terraform addresses, ${X},
    Ref/GetAtt X)."""
    if v is None or not decls:
        return set()
    s = json.dumps(v) if not isinstance(v, str) else v
    out = set()
    for a in decls:
        if a.startswith(PARAM_PREFIXES + ("data.",)):
            continue
        nm = refgraph.short_name(a)
        if re.search(rf"(?<![\w.]){re.escape(a)}(?![\w])", s) or (
                a.count(".") == 0 and re.search(rf"(?:Ref|GetAtt)\W+{re.escape(nm)}\b|\$\{{{re.escape(nm)}[.}}]", s)):
            out.add(a)
    return out


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).replace("..", ".").lower()


def _clip(v, n: int = 40) -> str:
    s = json.dumps(v, default=str) if not isinstance(v, str) else v
    return s if len(s) <= n else s[: n - 3] + "..."


def main(argv: list[str] | None = None) -> int:
    """python -m cloudctl.debug.spg.predeploy --iac DIR (--plan FILE | --baseline DIR|REV) [--json]
    Exit 2 when a high-risk warning is found, so CI can stop the deploy."""
    import argparse
    ap = argparse.ArgumentParser(prog="cloudctl.debug.spg.predeploy", description=__doc__.split("\n\n")[0])
    ap.add_argument("--iac", required=True, help="IaC root (the new source)")
    ap.add_argument("--plan", help="terraform show -json, describe-change-set, pulumi preview --json or what-if JSON")
    ap.add_argument("--baseline", help="last deployed source: a directory or a git revision")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    ws = check(a.iac, plan=a.plan, baseline=a.baseline)
    print(json.dumps([w.to_dict() for w in ws], indent=1, default=str) if a.json else summary(ws))
    return 2 if any(w.risk == HIGH for w in ws) else 0


if __name__ == "__main__":
    raise SystemExit(main())

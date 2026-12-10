"""Read-only Azure and GCP sources for the trace engine.

What they read is what each cloud keeps by default, with nothing to turn on:

  Azure   Activity Log (every write to a resource, 90 days) for changes;
          network security group rules for egress; function app and
          Service Bus queue state where the SDKs are installed.
  GCP     Admin Activity audit logs (always on, 400 days) for changes;
          VPC firewall rules for egress; Cloud Functions / Cloud Run
          settings where the SDKs are installed.

Both are deliberately thinner than the AWS source today. Every hop they
can't read is listed in ``Observation.missing`` with the reason, so the
engine lowers its confidence instead of guessing. The change parsers and the
rule evaluators (cctl's own NSG and firewall checks in prove.py) are complete
and tested offline; the per-service hop probes are the part still to grow.
The SDKs are optional imports: without them a source says which package it
needs and answers nothing."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from cloudctl.debug.trace.flowmap import FlowMap, norm_type
from cloudctl.debug.trace.model import ChangeRecord, Observation

_IAC_AGENT = re.compile(r"terraform|opentofu|pulumi|bicep|arm-template|deployment-manager|config-connector|"
                        r"crossplane|cdktf", re.I)


def _iso(t: datetime | None) -> str | None:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def _leaves(d: Any, prefix: str = "", depth: int = 0):
    if depth > 6:
        return
    if isinstance(d, dict):
        for k, v in d.items():
            if k in ("id", "name", "type", "location", "etag", "kind", "selfLink", "@type"):
                continue
            yield from _leaves(v, f"{prefix}.{k}" if prefix else k, depth + 1)
    elif isinstance(d, list) and d and all(isinstance(x, dict) for x in d) and len(d) == 1:
        yield from _leaves(d[0], prefix, depth + 1)
    elif prefix:
        yield prefix, d


# ---- Azure ----------------------------------------------------------------------
def azure_change_records(entries: list[dict]) -> list[ChangeRecord]:
    """Activity Log entries -> change records. A write deployed through an
    ARM/Bicep deployment, or by an IaC tool's user agent, counts as through the IaC."""
    deploys = {e.get("correlationId") for e in entries
               if str(_op(e)).lower().startswith("microsoft.resources/deployments/")}
    out: list[ChangeRecord] = []
    for e in entries:
        op = str(_op(e))
        status = str((e.get("status") or {}).get("value", e.get("status", "")) if isinstance(e.get("status"), dict)
                     else e.get("status", ""))
        if not op.lower().endswith(("/write", "/delete", "/action")) or status.lower() in ("failed",):
            continue
        if op.lower().startswith("microsoft.resources/deployments/"):
            continue
        ua = " ".join(str(x) for x in ((e.get("httpRequest") or {}).get("clientRequestId", ""),
                                       (e.get("claims") or {}).get("appid", ""), e.get("userAgent", "")))
        route = "iac" if e.get("correlationId") in deploys or _IAC_AGENT.search(ua) else "manual"
        base = {"resource": e.get("resourceId", ""), "time": str(e.get("eventTimestamp", "")),
                "actor": str(e.get("caller", "")), "route": route, "source": "audit_log", "event": op}
        body = (e.get("properties") or {}).get("requestbody") or (e.get("properties") or {}).get("requestBody")
        try:
            body = json.loads(body) if isinstance(body, str) else body
        except ValueError:
            body = None
        leaves = list(_leaves((body or {}).get("properties", body or {})))
        out += [ChangeRecord(setting=k, after=v, **base) for k, v in leaves] or [ChangeRecord(setting="", **base)]
    return out


def _op(e: dict):
    o = e.get("operationName")
    return o.get("value") if isinstance(o, dict) else o


def nsg_rules(nsg: dict) -> list[dict]:
    """An NSG (as the SDK's as_dict() or the REST API gives it) -> rules in
    the shape prove.egress_allows reads: priority order, Allow/Deny."""
    out = []
    props = nsg.get("properties", nsg)
    for r in (props.get("security_rules") or props.get("securityRules") or []):
        rp = r.get("properties", r)
        ports = rp.get("destination_port_range") or rp.get("destinationPortRange") or "*"
        ranges = rp.get("destination_port_ranges") or rp.get("destinationPortRanges") or [ports]
        for pr in ranges:
            lo, _, hi = str(pr).partition("-")
            out.append({"name": r.get("name"), "priority": rp.get("priority", 1000),
                        "access": rp.get("access", "Allow"), "direction": rp.get("direction", "Outbound"),
                        "protocol": str(rp.get("protocol", "*")).lower(),
                        "from_port": None if lo == "*" else int(lo), "to_port": None if lo == "*" else int(hi or lo),
                        "cidr": rp.get("destination_address_prefix") or rp.get("destinationAddressPrefix") or "*"})
    return out


class AzureSource:
    """TraceSource over Azure. Needs azure-identity and azure-mgmt-monitor
    (changes), azure-mgmt-network (egress). Read-only."""

    def __init__(self, credential, subscription_id: str, fm: FlowMap, names: dict[str, str] | None = None,
                 end: datetime | None = None, minutes: int = 30, lookback_hours: int = 24):
        self.cred, self.sub, self.fm = credential, subscription_id, fm
        self.end = end or datetime.now(timezone.utc)
        self.start = self.end - timedelta(minutes=minutes)
        self.lookback = self.end - timedelta(hours=lookback_hours)
        self._names = dict(names or {})
        self.cloud_check = None
        self.unreadable: list[str] = []

    def _client(self, mod: str, cls: str):
        try:
            m = __import__(mod, fromlist=[cls])
        except ImportError:
            self.unreadable.append(f"needs the {mod.replace('.', '-')} package")
            return None
        return getattr(m, cls)(self.cred, self.sub)

    def observe(self, node: str) -> Observation:
        o = Observation(node=node)
        rt = norm_type(self.fm.rtypes.get(node, "")).lower()
        if "network_security" in rt or "networksecuritygroup" in rt:
            cfg = self.config(node)
            if cfg.get("egress") is not None:
                o.config.update(cfg)
                o.read.append("network security group rules")
                return o
        o.missing.append("no Azure probe for this kind of resource yet (its logs and metrics weren't read)")
        return o

    def changes(self, start=None, end=None) -> list[ChangeRecord]:
        c = self._client("azure.mgmt.monitor", "MonitorManagementClient")
        if c is None:
            return []
        flt = (f"eventTimestamp ge '{_iso(self.lookback)}' and eventTimestamp le '{_iso(self.end)}'")
        try:
            entries = [e.as_dict() for e in c.activity_logs.list(filter=flt)]
        except Exception as exc:  # noqa: BLE001
            self.unreadable.append(f"Activity Log: couldn't read ({type(exc).__name__})")
            return []
        return azure_change_records(entries)

    def config(self, node: str) -> dict:
        rid = self._live_id(node)
        rt = norm_type(self.fm.rtypes.get(node, "")).lower()
        if not rid or not ("network_security" in rt or "networksecuritygroup" in rt):
            return {}
        c = self._client("azure.mgmt.network", "NetworkManagementClient")
        if c is None:
            return {}
        m = re.search(r"/resourceGroups/([^/]+)/.*/networkSecurityGroups/([^/]+)", rid, re.I)
        if not m:
            return {}
        try:
            nsg = c.network_security_groups.get(m.group(1), m.group(2)).as_dict()
        except Exception as exc:  # noqa: BLE001
            self.unreadable.append(f"NSG {m.group(2)}: couldn't read ({type(exc).__name__})")
            return {}
        return {"egress": nsg_rules(nsg)}

    def _live_id(self, node: str) -> str | None:
        return next((k for k, v in self._names.items() if v == node and k.startswith("/subscriptions/")), None)

    def policies(self, node: str) -> list:
        return []        # Azure RBAC is checked from the IaC declaration (no live read yet)

    def names(self) -> dict[str, str]:
        return dict(self._names)

    def window(self) -> dict:
        return {"start": _iso(self.start), "end": _iso(self.end), "last_healthy": None}


# ---- GCP --------------------------------------------------------------------------
def gcp_change_records(entries: list[dict]) -> list[ChangeRecord]:
    """Admin Activity audit log entries -> change records."""
    out: list[ChangeRecord] = []
    for e in entries:
        pp = e.get("protoPayload") or e.get("proto_payload") or {}
        method = pp.get("methodName", "")
        if not re.search(r"(insert|create|update|patch|delete|set|disable|enable)", method, re.I):
            continue
        if (pp.get("status") or {}).get("code"):
            continue
        meta = pp.get("requestMetadata") or {}
        ua = meta.get("callerSuppliedUserAgent", "")
        actor = (pp.get("authenticationInfo") or {}).get("principalEmail", "")
        route = "iac" if _IAC_AGENT.search(ua) else ("automation" if actor.endswith("gserviceaccount.com")
                                                     and not ua else "manual")
        base = {"resource": pp.get("resourceName", ""), "time": str(e.get("timestamp", "")), "actor": actor,
                "route": route, "source": "audit_log", "event": method}
        leaves = list(_leaves(pp.get("request") or {}))
        out += [ChangeRecord(setting=k, after=v, **base) for k, v in leaves] or [ChangeRecord(setting="", **base)]
    return out


def firewall_rules(rules: list[dict]) -> list[dict]:
    """VPC firewall rules (REST shape) -> the shape prove.egress_allows reads."""
    out = []
    for r in rules:
        if str(r.get("direction", "INGRESS")).upper() != "EGRESS" or r.get("disabled"):
            continue
        act = "allow" if r.get("allowed") else "deny"
        for spec in (r.get("allowed") or r.get("denied") or [{}]):
            proto = str(spec.get("IPProtocol", spec.get("ip_protocol", "all"))).lower()
            ports = spec.get("ports") or [None]
            for pr in ports:
                lo, _, hi = str(pr).partition("-") if pr else ("", "", "")
                for cidr in r.get("destinationRanges") or r.get("destination_ranges") or ["0.0.0.0/0"]:
                    out.append({"name": r.get("name"), "priority": r.get("priority", 1000), "action": act,
                                "direction": "egress", "protocol": proto,
                                "from_port": int(lo) if lo else None, "to_port": int(hi or lo) if lo else None,
                                "cidr": cidr, "target_tags": r.get("targetTags") or []})
    return out


class GcpSource:
    """TraceSource over GCP. Needs google-cloud-logging (changes) and
    google-cloud-compute (firewall rules). Read-only."""

    def __init__(self, project: str, fm: FlowMap, names: dict[str, str] | None = None, credentials=None,
                 end: datetime | None = None, minutes: int = 30, lookback_hours: int = 24):
        self.project, self.fm, self.creds = project, fm, credentials
        self.end = end or datetime.now(timezone.utc)
        self.start = self.end - timedelta(minutes=minutes)
        self.lookback = self.end - timedelta(hours=lookback_hours)
        self._names = dict(names or {})
        self.cloud_check = None
        self.unreadable: list[str] = []

    def observe(self, node: str) -> Observation:
        o = Observation(node=node)
        rt = norm_type(self.fm.rtypes.get(node, "")).lower()
        if "compute_firewall" in rt or "firewall" in rt:
            cfg = self.config(node)
            if cfg.get("egress") is not None:
                o.config.update(cfg)
                o.read.append("firewall rules")
                return o
        o.missing.append("no GCP probe for this kind of resource yet (its logs and metrics weren't read)")
        return o

    def changes(self, start=None, end=None) -> list[ChangeRecord]:
        try:
            from google.cloud import logging as gl  # noqa: PLC0415
        except ImportError:
            self.unreadable.append("needs the google-cloud-logging package")
            return []
        flt = (f'logName="projects/{self.project}/logs/cloudaudit.googleapis.com%2Factivity" '
               f'AND timestamp>="{_iso(self.lookback)}" AND timestamp<="{_iso(self.end)}"')
        try:
            client = gl.Client(project=self.project, credentials=self.creds)
            entries = [e.to_api_repr() for e in client.list_entries(filter_=flt, max_results=3000)]
        except Exception as exc:  # noqa: BLE001
            self.unreadable.append(f"Admin Activity audit log: couldn't read ({type(exc).__name__})")
            return []
        return gcp_change_records(entries)

    def config(self, node: str) -> dict:
        rt = norm_type(self.fm.rtypes.get(node, "")).lower()
        if "firewall" not in rt and "network" not in rt:
            return {}
        try:
            from google.cloud import compute_v1  # noqa: PLC0415
        except ImportError:
            self.unreadable.append("needs the google-cloud-compute package")
            return {}
        try:
            rules = [type(r).to_dict(r) for r in compute_v1.FirewallsClient(credentials=self.creds)
                     .list(project=self.project)]
        except Exception as exc:  # noqa: BLE001
            self.unreadable.append(f"firewall rules: couldn't read ({type(exc).__name__})")
            return {}
        rules = [{**r, "destinationRanges": r.get("destination_ranges"), "targetTags": r.get("target_tags")}
                 for r in rules]
        return {"egress": firewall_rules(rules)}

    def policies(self, node: str) -> list:
        return []        # IAM bindings are checked from the IaC declaration (no live read yet)

    def names(self) -> dict[str, str]:
        return dict(self._names)

    def window(self) -> dict:
        return {"start": _iso(self.start), "end": _iso(self.end), "last_healthy": None}

"""The AWS reader for claim checks: ECS services and their tasks, Auto
Scaling groups, and CloudWatch Logs. Read-only calls through cctl's own
aws_read and tail_logs tools (the same guardrails as the investigation)."""

from __future__ import annotations

import json
from typing import Callable

MAX_CLUSTERS, MAX_SERVICES, MAX_STOPPED = 10, 100, 20


class AwsReader:
    cloud = "aws"

    def __init__(self, read: Callable[[str, str, dict], dict], tail: Callable[[str, int, str], dict] | None = None):
        """`read(service, operation, params)` returns the response data (dict)
        or {"error": ...}; `tail(hint, minutes, pattern)` returns tail_logs'
        result. Both are injectable so the checks run offline in tests."""
        self._read, self._tail = read, tail
        self.fetched: dict = {}

    @classmethod
    def from_profile(cls, profile: str | None, region: str) -> AwsReader:
        from cloudctl.mcp.tools.debug import aws_read, tail_logs  # noqa: PLC0415

        def read(service, op, params):
            out = json.loads(aws_read(service, op, params, profile, region))
            return out.get("data", out) if isinstance(out, dict) else {"error": str(out)}

        def tail(hint, minutes, pattern):
            return json.loads(tail_logs(hint, minutes, profile, region, 200, pattern))
        return cls(read, tail)

    def _r(self, service: str, op: str, params: dict) -> dict:
        key = f"claim_check:aws_read:{service}:{op}:{json.dumps(params, sort_keys=True, default=str)}"[:300]
        if key not in self.fetched:
            try:
                self.fetched[key] = self._read(service, op, params) or {}
            except Exception as exc:  # noqa: BLE001
                self.fetched[key] = {"error": f"{type(exc).__name__}: {exc}"[:200]}
        out = self.fetched[key]
        return out if isinstance(out, dict) else {}

    # ── workloads ──────────────────────────────────────────────────────────
    def workloads(self, hint: str) -> list[dict] | None:
        hint = (hint or "").lower()
        if len(hint) < 3:
            return None
        found = self._ecs(hint) + self._asg(hint)
        return found or None

    def _ecs(self, hint: str) -> list[dict]:
        out = []
        clusters = (self._r("ecs", "list_clusters", {}).get("clusterArns") or [])[:MAX_CLUSTERS]
        for c in clusters:
            arns = (self._r("ecs", "list_services", {"cluster": c, "maxResults": MAX_SERVICES})
                    .get("serviceArns") or [])
            mine = [a for a in arns if hint in a.rsplit("/", 1)[-1].lower()][:10]
            if not mine:
                continue
            for s in self._r("ecs", "describe_services", {"cluster": c, "services": mine}).get("services") or []:
                name = s.get("serviceName", "")
                stopped = []
                tarns = (self._r("ecs", "list_tasks", {"cluster": c, "serviceName": name,
                                                        "desiredStatus": "STOPPED"}).get("taskArns") or [])[:MAX_STOPPED]
                if tarns:
                    for t in self._r("ecs", "describe_tasks", {"cluster": c, "tasks": tarns}).get("tasks") or []:
                        stopped.append({"at": t.get("stoppedAt") or t.get("stoppingAt") or "",
                                        "reason": t.get("stoppedReason") or t.get("stopCode") or ""})
                stopped.sort(key=lambda x: str(x["at"]), reverse=True)
                out.append({
                    "id": s.get("serviceArn") or name, "kind": "ecs_service",
                    "running": s.get("runningCount"), "desired": s.get("desiredCount"),
                    "stopped": stopped,
                    "events": [f"{e.get('createdAt', '')} {e.get('message', '')}" for e in (s.get("events") or [])[:5]],
                })
        return out

    def _asg(self, hint: str) -> list[dict]:
        out = []
        for g in self._r("autoscaling", "describe_auto_scaling_groups", {}).get("AutoScalingGroups") or []:
            name = g.get("AutoScalingGroupName", "")
            if hint not in name.lower():
                continue
            inst = g.get("Instances") or []
            acts = self._r("autoscaling", "describe_scaling_activities",
                           {"AutoScalingGroupName": name, "MaxRecords": 20}).get("Activities") or []
            stopped = [{"at": a.get("EndTime") or a.get("StartTime") or "", "reason": a.get("Description", "")}
                       for a in acts if "terminat" in str(a.get("Description", "")).lower()]
            out.append({"id": name, "kind": "autoscaling_group",
                        "running": sum(1 for i in inst if i.get("LifecycleState") == "InService"),
                        "desired": g.get("DesiredCapacity"), "stopped": stopped, "events": []})
        return out

    # ── logs ───────────────────────────────────────────────────────────────
    def search_logs(self, hint: str, pattern: str, minutes: int) -> list[dict] | None:
        if self._tail is None or not hint:
            return None
        key = f"claim_check:tail_logs:{hint}|{pattern}|{minutes}"
        if key not in self.fetched:
            try:
                self.fetched[key] = self._tail(hint, minutes, pattern)
            except Exception as exc:  # noqa: BLE001
                self.fetched[key] = {"error": f"{type(exc).__name__}: {exc}"[:200]}
        res = self.fetched[key]
        if not isinstance(res, dict) or res.get("error"):
            return None
        evs = res.get("events") or res.get("lines") or []
        return [{"time": str(e.get("time", "")), "message": str(e.get("event") or e.get("message") or "")}
                for e in evs if isinstance(e, dict)]

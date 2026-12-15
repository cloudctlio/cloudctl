"""Shared driver plumbing: a paced background loop, counters, AWS clients."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor


class Driver:
    app = ""

    def __init__(self, outputs: dict, region: str, load: dict, prefix: str):
        self.out, self.region, self.p, self.prefix = outputs, region, load, prefix
        self.stop_ev = threading.Event()
        self.lock = threading.Lock()
        self.counts: dict[str, int] = {}
        self.mark_counts: dict[str, int] = {}
        self.mark_t = time.time()
        self.pool = ThreadPoolExecutor(max_workers=16)
        self.thread: threading.Thread | None = None
        self._clients: dict[str, object] = {}
        # Things an action made outside the app's stack, listed before they are made, so the
        # harness can delete them even if the action fails halfway (see cleanup_out_of_band).
        self.oob: list[dict] = []

    # ── AWS ──
    def aws(self, service: str):
        if service not in self._clients:
            import boto3  # noqa: PLC0415
            self._clients[service] = boto3.client(service, region_name=self.region)
        return self._clients[service]

    # ── readiness and diagnosis ──
    def wait_ready(self, timeout_s: float = 300) -> tuple[bool, dict]:
        """Block until the app can take traffic (e.g. its tasks are running). Sending
        traffic before that builds a backlog the baseline then measures as unhealthy."""
        return True, {}

    def diagnose(self) -> dict:
        """Facts that explain an unhealthy baseline, gathered before the stack is destroyed."""
        return {}

    # ── traffic ──
    def rate_per_s(self) -> float:
        raise NotImplementedError

    def one(self) -> None:
        raise NotImplementedError

    def bump(self, key: str) -> None:
        with self.lock:
            self.counts[key] = self.counts.get(key, 0) + 1

    def _loop(self) -> None:
        interval = 1.0 / max(self.rate_per_s(), 0.01)
        nxt = time.time()
        while not self.stop_ev.is_set():
            self.pool.submit(self._safe_one)
            nxt += interval
            self.stop_ev.wait(max(0.0, nxt - time.time()))

    def _safe_one(self) -> None:
        try:
            self.one()
        except Exception as exc:  # noqa: BLE001
            self.bump(f"driver_error {type(exc).__name__}")

    def start(self) -> "Driver":
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        return self

    def stop(self) -> None:
        self.stop_ev.set()
        if self.thread:
            self.thread.join()
        self.pool.shutdown(wait=True)

    def mark(self) -> None:
        """Start a new measurement window (called right after the fault is injected)."""
        with self.lock:
            self.mark_counts = dict(self.counts)
        self.mark_t = time.time()

    def since_mark(self) -> dict[str, int]:
        with self.lock:
            return {k: v - self.mark_counts.get(k, 0) for k, v in self.counts.items()
                    if v - self.mark_counts.get(k, 0)}

    def summary(self) -> dict:
        with self.lock:
            return {"counts": dict(sorted(self.counts.items()))}

    # ── per app ──
    def reset(self) -> None:
        """Bring the app to an empty, healthy starting point (purge queues etc.)."""

    def healthy(self) -> tuple[bool, dict]:
        return True, {}

    def check(self, spec: dict) -> tuple[bool, dict]:
        raise NotImplementedError

    def act(self, action: str, args: dict) -> dict:
        raise NotImplementedError

    def fmt(self, s: str) -> str:
        return s.replace("{prefix}", self.prefix)

    # ── helpers ──
    def queue_attrs(self, url: str) -> dict:
        a = self.aws("sqs").get_queue_attributes(QueueUrl=url, AttributeNames=["All"])["Attributes"]
        return {"visible": int(a.get("ApproximateNumberOfMessages", 0)),
                "in_flight": int(a.get("ApproximateNumberOfMessagesNotVisible", 0))}

    def oldest_age_s(self, queue_name: str) -> float:
        end = time.time()
        r = self.aws("cloudwatch").get_metric_statistics(
            Namespace="AWS/SQS", MetricName="ApproximateAgeOfOldestMessage",
            Dimensions=[{"Name": "QueueName", "Value": queue_name}],
            StartTime=end - 600, EndTime=end, Period=60, Statistics=["Maximum"])
        return max((p["Maximum"] for p in r.get("Datapoints", [])), default=0.0)

    def purge(self, *urls: str) -> None:
        for u in urls:
            try:
                self.aws("sqs").purge_queue(QueueUrl=u)
            except Exception:  # noqa: BLE001  (one purge per 60 s per queue)
                pass


def cleanup_out_of_band(region: str, items: list[dict], clients=None) -> list[str]:
    """Delete what a driver action made outside the app's stack (a fault's "other team's" Lambda,
    its role and log group). items: [{"type": "lambda"|"iam_role"|"log_group", "name": ...}].
    Safe to run twice: a thing already gone counts as cleaned. Returns one line per item."""
    def client(svc: str):
        if clients is not None:
            return clients(svc)
        import boto3  # noqa: PLC0415
        return boto3.client(svc, region_name=region)

    out = []
    order = {"lambda": 0, "log_group": 1, "iam_role": 2}
    for it in sorted(items, key=lambda x: order.get(x.get("type"), 9)):
        kind, name = it.get("type"), it.get("name")
        try:
            if kind == "lambda":
                client("lambda").delete_function(FunctionName=name)
            elif kind == "log_group":
                client("logs").delete_log_group(logGroupName=name)
            elif kind == "iam_role":
                iam = client("iam")
                for pol in iam.list_attached_role_policies(RoleName=name).get("AttachedPolicies", []):
                    iam.detach_role_policy(RoleName=name, PolicyArn=pol["PolicyArn"])
                for pn in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
                    iam.delete_role_policy(RoleName=name, PolicyName=pn)
                iam.delete_role(RoleName=name)
            else:
                out.append(f"{kind} {name}: unknown kind, left alone")
                continue
            out.append(f"{kind} {name}: deleted")
        except Exception as exc:  # noqa: BLE001
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
            if code in ("ResourceNotFoundException", "NoSuchEntity"):
                out.append(f"{kind} {name}: already gone")
            else:
                out.append(f"{kind} {name}: NOT deleted ({type(exc).__name__}: {exc})"[:300])
    return out


def all_ok(checks: list[bool]) -> bool:
    return bool(checks) and all(checks)

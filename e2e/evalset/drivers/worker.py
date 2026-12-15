"""Worker app: jobs sent to SQS ("<job_id> <seconds>"), processed by ECS Fargate tasks."""
from __future__ import annotations

import random
import statistics
import time
import uuid

from .base import Driver, all_ok


class WorkerDriver(Driver):
    app = "worker"

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.sent: list[str] = []

    def rate_per_s(self) -> float:
        return float(self.p.get("jobs_per_min", 12)) / 60.0

    def one(self) -> None:
        jid = uuid.uuid4().hex[:12]
        size = random.randint(int(self.p.get("size_min", 1)), int(self.p.get("size_max", 4)))
        self.aws("sqs").send_message(QueueUrl=self.out["jobs_queue_url"], MessageBody=f"{jid} {size}")
        with self.lock:
            self.sent.append(jid)
        self.bump("sent")

    def done_count(self, ids: list[str]) -> int:
        n = 0
        ddb = self.aws("dynamodb")
        for jid in ids:
            if "Item" in ddb.get_item(TableName=self.out["results_table"], Key={"job_id": {"S": jid}},
                                      ProjectionExpression="job_id"):
                n += 1
        return n

    def reset(self) -> None:
        self.purge(self.out["jobs_queue_url"], self.out["jobs_dlq_url"])

    def running_tasks(self) -> int:
        s = self.aws("ecs").describe_services(cluster=self.out["cluster"], services=[self.out["service"]])["services"]
        return s[0]["runningCount"] if s else 0

    def _service(self) -> dict:
        s = self.aws("ecs").describe_services(cluster=self.out["cluster"], services=[self.out["service"]])["services"]
        return s[0] if s else {}

    def wait_ready(self, timeout_s: float = 300) -> tuple[bool, dict]:
        t0 = time.time()
        while True:
            svc = self._service()
            run, want = svc.get("runningCount", 0), svc.get("desiredCount", 0)
            if want and run >= want:
                return True, {"running_tasks": run, "waited_s": round(time.time() - t0)}
            if time.time() - t0 > timeout_s:
                return False, {"running_tasks": run, "desired": want, "waited_s": round(time.time() - t0)}
            self.stop_ev.wait(10)

    def diagnose(self) -> dict:
        """Queue depth, service events, stopped tasks and what the worker logged: enough
        to tell a crash, a slow worker (capacity) and a config error apart."""
        out: dict = {}
        for part in (self._diag_queues, self._diag_service, self._diag_logs):
            try:
                part(out)
            except Exception as exc:  # noqa: BLE001  (one missing permission shouldn't lose the rest)
                out[f"{part.__name__[6:]}_error"] = f"{type(exc).__name__}: {exc}"[:200]
        return out

    def _diag_queues(self, out: dict) -> None:
        qname = self.out["jobs_queue_url"].rsplit("/", 1)[-1]
        out["queue"] = self.queue_attrs(self.out["jobs_queue_url"])
        out["dlq"] = self.queue_attrs(self.out["jobs_dlq_url"])
        out["oldest_message_age_s"] = self.oldest_age_s(qname)

    def _diag_service(self, out: dict) -> None:
        svc = self._service()
        out["service"] = {"running": svc.get("runningCount"), "pending": svc.get("pendingCount"),
                          "desired": svc.get("desiredCount"),
                          "events": [e.get("message", "")[:200] for e in (svc.get("events") or [])[:5]]}
        ecs = self.aws("ecs")
        arns = ecs.list_tasks(cluster=self.out["cluster"], desiredStatus="STOPPED").get("taskArns", [])[:5]
        if arns:
            out["stopped_tasks"] = [
                {"reason": t.get("stoppedReason", "")[:200],
                 "exit_codes": [c.get("exitCode") for c in t.get("containers", [])]}
                for t in ecs.describe_tasks(cluster=self.out["cluster"], tasks=arns).get("tasks", [])]

    def _diag_logs(self, out: dict) -> None:
        lg = self.out.get("log_group")
        if lg:
            ev = self.aws("logs").filter_log_events(logGroupName=lg, startTime=int((time.time() - 900) * 1000),
                                                    limit=2000).get("events", [])
            done = [e for e in ev if "processed job" in e.get("message", "")]
            per_stream: dict[str, list[int]] = {}
            for e in done:
                per_stream.setdefault(e["logStreamName"], []).append(e["timestamp"])
            secs = []
            for ts in per_stream.values():
                ts.sort()
                secs += [(b - a) / 1000 for a, b in zip(ts, ts[1:])]
            out["worker_log"] = {
                "processed_last_15_min": len(done),
                "streams": len(per_stream),
                # Seconds per job per task while busy, and what that gives with every task busy.
                "median_s_per_job": round(statistics.median(secs), 1) if secs else None,
                "capacity_jobs_per_min": (round((out.get("service", {}).get("running") or len(per_stream))
                                                * 60 / statistics.median(secs), 1) if secs else None),
                "offered_jobs_per_min": float(self.p.get("jobs_per_min", 12)),
                "errors": [e["message"][:200] for e in ev if "ERROR" in e.get("message", "")][-10:],
                "last_lines": [e["message"][:200] for e in ev[-8:]],
            }

    def healthy(self) -> tuple[bool, dict]:
        with self.lock:
            ids = self.sent[-40:-6]
        done = self.done_count(ids)
        facts = {"running_tasks": self.running_tasks(), "sample": len(ids), "done": done}
        return bool(ids) and done >= len(ids) * 0.9, facts

    def check(self, c: dict) -> tuple[bool, dict]:
        q = self.queue_attrs(self.out["jobs_queue_url"])
        dlq = self.queue_attrs(self.out["jobs_dlq_url"])
        facts: dict = {"queue": q, "dlq": dlq, "running_tasks": self.running_tasks()}
        oks = []
        if "dlq_min" in c:
            oks.append(dlq["visible"] >= c["dlq_min"])
        if "queue_visible_min" in c:
            oks.append(q["visible"] >= c["queue_visible_min"])
        if "queue_age_s_min" in c:
            age = self.oldest_age_s(self.out["jobs_queue_url"].rsplit("/", 1)[-1])
            facts["oldest_message_age_s"] = age
            oks.append(age >= c["queue_age_s_min"])
        return all_ok(oks), facts

    def act(self, action: str, args: dict) -> dict:
        if action == "delete_route":
            self.aws("ec2").delete_route(RouteTableId=self.out["route_table_id"],
                                         DestinationCidrBlock=args.get("cidr", "0.0.0.0/0"))
            return {"route_table": self.out["route_table_id"], "deleted": args.get("cidr", "0.0.0.0/0")}
        if action == "set_service_count":
            self.aws("ecs").update_service(cluster=self.out["cluster"], service=self.out["service"],
                                           desiredCount=int(args["count"]))
            return {"service": self.out["service"], "desired": int(args["count"])}
        if action == "send_job_burst":
            return self.send_job_burst(args)
        raise ValueError(f"worker driver: unknown action {action}")

    def send_job_burst(self, args: dict) -> dict:
        """Outside the app: another producer drops a one-off batch of longer jobs into the jobs
        queue, on top of the steady load. Nothing in the app changes. These jobs aren't in the
        driver's own list, so the health sample still measures the steady traffic."""
        count = int(args.get("count", 400))
        lo, hi = int(args.get("size_min", 3)), int(args.get("size_max", 6))
        pre = str(args.get("id_prefix", "bf"))
        sqs, sent = self.aws("sqs"), 0
        for start in range(0, count, 10):
            batch = [{"Id": str(i), "MessageBody": f"{pre}{uuid.uuid4().hex[:10]} {random.randint(lo, hi)}"}
                     for i in range(min(10, count - start))]
            r = sqs.send_message_batch(QueueUrl=self.out["jobs_queue_url"], Entries=batch)
            sent += len(r.get("Successful", []))
        self.bump("burst_sent")
        return {"queue": self.out["jobs_queue_url"].rsplit("/", 1)[-1], "sent": sent, "size_s": [lo, hi]}

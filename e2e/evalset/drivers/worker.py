"""Worker app: jobs sent to SQS ("<job_id> <seconds>"), processed by ECS Fargate tasks."""
from __future__ import annotations

import random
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
        raise ValueError(f"worker driver: unknown action {action}")

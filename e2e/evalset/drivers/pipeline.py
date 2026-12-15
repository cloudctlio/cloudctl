"""Pipeline app: JSON order files uploaded to S3 incoming/, priced by a Step Functions run."""
from __future__ import annotations

import json
import random
import threading
import time
import uuid

from .base import Driver, all_ok


class PipelineDriver(Driver):
    app = "pipeline"

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.uploads: list[tuple[str, float]] = []
        self.extra: threading.Thread | None = None

    def rate_per_s(self) -> float:
        return float(self.p.get("files_per_min", 4)) / 60.0

    def one(self) -> None:
        n = random.randint(int(self.p.get("records_min", 5)), int(self.p.get("records_max", 20)))
        recs = [{"sku": f"sku-{random.randint(1, 5)}", "qty": random.randint(1, 4)} for _ in range(n)]
        key = f"incoming/{uuid.uuid4().hex[:12]}.json"
        self.aws("s3").put_object(Bucket=self.out["uploads_bucket"], Key=key,
                                  Body=json.dumps({"records": recs}).encode(), ContentType="application/json")
        with self.lock:
            self.uploads.append((key, time.time()))
        self.bump("uploaded")

    def _status(self, key: str) -> str | None:
        r = self.aws("dynamodb").get_item(TableName=self.out["results_table"], Key={"file_key": {"S": key}})
        return r.get("Item", {}).get("status", {}).get("S")

    def _since_mark(self, min_age_s: float = 90) -> list[str]:
        now = time.time()
        with self.lock:
            return [k for k, t in self.uploads if t >= self.mark_t and now - t >= min_age_s]

    def failed_executions(self) -> int:
        sfn, n = self.aws("stepfunctions"), 0
        for page in sfn.get_paginator("list_executions").paginate(
                stateMachineArn=self.out["state_machine_arn"], statusFilter="FAILED"):
            for e in page["executions"]:
                if e["startDate"].timestamp() >= self.mark_t:
                    n += 1
        return n

    def healthy(self) -> tuple[bool, dict]:
        keys = self._since_mark()[-15:]
        st = [self._status(k) for k in keys]
        facts = {"sample": len(keys), "done": st.count("DONE")}
        return bool(keys) and st.count("DONE") >= len(keys) * 0.9, facts

    def check(self, c: dict) -> tuple[bool, dict]:
        facts: dict = {"uploads_since_inject": len(self._since_mark(0))}
        oks = []
        if "failed_min" in c:
            facts["failed_executions"] = self.failed_executions()
            oks.append(facts["failed_executions"] >= c["failed_min"])
        if "unprocessed_min" in c:
            keys = self._since_mark()[-30:]
            missing = sum(1 for k in keys if self._status(k) is None)
            facts["no_result_row"] = missing
            oks.append(missing >= c["unprocessed_min"])
        return all_ok(oks), facts

    def act(self, action: str, args: dict) -> dict:
        if action == "disable_rule":
            self.aws("events").disable_rule(Name=self.out["uploads_rule"])
            return {"rule": self.out["uploads_rule"], "state": "DISABLED"}
        if action == "put_function_concurrency":
            fn = self.out[args["function_output"]]
            self.aws("lambda").put_function_concurrency(FunctionName=fn,
                                                        ReservedConcurrentExecutions=int(args["reserved"]))
            return {"function": fn, "reserved": int(args["reserved"])}
        if action == "start_extra_uploads":
            return self.start_extra_uploads(args)
        raise ValueError(f"pipeline driver: unknown action {action}")

    def start_extra_uploads(self, args: dict) -> dict:
        """Outside the app: a second sender starts uploading order files into incoming/, in the
        same key style, until the recording ends. Each of its records is the extra SKU with
        probability extra_sku_ratio. Nothing in the app changes. Its files aren't in the
        driver's own list, so the health sample still measures the steady traffic."""
        per_min = float(args.get("files_per_min", 2))
        lo, hi = int(args.get("records_min", 5)), int(args.get("records_max", 20))
        sku, ratio = str(args.get("extra_sku", "sku-6")), float(args.get("extra_sku_ratio", 0.3))

        def upload() -> None:
            n = random.randint(lo, hi)
            recs = [{"sku": sku if random.random() < ratio else f"sku-{random.randint(1, 5)}",
                     "qty": random.randint(1, 4)} for _ in range(n)]
            self.aws("s3").put_object(Bucket=self.out["uploads_bucket"], Key=f"incoming/{uuid.uuid4().hex[:12]}.json",
                                      Body=json.dumps({"records": recs}).encode(), ContentType="application/json")
            self.bump("uploaded_second_sender")

        def loop() -> None:
            interval = 60.0 / max(per_min, 0.01)
            while not self.stop_ev.is_set():
                try:
                    upload()
                except Exception as exc:  # noqa: BLE001
                    self.bump(f"second_sender_error {type(exc).__name__}")
                self.stop_ev.wait(interval)

        self.extra = threading.Thread(target=loop, daemon=True)
        self.extra.start()
        return {"bucket": self.out["uploads_bucket"], "files_per_min": per_min, "extra_sku": sku,
                "extra_sku_ratio": ratio}

    def stop(self) -> None:
        super().stop()
        if self.extra:
            self.extra.join(timeout=30)

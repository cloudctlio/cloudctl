"""Orders app: HTTP traffic to the API (POST /orders, GET /orders/{id})."""
from __future__ import annotations

import json
import random
import urllib.error
import urllib.request
import uuid

from .base import Driver, all_ok


class OrdersDriver(Driver):
    app = "orders"

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.base = self.out["api_url"].rstrip("/")
        self.created: list[str] = []

    def rate_per_s(self) -> float:
        return float(self.p.get("rps", 5))

    def _req(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"content-type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:  # noqa: S310 (our own API URL)
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, {}
        except Exception:  # noqa: BLE001
            return 0, {}

    def one(self) -> None:
        if random.random() < self.p.get("get_ratio", 0.2):
            with self.lock:
                oid = random.choice(self.created) if self.created else str(uuid.uuid4())
            code, _ = self._req("GET", f"/orders/{oid}")
            self.bump(f"GET {code}")
            return
        large = random.random() < self.p.get("large_ratio", 0.1)
        body = {"items": random.randint(8, 10) if large else random.randint(1, 3),
                "receipt": random.random() < self.p.get("receipt_ratio", 0.2),
                "customer": f"load-{random.randint(1, 500)}"}
        code, resp = self._req("POST", "/orders", body)
        self.bump(f"POST {code}")
        if code == 202 and resp.get("order_id"):
            with self.lock:
                self.created.append(resp["order_id"])

    def _ratio(self, prefix: str, bad: str) -> float:
        c = self.since_mark()
        tot = sum(v for k, v in c.items() if k.startswith(prefix))
        b = sum(v for k, v in c.items() if k.startswith(bad))
        return round(b / tot, 2) if tot else 0.0

    def sample_status(self, n: int = 40, min_age_s: int = 20) -> dict:
        with self.lock:
            ids = self.created[:-max(1, int(self.rate_per_s() * min_age_s))] or self.created[:]
            ids = ids[-400:]
        ids = random.sample(ids, min(n, len(ids)))
        tally = {"PENDING": 0, "PROCESSED": 0, "PROCESSED_unnotified": 0, "other": 0}
        for oid in ids:
            code, item = self._req("GET", f"/orders/{oid}")
            st = item.get("status") if code == 200 else None
            if st == "PROCESSED":
                tally["PROCESSED"] += 1
                if "notified" not in item:
                    tally["PROCESSED_unnotified"] += 1
            elif st == "PENDING":
                tally["PENDING"] += 1
            else:
                tally["other"] += 1
        tally["sampled"] = len(ids)
        return tally

    def reset(self) -> None:
        self.purge(self.out["orders_queue_url"], self.out["orders_dlq_url"])

    def healthy(self) -> tuple[bool, dict]:
        c = self.since_mark()
        post = sum(v for k, v in c.items() if k.startswith("POST"))
        ok202 = c.get("POST 202", 0)
        st = self.sample_status(20)
        facts = {"requests": c, "sample": st}
        return post > 0 and ok202 / post >= 0.95 and st["PROCESSED"] >= st["sampled"] * 0.8, facts

    def check(self, c: dict) -> tuple[bool, dict]:
        q = self.queue_attrs(self.out["orders_queue_url"])
        dlq = self.queue_attrs(self.out["orders_dlq_url"])
        facts: dict = {"queue": q, "dlq": dlq, "requests_since_inject": self.since_mark()}
        oks = []
        if "dlq_min" in c:
            oks.append(dlq["visible"] >= c["dlq_min"])
        if "queue_age_s_min" in c:
            age = self.oldest_age_s(self.out["orders_queue_url"].rsplit("/", 1)[-1])
            facts["oldest_message_age_s"] = age
            oks.append(age >= c["queue_age_s_min"] or dlq["visible"] >= c.get("or_dlq_min", 10**9))
        if "queue_visible_min" in c:
            oks.append(q["visible"] >= c["queue_visible_min"])
        esm = c.get("esm_state") or c.get("and_esm_state")
        if esm:
            st = self.aws("lambda").get_event_source_mapping(UUID=self.out["worker_event_source_mapping"])["State"]
            facts["esm_state"] = st
            oks.append(st == esm)
        if "post_5xx_ratio_min" in c:
            facts["post_5xx_ratio"] = self._ratio("POST", "POST 5")
            oks.append(facts["post_5xx_ratio"] >= c["post_5xx_ratio_min"])
        if "get_404_ratio_min" in c:
            facts["get_404_ratio"] = self._ratio("GET", "GET 404")
            oks.append(facts["get_404_ratio"] >= c["get_404_ratio_min"])
        if "status_429_ratio_min" in c:
            cc = self.since_mark()
            tot = sum(cc.values())
            facts["status_429_ratio"] = round(sum(v for k, v in cc.items() if k.endswith(" 429")) / tot, 2) if tot else 0.0
            oks.append(facts["status_429_ratio"] >= c["status_429_ratio_min"])
        unn = c.get("processed_unnotified_min") or c.get("and_processed_unnotified_min")
        if unn:
            st = self.sample_status()
            facts["sample"] = st
            oks.append(st["PROCESSED_unnotified"] >= unn)
        return all_ok(oks), facts

    def act(self, action: str, args: dict) -> dict:
        if action == "disable_event_source_mapping":
            self.aws("lambda").update_event_source_mapping(UUID=self.out["worker_event_source_mapping"], Enabled=False)
            return {"esm": self.out["worker_event_source_mapping"], "enabled": False}
        if action == "set_lambda_env":
            fn = self.out[args["function_output"]]
            lam = self.aws("lambda")
            env = lam.get_function_configuration(FunctionName=fn).get("Environment", {}).get("Variables", {})
            env.update({k: self.fmt(v) for k, v in args["vars"].items()})
            lam.update_function_configuration(FunctionName=fn, Environment={"Variables": env})
            return {"function": fn, "set": list(args["vars"])}
        if action == "set_stage_throttle":
            self.aws("apigatewayv2").update_stage(
                ApiId=self.out["api_id"], StageName="$default",
                DefaultRouteSettings={"ThrottlingRateLimit": float(args["rate"]),
                                      "ThrottlingBurstLimit": int(args["burst"])})
            return {"api": self.out["api_id"], "rate": args["rate"], "burst": args["burst"]}
        raise ValueError(f"orders driver: unknown action {action}")

"""Enrich step: price every record from the catalog table."""
import logging
import os
import time

import boto3

log = logging.getLogger()
log.setLevel(logging.INFO)

CATALOG = boto3.resource("dynamodb").Table(os.environ["CATALOG_TABLE"])
PER_RECORD_MS = int(os.environ.get("PER_RECORD_MS", "100"))


def handler(event, _context):
    total = 0
    for r in event["records"]:
        item = CATALOG.get_item(Key={"sku": r["sku"]}).get("Item")
        if not item:
            raise KeyError(f"unknown sku {r['sku']} in {event['key']}")
        total += int(item["price"]) * int(r["qty"])
        time.sleep(PER_RECORD_MS / 1000.0)
    log.info("enriched %s: %d records, total %d", event["key"], len(event["records"]), total)
    return {"key": event["key"], "count": len(event["records"]), "total": total}

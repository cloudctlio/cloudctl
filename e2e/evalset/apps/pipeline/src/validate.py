"""Validate step: read the uploaded file from S3 and check it against the record limit in SSM."""
import json
import logging
import os
import time

import boto3

log = logging.getLogger()
log.setLevel(logging.INFO)

S3 = boto3.client("s3")
SSM = boto3.client("ssm")
PARAM = os.environ["MAX_RECORDS_PARAM"]
SCHEMA_WARNINGS = os.environ.get("SCHEMA_WARNINGS", "false") == "true"
_cache = {}


class ValidationError(Exception):
    pass


def max_records():
    if "v" not in _cache or time.time() - _cache["t"] > 60:
        _cache["v"] = int(SSM.get_parameter(Name=PARAM)["Parameter"]["Value"])
        _cache["t"] = time.time()
    return _cache["v"]


def handler(event, _context):
    bucket, key = event["bucket"], event["key"]
    body = json.loads(S3.get_object(Bucket=bucket, Key=key)["Body"].read())
    records = body["records"]
    if SCHEMA_WARNINGS:
        for r in records:
            if "qty" in r:
                log.warning("WARNING deprecated field 'qty' in record %s of %s; use 'quantity'", r.get("sku"), key)
    limit = max_records()
    if len(records) > limit:
        raise ValidationError(f"{key} has {len(records)} records, more than the limit of {limit}")
    log.info("validated %s: %d records", key, len(records))
    return {"bucket": bucket, "key": key, "records": records}

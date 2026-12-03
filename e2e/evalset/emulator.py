"""A local AWS emulator for checking the harness, not cctl.

`evalset.py emulate` deploys each fault's app into moto's server mode, injects the
fault, checks that it landed in the resources the ground truth names, and tears it
down. That catches broken Terraform, edits that don't deploy, driver actions that
call the wrong API and teardown leaks before any real AWS is spent.

Why moto and not LocalStack: moto runs in-process from pip (no Docker, which matters
on a low-memory Windows laptop) and needs no account or token.

What an emulator can't do, and so this check never claims:
  * run Lambda code or ECS tasks, so no traffic, no symptom and no logs;
  * enforce IAM, so a wrong policy deploys but isn't *proved* wrong here;
  * produce CloudTrail, metrics or REPORT lines, so nothing here can score cctl.

Needs: pip install "moto[server]>=5".
"""
from __future__ import annotations

import json
import os
import socket
from pathlib import Path

# Services the apps use. Every one points at the emulator.
SERVICES = ("apigatewayv2", "cloudwatch", "dynamodb", "ec2", "ecs", "events", "iam", "lambda", "logs",
            "resourcegroupstaggingapi", "s3", "sfn", "sns", "sqs", "ssm", "sts")

OVERRIDE_NAME = "zz_emulator_override.tf"

# Env vars that would send a call to real AWS or to a real account.
_REAL_AWS_ENV = ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN",
                 "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                 "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# APIs the emulator was asked for and doesn't implement ("service: message").
NOT_IMPLEMENTED: set[str] = set()


def _shim() -> None:
    """Fill gaps in moto that the AWS provider hits. Each shim only accepts input;
    none of them pretends a fault happened."""
    from moto.core.responses import BaseResponse  # noqa: PLC0415
    from moto.stepfunctions.responses import StepFunctionResponse  # noqa: PLC0415

    if not getattr(BaseResponse.call_action, "_evalset", False):
        orig = BaseResponse.call_action

        def call_action(self):  # noqa: ANN001, ANN202
            try:
                return orig(self)
            except NotImplementedError as exc:
                NOT_IMPLEMENTED.add(f"{getattr(self, 'service_name', '?')}: {exc}")
                raise

        call_action._evalset = True
        BaseResponse.call_action = call_action

    if not hasattr(StepFunctionResponse, "validate_state_machine_definition"):
        # The provider validates the definition before creating the state machine;
        # moto doesn't implement it and the provider retries for minutes.
        def validate_state_machine_definition(self):  # noqa: ANN001, ANN202
            return json.dumps({"result": "OK", "diagnostics": [], "truncated": False})

        StepFunctionResponse.validate_state_machine_definition = validate_state_machine_definition

    if not hasattr(StepFunctionResponse, "list_state_machine_versions"):
        # The provider lists published versions before deleting a state machine.
        # The apps never publish one, so the true answer is an empty list.
        def list_state_machine_versions(self):  # noqa: ANN001, ANN202
            return json.dumps({"stateMachineVersions": []})

        StepFunctionResponse.list_state_machine_versions = list_state_machine_versions


class Emulator:
    def __init__(self, region: str, port: int | None = None) -> None:
        self.region = region
        self.port = port or _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self._server = None

    def start(self) -> "Emulator":
        try:
            from moto.server import ThreadedMotoServer  # noqa: PLC0415
        except ImportError as exc:
            raise SystemExit('the emulator check needs moto\'s server: pip install "moto[server]>=5"') from exc
        _shim()
        import logging  # noqa: PLC0415
        logging.getLogger("werkzeug").setLevel(logging.CRITICAL)  # a log line per request, a traceback per gap
        self._server = ThreadedMotoServer(ip_address="127.0.0.1", port=self.port, verbose=False)
        self._server.start()
        return self

    def stop(self) -> None:
        if self._server:
            self._server.stop()
            self._server = None

    def reset(self) -> None:
        """Wipe every emulated resource, so each fault starts from an empty account."""
        import urllib.request  # noqa: PLC0415
        req = urllib.request.Request(f"{self.url}/moto-api/reset", method="POST")
        with urllib.request.urlopen(req, timeout=30):  # noqa: S310 (local emulator)
            pass

    def __enter__(self) -> "Emulator":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    def env(self, base: dict | None = None) -> dict:
        """Environment for boto3 and Terraform: fake keys, emulator endpoint, no real profile."""
        e = {k: v for k, v in (base if base is not None else os.environ).items() if k not in _REAL_AWS_ENV}
        e.update(AWS_ACCESS_KEY_ID="test", AWS_SECRET_ACCESS_KEY="test", AWS_REGION=self.region,
                 AWS_DEFAULT_REGION=self.region, AWS_ENDPOINT_URL=self.url, AWS_EC2_METADATA_DISABLED="true")
        return e

    def override_tf(self) -> str:
        eps = "\n".join(f'    {s:<24} = "{self.url}"' for s in SERVICES if s != "resourcegroupstaggingapi")
        return (
            "# Written by evalset.py emulate: points the AWS provider at a local emulator.\n"
            'provider "aws" {\n'
            '  access_key                  = "test"\n'
            '  secret_key                  = "test"\n'
            "  skip_credentials_validation = true\n"
            "  skip_metadata_api_check     = true\n"
            "  skip_requesting_account_id  = true\n"
            "  s3_use_path_style           = true\n"
            "  max_retries                 = 2  # an API the emulator lacks fails fast, not after minutes\n"
            f"  endpoints {{\n{eps}\n  }}\n"
            "}\n"
        )

    def write_override(self, root: Path) -> None:
        (root / OVERRIDE_NAME).write_text(self.override_tf(), encoding="utf-8")


# ── plan diffs ────────────────────────────────────────────────────────────────

_EMPTY = (None, "", [], {})


def _norm(v):
    """Compare values the way AWS means them: JSON strings by content, empty == null."""
    if isinstance(v, str):
        s = v.strip()
        if s[:1] in ("{", "["):
            try:
                return _norm(json.loads(s))
            except ValueError:
                return v
        return v
    if isinstance(v, dict):
        out = {k: _norm(x) for k, x in v.items()}
        return {k: x for k, x in out.items() if x not in _EMPTY}
    if isinstance(v, list):
        return [_norm(x) for x in v]
    return v


def changed_attrs(plan_json: dict) -> set[tuple[str, str]]:
    """(resource address, top-level attribute) pairs a plan would change.
    A create, delete or replace counts as (address, "*")."""
    out: set[tuple[str, str]] = set()
    for rc in plan_json.get("resource_changes", []):
        if rc.get("mode") == "data":
            continue
        ch = rc.get("change", {})
        acts = ch.get("actions", [])
        addr = rc.get("address", "")
        if acts in (["no-op"], ["read"]):
            continue
        if "create" in acts or "delete" in acts:
            out.add((addr, "*"))
            continue
        before, after = ch.get("before") or {}, ch.get("after") or {}
        unknown = ch.get("after_unknown") or {}
        for k in set(before) | set(after):
            if k in ("tags_all",):
                continue
            nb, na = _norm(before.get(k)), _norm(after.get(k))
            if unknown.get(k) or (nb != na and not (nb in _EMPTY and na in _EMPTY)):
                out.add((addr, k))
    return out


def addresses(changes: set[tuple[str, str]]) -> set[str]:
    return {a for a, _ in changes}

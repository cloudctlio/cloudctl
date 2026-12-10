"""Run a Pulumi Python program offline, with Pulumi's mocks: no CLI, no cloud, no state.

    python -I pulumi_check.py <program dir> [key=value ...]

Prints JSON: every resource the program registers (type, name, inputs) and its stack
outputs. cctl's IaC fix check runs it (as a script, in its own interpreter) on a temporary
copy of a Pulumi program with the suggested edit, to show the edited program still runs.
It proves the program is well-formed, not that it deploys. Mock values: account
123456789012, region us-east-1; a data source it has no mock for returns {"id": "mock"}.
The e2e eval set uses the same runner for its Pulumi ports.
"""
from __future__ import annotations

import asyncio
import json
import os
import runpy
import sys
from pathlib import Path

ACCOUNT = "123456789012"
REGION = "us-east-1"


def run(program: Path, config: dict[str, str] | None = None) -> dict:
    import pulumi  # noqa: PLC0415
    from pulumi.runtime import settings, stack  # noqa: PLC0415

    import yaml  # noqa: PLC0415

    project = yaml.safe_load((program / "Pulumi.yaml").read_text(encoding="utf-8"))
    name = project["name"]
    resources: list[dict] = []
    outputs: dict = {}

    class Mocks(pulumi.runtime.Mocks):
        def new_resource(self, args: pulumi.runtime.MockResourceArgs):
            resources.append({"type": args.typ, "name": args.name, "inputs": args.inputs})
            phys = args.inputs.get("name") or args.inputs.get("bucket") or args.name
            state = dict(args.inputs)
            state.setdefault("arn", f"arn:aws:mock:{REGION}:{ACCOUNT}:{args.typ.split(':')[-1].lower()}/{phys}")
            state.setdefault("invokeArn", f"arn:aws:apigateway:{REGION}:lambda:path/functions/{state['arn']}/invocations")
            state.setdefault("executionArn", f"arn:aws:execute-api:{REGION}:{ACCOUNT}:{phys}")
            state.setdefault("url", f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/{phys}")
            state.setdefault("invokeUrl", f"https://{phys}.execute-api.{REGION}.amazonaws.com/")
            state.setdefault("uuid", f"{phys}-uuid")
            return [f"{phys}", state]

        def call(self, args: pulumi.runtime.MockCallArgs):
            if args.token == "aws:index/getCallerIdentity:getCallerIdentity":
                return {"accountId": ACCOUNT, "arn": f"arn:aws:iam::{ACCOUNT}:user/mock", "userId": "mock", "id": ACCOUNT}
            if args.token == "aws:index/getRegion:getRegion":
                return {"name": REGION, "id": REGION, "description": "mock", "endpoint": "mock"}
            if args.token == "aws:index/getAvailabilityZones:getAvailabilityZones":
                return {"names": [f"{REGION}a", f"{REGION}b"], "zoneIds": ["use1-az1", "use1-az2"], "id": REGION}
            return {"id": "mock"}

    cfg = {}
    for key, spec in (project.get("config") or {}).items():
        if isinstance(spec, dict) and "default" in spec:
            cfg[f"{name}:{key}"] = str(spec["default"])
    for key, val in (config or {}).items():
        cfg[f"{name}:{key}" if ":" not in key else key] = str(val)

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    pulumi.runtime.set_mocks(Mocks(), project=name, stack="eval", preview=False)
    pulumi.runtime.set_all_config(cfg)

    def program_fn():
        runpy.run_path(str(program / "__main__.py"), run_name="__main__")

    old = os.getcwd()
    sys.path.insert(0, str(program))
    try:
        os.chdir(program)
        loop.run_until_complete(stack.run_pulumi_func(program_fn))
        loop.run_until_complete(settings._get_rpc_manager().rpcs and asyncio.gather(*settings._get_rpc_manager().rpcs) or asyncio.sleep(0))
    finally:
        os.chdir(old)
        sys.path.remove(str(program))
    root = settings.get_root_resource()
    if root is not None and getattr(root, "outputs", None):
        for k, v in root.outputs.items():
            outputs[k] = _resolve(loop, v)
    return {"resources": resources, "outputs": outputs}


def _resolve(loop, v):
    import pulumi  # noqa: PLC0415

    if isinstance(v, pulumi.Output):
        return loop.run_until_complete(v.future())
    return v


def _asset(v):
    """Assets and archives -> their content's sha256 (by file name), so two copies of one
    app compare equal and an edit to a function's code shows as a change."""
    import hashlib  # noqa: PLC0415

    import pulumi  # noqa: PLC0415

    if isinstance(v, pulumi.AssetArchive):
        return {"archive": {k: _asset(a) for k, a in sorted(v.assets.items())}}
    if isinstance(v, (pulumi.FileAsset, pulumi.FileArchive)):
        p = Path(v.path)
        if p.is_file():
            return {"sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
        if p.is_dir():
            return {"dir": {str(f.relative_to(p)): hashlib.sha256(f.read_bytes()).hexdigest()
                            for f in sorted(p.rglob("*")) if f.is_file()}}
        return {"missing": p.name}
    if isinstance(v, pulumi.StringAsset):
        return {"sha256": hashlib.sha256(v.text.encode()).hexdigest()}
    return str(v)


if __name__ == "__main__":
    prog = Path(sys.argv[1]).resolve()
    kv = dict(a.split("=", 1) for a in sys.argv[2:])
    print(json.dumps(run(prog, kv), default=_asset))

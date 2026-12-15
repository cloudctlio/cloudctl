"""Deploy, read, check and tear down one copy of a test app in CloudFormation, AWS CDK
(Python) or Pulumi (Python). Terraform stays in evalset.py, which picks one of these for
every other tool (see evalset.backend()).

All four tools deploy the same resources under the same names, tagged the same way
(project=cctl-evalset, eval_app, eval_run=<prefix>, ManagedBy=<tool>), and give the
drivers the same outputs (snake_case, as in each app's outputs.tf).

  CloudFormation  boto3; the stack is named <prefix>; Prefix is a template parameter.
  CDK             synthesizes with the app's own command (python app.py, prefix in
                  cdk.json context; needs aws-cdk-lib and Node), then deploys the
                  template as a CloudFormation stack. No bootstrap and no cdk CLI needed.
  Pulumi          the pulumi CLI (PULUMI_BIN or on PATH) with a local file backend in the
                  copy itself, stack "eval", an empty passphrase, and the harness's own
                  Python (PULUMI_PYTHON_CMD) running the program.

Offline checks (no cloud): cfn-lint (errors only) for CloudFormation and the CDK
template, and Pulumi's mocks for Pulumi (iac/pulumi_mock.py).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

PROJECT_TAG = "cctl-evalset"
CAPS = ["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM", "CAPABILITY_AUTO_EXPAND"]
HERE = Path(__file__).resolve().parent


def snake(key: str) -> str:
    """CloudFormation output keys (OrdersQueueUrl) -> the Terraform output names (orders_queue_url)."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key).lower()


def tags(app: str, prefix: str, tool: str) -> dict[str, str]:
    return {"project": PROJECT_TAG, "eval_app": app, "eval_run": prefix, "ManagedBy": tool}


def _log(logf: Path | None, msg: str) -> None:
    if logf:
        with open(logf, "a", encoding="utf-8") as fh:
            fh.write(msg.rstrip("\n") + "\n")


def _run(cmd: list[str], cwd: Path, env: dict, logf: Path | None, what: str, capture: bool = False,
         timeout: int = 3600) -> str:
    _log(logf, f"$ {' '.join(cmd)}")
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)  # nosec B603
    _log(logf, (r.stdout or "") + (r.stderr or ""))
    if r.returncode:
        raise RuntimeError(f"{what} failed (exit {r.returncode}): {(r.stderr or r.stdout)[-1500:]}")
    return r.stdout if capture else ""


def cfn_lint_bin() -> str | None:
    cand = os.environ.get("CFN_LINT_BIN") or shutil.which("cfn-lint")
    if cand:
        return cand
    near = Path(sys.executable).with_name("cfn-lint")
    return str(near) if near.exists() else None


def cfn_lint(template: Path) -> list[str]:
    """cfn-lint errors (not warnings or informational findings) for one template."""
    lint = cfn_lint_bin()
    if not lint:
        return ["cfn-lint not found: pip install cfn-lint, or set CFN_LINT_BIN"]
    r = subprocess.run([lint, "--format", "parseable", "--", str(template)], capture_output=True, text=True)  # nosec B603
    # Exit status is a bit mask: 2 = error, 4 = warning, 8 = informational.
    if not r.returncode & 2:
        return []
    errs = [ln for ln in (r.stdout or "").splitlines() if ":E" in ln or re.search(r":E\d{4}", ln)]
    return errs or [(r.stderr or r.stdout).strip()[-800:]]


# ── CloudFormation ────────────────────────────────────────────────────────────

class CloudFormation:
    tool = "cloudformation"

    def __init__(self, root: Path, app: str, prefix: str, region: str, logf: Path | None = None) -> None:
        self.root, self.app, self.prefix, self.region, self.logf = Path(root), app, prefix, region, logf
        self.stack = prefix

    # what deploys
    def template(self) -> Path:
        return self.root / "template.yaml"

    def parameters(self) -> list[dict]:
        return [{"ParameterKey": "Prefix", "ParameterValue": self.prefix}]

    def check(self) -> list[str]:
        return cfn_lint(self.template())

    def _client(self):
        import boto3  # noqa: PLC0415
        return boto3.client("cloudformation", region_name=self.region)

    def _exists(self, cfn) -> bool:
        try:
            st = cfn.describe_stacks(StackName=self.stack)["Stacks"][0]["StackStatus"]
        except Exception as exc:  # noqa: BLE001
            if "does not exist" in str(exc):
                return False
            raise
        return st != "DELETE_COMPLETE"

    def deploy(self) -> None:
        cfn = self._client()
        body = self.template().read_text(encoding="utf-8")
        args = dict(StackName=self.stack, TemplateBody=body, Parameters=self.parameters(), Capabilities=CAPS,
                    Tags=[{"Key": k, "Value": v} for k, v in tags(self.app, self.prefix, self.tool).items()])
        t0 = time.time()
        if self._exists(cfn):
            try:
                cfn.update_stack(**args)
            except Exception as exc:  # noqa: BLE001
                if "No updates are to be performed" in str(exc):
                    _log(self.logf, f"{self.stack}: no changes")
                    return
                raise
            waiter, verb = "stack_update_complete", "update"
        else:
            cfn.create_stack(OnFailure="DELETE", **args)
            waiter, verb = "stack_create_complete", "create"
        try:
            cfn.get_waiter(waiter).wait(StackName=self.stack, WaiterConfig={"Delay": 10, "MaxAttempts": 180})
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"stack {verb} failed: {self._failure(cfn)} ({exc})") from exc
        _log(self.logf, f"{self.stack}: {verb} complete in {round(time.time() - t0)} s")

    def _failure(self, cfn) -> str:
        try:
            ev = cfn.describe_stack_events(StackName=self.stack)["StackEvents"]
        except Exception:  # noqa: BLE001
            return "?"
        bad = [f"{e['LogicalResourceId']}: {e.get('ResourceStatusReason', '')}" for e in ev
               if e.get("ResourceStatus", "").endswith("FAILED")]
        return "; ".join(bad[:4]) or "?"

    def outputs(self) -> dict:
        st = self._client().describe_stacks(StackName=self.stack)["Stacks"][0]
        return {snake(o["OutputKey"]): o["OutputValue"] for o in st.get("Outputs", [])}

    def stack_resources(self) -> list[dict]:
        cfn = self._client()
        out: list[dict] = []
        for page in cfn.get_paginator("list_stack_resources").paginate(StackName=self.stack):
            out += page["StackResourceSummaries"]
        return out

    def _empty_buckets(self) -> None:
        import boto3  # noqa: PLC0415
        s3 = boto3.resource("s3", region_name=self.region)
        for r in self.stack_resources():
            if r["ResourceType"] == "AWS::S3::Bucket" and r.get("PhysicalResourceId"):
                try:
                    b = s3.Bucket(r["PhysicalResourceId"])
                    b.object_versions.delete()
                    b.objects.all().delete()
                except Exception as exc:  # noqa: BLE001
                    _log(self.logf, f"empty {r['PhysicalResourceId']}: {exc}")

    def destroy(self) -> None:
        cfn = self._client()
        if not self._exists(cfn):
            return
        self._empty_buckets()
        cfn.delete_stack(StackName=self.stack)
        try:
            cfn.get_waiter("stack_delete_complete").wait(StackName=self.stack,
                                                         WaiterConfig={"Delay": 10, "MaxAttempts": 180})
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"stack delete failed: {self._failure(cfn)} ({exc})") from exc

    def left(self) -> list[str]:
        """What the tool itself still manages after destroy (empty when clean)."""
        return [self.stack] if self._exists(self._client()) else []

    def state_view(self) -> dict:
        """The deployed resources in the shape sweep.py reads (a Terraform state)."""
        return {"resources": [r for r in (_cfn_to_tf(x, self.region) for x in self.stack_resources()) if r]}

    def cctl_env(self) -> dict:
        return {"CLOUDCTL_CFN_STACK": self.stack}


_CFN_TF = {
    "AWS::Lambda::Function": ("aws_lambda_function", "function_name"),
    "AWS::DynamoDB::Table": ("aws_dynamodb_table", "name"),
    "AWS::SQS::Queue": ("aws_sqs_queue", "name"),
    "AWS::SNS::Topic": ("aws_sns_topic", "name"),
    "AWS::S3::Bucket": ("aws_s3_bucket", "bucket"),
    "AWS::StepFunctions::StateMachine": ("aws_sfn_state_machine", "name"),
    "AWS::Events::Rule": ("aws_cloudwatch_event_rule", "name"),
    "AWS::SSM::Parameter": ("aws_ssm_parameter", "name"),
    "AWS::ECS::Service": ("aws_ecs_service", "name"),
    "AWS::ApiGatewayV2::Api": ("aws_apigatewayv2_api", "name"),
    "AWS::IAM::Role": ("aws_iam_role", "name"),
}


def _cfn_to_tf(r: dict, region: str) -> dict | None:
    t = _CFN_TF.get(r.get("ResourceType", ""))
    phys = r.get("PhysicalResourceId") or ""
    if not t or not phys:
        return None
    tf_type, attr = t
    a: dict = {"id": phys}
    name = phys
    if tf_type == "aws_sqs_queue" or phys.startswith("arn:"):
        name = re.split(r"[/:]", phys)[-1]
    if tf_type == "aws_cloudwatch_event_rule" and "|" in phys:
        name = phys.split("|", 1)[1]              # rules on a custom bus: "bus|rule"
    if tf_type == "aws_ecs_service":
        parts = phys.split(":", 5)[-1].split("/")  # service/<cluster>/<service>
        name = parts[-1]
        a["cluster"] = parts[1] if len(parts) == 3 else ""
    if tf_type == "aws_sfn_state_machine":
        a["arn"] = phys
    if tf_type == "aws_apigatewayv2_api":
        a["id"] = phys
        try:
            import boto3  # noqa: PLC0415
            name = boto3.client("apigatewayv2", region_name=region).get_api(ApiId=phys)["Name"]
        except Exception:  # noqa: BLE001
            return None
    a[attr] = name
    a.setdefault("name", name)
    return {"mode": "managed", "type": tf_type, "name": r["LogicalResourceId"], "instances": [{"attributes": a}]}


# ── CDK (Python) ──────────────────────────────────────────────────────────────

def cdk_python() -> str:
    return os.environ.get("CDK_PYTHON") or sys.executable


def cdk_synth(root: Path, logf: Path | None = None, prefix: str | None = None) -> Path:
    """Synthesize with the app's own command and return the stack template. No cdk CLI:
    CDK_OUTDIR is what `cdk synth` sets for the app, and the app reads its context from
    cdk.json (written here with the run's prefix)."""
    cj = root / "cdk.json"
    conf = json.loads(cj.read_text(encoding="utf-8"))
    if prefix:
        conf.setdefault("context", {})["prefix"] = prefix
        cj.write_text(json.dumps(conf, indent=2) + "\n", encoding="utf-8")
    out = root / "cdk.out"
    if out.exists():
        shutil.rmtree(out)
    argv = conf.get("app", "python app.py").split()
    if argv and argv[0] in ("python", "python3"):
        argv[0] = cdk_python()
    env = {**os.environ, "CDK_OUTDIR": str(out), "CDK_CONTEXT_JSON": json.dumps(conf.get("context", {})),
           "JSII_SILENCE_WARNING_UNTESTED_NODE_VERSION": "1"}
    _run(argv, root, env, logf, "cdk synth", timeout=600)
    tpls = sorted(out.glob("*.template.json"))
    if len(tpls) != 1:
        raise RuntimeError(f"cdk synth gave {len(tpls)} templates in {out}, expected 1")
    return tpls[0]


class CDK(CloudFormation):
    tool = "cdk"

    def __init__(self, root: Path, app: str, prefix: str, region: str, logf: Path | None = None) -> None:
        super().__init__(root, app, prefix, region, logf)
        self._tpl: Path | None = None

    def template(self) -> Path:
        # Synthesize every time: an edit to the Python must reach the stack.
        self._tpl = cdk_synth(self.root, self.logf, self.prefix)
        return self._tpl

    def parameters(self) -> list[dict]:
        return []

    def check(self) -> list[str]:
        try:
            tpl = self.template()
        except Exception as exc:  # noqa: BLE001
            return [f"cdk synth failed: {exc}"[:1200]]
        return cfn_lint(tpl)


# ── Pulumi (Python) ───────────────────────────────────────────────────────────

def pulumi_bin() -> str | None:
    return os.environ.get("PULUMI_BIN") or shutil.which("pulumi")


def pulumi_mock(root: Path, config: dict | None = None, python: str | None = None) -> dict:
    """Run the program under Pulumi's mocks in a fresh interpreter. Returns
    {"resources": [{type, name, inputs}], "outputs": {...}}; raises on a broken program."""
    cmd = [python or sys.executable, "-I", str(HERE / "pulumi_mock.py"), str(root)]
    cmd += [f"{k}={v}" for k, v in (config or {}).items()]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)  # nosec B603
    if r.returncode:
        raise RuntimeError((r.stderr or r.stdout).strip()[-1500:])
    return json.loads(r.stdout.strip().splitlines()[-1])


def pulumi_backend_url(state: Path, windows: bool | None = None) -> str:
    """The file:// backend URL for a local Pulumi state folder.

    Pulumi's local backend strips "file://" and runs filepath.Abs on what is left, then adds
    its own slash before a Windows drive letter. So the standard file:///C:/x form (what
    Path.as_uri() gives) turns into C:/C:/x on Windows. There it has to be file://C:/x.
    """
    windows = (os.name == "nt") if windows is None else windows
    if windows:
        path = str(Path(state).resolve()) if os.name == "nt" else str(state)
        return "file://" + path.replace("\\", "/")
    return Path(state).resolve().as_uri()


class Pulumi:
    tool = "pulumi"
    STACK = "eval"

    def __init__(self, root: Path, app: str, prefix: str, region: str, logf: Path | None = None) -> None:
        self.root, self.app, self.prefix, self.region, self.logf = Path(root), app, prefix, region, logf

    def check(self) -> list[str]:
        try:
            got = pulumi_mock(self.root, {"prefix": self.prefix})
        except Exception as exc:  # noqa: BLE001
            return [f"pulumi program failed under mocks: {exc}"[:1500]]
        return [] if got.get("resources") else ["pulumi program registered no resources"]

    def env(self) -> dict:
        state = self.root / ".pulumi-state"
        state.mkdir(exist_ok=True)
        return {**os.environ, "PULUMI_BACKEND_URL": pulumi_backend_url(state), "PULUMI_CONFIG_PASSPHRASE": "",
                "PULUMI_SKIP_UPDATE_CHECK": "1", "PULUMI_PYTHON_CMD": os.environ.get("PULUMI_PYTHON_CMD", sys.executable),
                "AWS_REGION": self.region}

    def _pulumi(self, *args: str, capture: bool = False, timeout: int = 3600) -> str:
        exe = pulumi_bin()
        if not exe:
            raise RuntimeError("pulumi not found: install the Pulumi CLI or set PULUMI_BIN")
        return _run([exe, *args, "--non-interactive"], self.root, self.env(), self.logf, f"pulumi {args[0]}",
                    capture=capture, timeout=timeout)

    def _ensure_stack(self) -> None:
        try:
            self._pulumi("stack", "select", self.STACK)
        except RuntimeError:
            self._pulumi("stack", "init", self.STACK)
        self._pulumi("config", "set", "prefix", self.prefix)
        self._pulumi("config", "set", "aws:region", self.region)
        for k, v in tags(self.app, self.prefix, self.tool).items():
            self._pulumi("config", "set", "--path", f"aws:defaultTags.tags.{k}", v)

    def deploy(self) -> None:
        self._ensure_stack()
        self._pulumi("up", "--yes", "--skip-preview", "--stack", self.STACK)

    def outputs(self) -> dict:
        return json.loads(self._pulumi("stack", "output", "--json", "--stack", self.STACK, capture=True) or "{}")

    def destroy(self) -> None:
        if not self._state_file():
            return
        self._pulumi("destroy", "--yes", "--skip-preview", "--stack", self.STACK)

    def _state_file(self) -> Path | None:
        hits = sorted((self.root / ".pulumi-state").glob(f".pulumi/stacks/**/{self.STACK}.json"))
        return hits[0] if hits else None

    def _state_resources(self) -> list[dict]:
        sf = self._state_file()
        if not sf:
            return []
        st = json.loads(sf.read_text(encoding="utf-8"))
        return ((st.get("checkpoint") or {}).get("latest") or {}).get("resources") or []

    def left(self) -> list[str]:
        return [r["urn"] for r in self._state_resources()
                if r.get("custom") and not r.get("type", "").startswith("pulumi:")]

    def state_view(self) -> dict:
        return {"resources": [r for r in (pulumi_to_tf(x) for x in self._state_resources()) if r]}

    def cctl_env(self) -> dict:
        return {}


def pulumi_to_tf(r: dict) -> dict | None:
    """aws:lambda/function:Function -> aws_lambda_function, outputs in snake_case."""
    m = re.match(r"^aws:([a-z0-9]+)/([A-Za-z0-9]+):[A-Za-z0-9]+$", r.get("type", ""))
    if not m or not r.get("custom"):
        return None
    tf_type = f"aws_{m.group(1)}_{snake(m.group(2))}"
    tf_type = {"aws_s3_bucket_v2": "aws_s3_bucket"}.get(tf_type, tf_type)
    a = {snake(k): v for k, v in (r.get("outputs") or {}).items()}
    if tf_type == "aws_lambda_function":
        a.setdefault("function_name", a.get("name"))
    return {"mode": "managed", "type": tf_type, "name": r["urn"].rsplit("::", 1)[-1], "instances": [{"attributes": a}]}


BACKENDS = {"cloudformation": CloudFormation, "cdk": CDK, "pulumi": Pulumi}


def preflight(tool: str) -> list[str]:
    """What this machine lacks to deploy with tool (empty when ready)."""
    miss = []
    if tool in ("cloudformation", "cdk"):
        try:
            import boto3  # noqa: F401,PLC0415
        except ImportError:
            miss.append("boto3")
    if tool == "cdk":
        r = subprocess.run([cdk_python(), "-c", "import aws_cdk"], capture_output=True)  # nosec B603
        if r.returncode:
            miss.append(f"aws-cdk-lib for {cdk_python()} (pip install aws-cdk-lib constructs)")
        if not shutil.which("node"):
            miss.append("Node.js (aws-cdk-lib runs on it)")
    if tool == "pulumi":
        if not pulumi_bin():
            miss.append("the Pulumi CLI (or set PULUMI_BIN)")
        py = os.environ.get("PULUMI_PYTHON_CMD", sys.executable)
        r = subprocess.run([py, "-c", "import pulumi, pulumi_aws"], capture_output=True)  # nosec B603
        if r.returncode:
            miss.append(f"pulumi and pulumi-aws for {py} (pip install pulumi pulumi-aws)")
    return miss

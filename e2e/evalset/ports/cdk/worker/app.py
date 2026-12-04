"""CDK entry point for the worker app. `cdk synth` (or `python app.py`) writes cdk.out/."""
import aws_cdk as cdk

from worker_stack import WorkerStack

app = cdk.App()
prefix = app.node.try_get_context("prefix") or "cctl-ev-worker"
# No assets, so the stack deploys without `cdk bootstrap`.
WorkerStack(app, "Worker", prefix=prefix, stack_name=prefix,
            synthesizer=cdk.BootstraplessSynthesizer())
app.synth()

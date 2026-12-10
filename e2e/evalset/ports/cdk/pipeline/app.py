"""CDK entry point for the pipeline app. `cdk synth` (or `python app.py`) writes cdk.out/."""
import aws_cdk as cdk

from pipeline_stack import PipelineStack

app = cdk.App()
prefix = app.node.try_get_context("prefix") or "cctl-ev-pipeline"
# No assets (Lambda code is inline), so the stack deploys without `cdk bootstrap`.
PipelineStack(app, "Pipeline", prefix=prefix, stack_name=prefix,
              synthesizer=cdk.BootstraplessSynthesizer())
app.synth()

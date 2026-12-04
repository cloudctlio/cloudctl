"""CDK entry point for the orders app. `cdk synth` (or `python app.py`) writes cdk.out/."""
import aws_cdk as cdk

from orders_stack import OrdersStack

app = cdk.App()
prefix = app.node.try_get_context("prefix") or "cctl-ev-orders"
# No assets (Lambda code is inline), so the stack deploys without `cdk bootstrap`.
OrdersStack(app, "Orders", prefix=prefix, stack_name=prefix,
            synthesizer=cdk.BootstraplessSynthesizer())
app.synth()

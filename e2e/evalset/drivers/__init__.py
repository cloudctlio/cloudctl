"""Per-app drivers: traffic, symptom checks and out-of-band (console-style) changes."""
from __future__ import annotations


def get_driver(app: str):
    if app == "orders":
        from .orders import OrdersDriver
        return OrdersDriver
    if app == "worker":
        from .worker import WorkerDriver
        return WorkerDriver
    if app == "pipeline":
        from .pipeline import PipelineDriver
        return PipelineDriver
    raise ValueError(f"no driver for app {app!r}")

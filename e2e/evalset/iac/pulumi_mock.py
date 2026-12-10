"""The Pulumi mock runner lives in cloudctl/debug/pulumi_check.py (cctl's fix check uses it
too). This shim keeps `python -I iac/pulumi_mock.py <dir> k=v ...` working for the evalset."""
import runpy
import sys
from pathlib import Path

_RUNNER = Path(__file__).resolve().parents[3] / "cloudctl" / "debug" / "pulumi_check.py"

if __name__ == "__main__":
    sys.argv[0] = str(_RUNNER)
    runpy.run_path(str(_RUNNER), run_name="__main__")

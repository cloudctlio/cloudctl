"""Run the solver on a live app: read AWS (read-only) and CloudWatch, then diagnose.

    python live_solve.py --prefix cctl-ev-o05-ab12 --region us-east-1 --out solver.json

No change history is given (there is no recorder yet), so this is the solver alone.
It does not read the symptom text or the IaC folder: the deployed code comes from the
functions themselves. Writes the report, the snapshot it read and the metrics it used.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from cloudctl.solver.diagnose import diagnose  # noqa: E402
from cloudctl.solver.live_snapshot import boto3_clients, metrics_from_cloudwatch, snapshot_from_aws  # noqa: E402


def solver_commit() -> str:
    try:
        return subprocess.run(["git", "-C", str(HERE), "rev-parse", "HEAD"], capture_output=True, text=True,
                              timeout=10).stdout.strip()
    except Exception:  # noqa: BLE001
        return "?"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", required=True)
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--out", required=True)
    ap.add_argument("--targets", default=str(HERE / "targets.json"))
    a = ap.parse_args(argv)

    t0 = time.perf_counter()
    out: dict = {"engine": "solver", "commit": solver_commit(), "prefix": a.prefix, "history": "none"}
    try:
        clients = boto3_clients(a.region)
        snap = snapshot_from_aws(clients, a.prefix, a.region)
        t1 = time.perf_counter()
        met = metrics_from_cloudwatch(clients, snap)
        t2 = time.perf_counter()
        rep = diagnose(snap, met, json.loads(Path(a.targets).read_text()))
        out.update(report=rep.to_json(), metrics=met, snapshot=snap.to_json(), notes=getattr(snap, "notes", []),
                   seconds={"read_aws": round(t1 - t0, 2), "read_metrics": round(t2 - t1, 2),
                            "solve": rep.seconds, "total": round(time.perf_counter() - t0, 2)})
        line = ("quiet: no failing check" if rep.healthy else
                f"failing {rep.failing}; answer {rep.answer}{' (tied)' if rep.ambiguous else ''}")
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"{type(exc).__name__}: {exc}"[:2000]
        line = f"error {out['error'][:300]}"
    Path(a.out).write_text(json.dumps(out, indent=1, default=str), encoding="utf-8")
    print(f"solver {round(time.perf_counter() - t0, 1)} s: {line}")
    return 0 if "error" not in out else 1


if __name__ == "__main__":
    raise SystemExit(main())

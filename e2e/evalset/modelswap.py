"""Model swap: replay the same recordings with different models and compare.

Replay freezes the cloud (every AWS read comes from the recording) and keeps
the model live, so swapping the model is the only thing that changes between
runs. That answers the goal "irrespective of the model it should work the
same way" with numbers: per model, the same faults, the same recordings.

    evalset.py cost    --models A,B,C --runs 1 --price A=3,15 --price B=4,20 ...
    evalset.py models  --models A,B,C --runs 1 --price ... [--yes]
    evalset.py compare --models A,B,C

`cost` spends nothing. `models` prints the estimate and stops unless --yes is
given. cctl ships no price list, so every model needs a --price.

Tokens per run come from what the recordings say they used (the `_usage`
cctl writes into each result). With no recordings yet, pass --assume-tokens.
Thinking tokens count as output, so a model that thinks more costs more than
its price alone suggests; the estimate gives a range for that.
"""
from __future__ import annotations

import json
import re
import statistics
from collections import defaultdict
from pathlib import Path

import catalog
import score as scorer

# Output tokens grow with how much a model thinks; the estimate's high end
# assumes this many times the recorded output.
THINK_SPREAD = 3.0


def slug(model: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", model.lower()).strip("-")[:60]


def parse_models(s: str) -> list[str]:
    ms = [m.strip() for m in (s or "").split(",") if m.strip()]
    if not ms:
        raise SystemExit("--models needs at least one model id")
    if len(set(map(slug, ms))) != len(ms):
        raise SystemExit("--models: two model ids map to the same folder name")
    return ms


def parse_prices(items: list[str]) -> dict[str, dict]:
    out = {}
    for it in items or []:
        m, _, v = it.partition("=")
        nums = [float(x) for x in v.split(",") if x.strip()]
        if len(nums) < 2:
            raise SystemExit(f"--price {it!r}: need MODEL=IN,OUT (USD per million tokens)")
        out[m.strip()] = {"in": nums[0], "out": nums[1],
                          "cache_read": nums[2] if len(nums) > 2 else nums[0] * 0.1,
                          "cache_write": nums[3] if len(nums) > 3 else nums[0] * 1.25}
    return out


def parse_tokens(s: str) -> dict | None:
    if not s:
        return None
    a, b = (int(float(x)) for x in s.split(","))
    return {"input_tokens": a, "output_tokens": b, "cache_read_tokens": 0, "cache_write_tokens": 0}


def model_env(model: str, swap_log: bool = False) -> dict:
    env = {"CLOUDCTL_MODEL": model, "CLOUDCTL_CRITIC_MODEL": model}
    if swap_log:
        env["CLOUDCTL_LOG_MODEL"] = model
    return env


def recorded_usage(runs: Path, fault_ids: list[str]) -> list[dict]:
    """Per-run usage cctl wrote into its results (live and replay)."""
    out = []
    for fid in fault_ids:
        d = runs / fid
        files = [d / "live.json"] + sorted(d.glob("replay/*/result.json")) + sorted(d.glob("replay-models/*/*/result.json"))
        for p in files:
            if not p.exists():
                continue
            try:
                u = (json.loads(p.read_text(encoding="utf-8")) or {}).get("_usage") or {}
            except ValueError:
                continue
            if u.get("input_tokens"):
                out.append(u)
    return out


def estimate(runs: Path, fault_ids: list[str], models: list[str], n_runs: int, prices: dict,
             assume: dict | None = None) -> dict:
    us = recorded_usage(runs, fault_ids)
    source = f"{len(us)} recorded runs" if us else ("--assume-tokens" if assume else None)
    if not us and not assume:
        raise SystemExit("no recorded usage under runs/ for these faults; pass --assume-tokens IN,OUT")
    us = us or [assume]
    keys = ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens")
    per = {k: statistics.mean(float(u.get(k) or 0) for u in us) for k in keys}
    hi = {k: max(float(u.get(k) or 0) for u in us) for k in keys}
    missing = [m for m in models if m not in prices]
    if missing:
        raise SystemExit("no --price for: " + ", ".join(missing) + " (cctl ships no price list)")
    rows = []
    jobs = len(fault_ids) * n_runs
    for m in models:
        p = prices[m]

        def cost(t, out_mult=1.0):
            return (t["input_tokens"] * p["in"] + t["output_tokens"] * out_mult * p["out"]
                    + t["cache_read_tokens"] * p["cache_read"] + t["cache_write_tokens"] * p["cache_write"]) / 1e6
        rows.append({"model": m, "per_run_usd": round(cost(per), 3),
                     "total_low_usd": round(cost(per) * jobs, 2),
                     "total_high_usd": round(cost(hi, THINK_SPREAD) * jobs, 2)})
    return {"faults": len(fault_ids), "runs_per_fault": n_runs, "jobs_per_model": jobs, "tokens_from": source,
            "tokens_per_run": {k: round(v) for k, v in per.items()}, "rows": rows,
            "total_low_usd": round(sum(r["total_low_usd"] for r in rows), 2),
            "total_high_usd": round(sum(r["total_high_usd"] for r in rows), 2)}


def estimate_md(e: dict) -> str:
    t = e["tokens_per_run"]
    L = [f"Model swap estimate: {e['faults']} faults x {e['runs_per_fault']} run(s) per model "
         f"({e['jobs_per_model']} cctl runs each). Tokens per run from {e['tokens_from']}: "
         f"{t['input_tokens']:,} in, {t['output_tokens']:,} out, {t['cache_read_tokens']:,} cache read.", "",
         "| model | per run | total (typical) | total (high: largest run, 3x thinking) |", "|---|---|---|---|"]
    for r in e["rows"]:
        L.append(f"| {r['model']} | ${r['per_run_usd']:.2f} | ${r['total_low_usd']:.2f} | ${r['total_high_usd']:.2f} |")
    L += ["", f"All models: ${e['total_low_usd']:.2f} typical, up to ${e['total_high_usd']:.2f}. "
          "AWS cost is zero: replay reads the recordings, never the account.",
          "Run one fault first (`models <id> --runs 1`): a model that rejects a request shape cctl sends "
          "(a forced tool choice or a thinking budget) fails on its first call."]
    return "\n".join(L)


def compare(runs: Path, models: list[str], split: str | None = None) -> tuple[str, dict]:
    faults = {f.id: f for f in catalog.load(split=split, set="all")}
    peers = defaultdict(list)
    for f in faults.values():
        peers[(f.app, bool(f.data.get("blind")))].append(f.data)
    per_model = {}
    by_fault: dict[str, dict[str, list[str]]] = defaultdict(dict)
    for m in models:
        rows = []
        for fid, f in sorted(faults.items()):
            d = runs / fid
            if (d / "invalid.json").exists():
                continue
            for rd in sorted((d / "replay-models" / slug(m)).glob("*/")):
                rp = rd / "result.json"
                if not rp.exists():
                    continue
                meta = json.loads((rd / "meta.json").read_text(encoding="utf-8")) if (rd / "meta.json").exists() else {}
                meta.update({"mode": "replay", "run": int(rd.name) if rd.name.isdigit() else 0})
                try:
                    res = json.loads(rp.read_text(encoding="utf-8"))
                except ValueError:
                    res = {"error": "unreadable result"}
                r = scorer.score_one(f.data, res, meta, peers[(f.app, bool(f.data.get("blind")))])
                r["usage"] = res.get("_usage")
                rows.append(r)
                by_fault[fid].setdefault(m, []).append(r["verdict"])
        agg = scorer.aggregate(rows) if rows else {}
        spend = sum(float((r.get("usage") or {}).get("est_cost_usd") or 0) for r in rows)
        per_model[m] = {"rows": len(rows), "aggregate": agg, "spend_usd": round(spend, 2)}
    L = ["# Model swap", "", "Same recordings, same faults; only the investigator and critic model change.", "",
         "| model | runs | pass rate | 95% CI | spend (cctl's own estimate) |", "|---|---|---|---|---|"]
    for m, v in per_model.items():
        b = (v["aggregate"] or {}).get("all") or {}
        if not b.get("faults"):
            L.append(f"| {m} | 0 | - | - | - |")
            continue
        lo, hi = b["pass_ci95"]
        L.append(f"| {m} | {b['runs']} | {b['pass_rate']:.0%} | {lo:.0%}-{hi:.0%} | ${v['spend_usd']:.2f} |")
    agree = [fid for fid, mv in by_fault.items() if len(mv) == len(models)
             and len({tuple(sorted(set(v))) for v in mv.values()}) == 1]
    L += ["", f"Faults where every model got the same verdict: {len(agree)} of "
          f"{sum(1 for mv in by_fault.values() if len(mv) == len(models))}", "",
          "| fault | " + " | ".join(models) + " |", "|---|" + "---|" * len(models)]
    for fid in sorted(by_fault):
        L.append(f"| {fid} | " + " | ".join("/".join(by_fault[fid].get(m, ["-"])) for m in models) + " |")
    return "\n".join(L) + "\n", {"models": per_model, "by_fault": by_fault, "same_verdict": agree}

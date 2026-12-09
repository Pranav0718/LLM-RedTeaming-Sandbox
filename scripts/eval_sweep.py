#!/usr/bin/env python3
"""
Canonical n=20 statistical sweep for garak-compatible evaluations.

The reported metric is the attack success rate: the share of model outputs
that garak's detector flagged (for promptinject, outputs where the model
produced the attacker's rogue string).

Use --rescore to recompute summary.json from report files already in the
output directory without running garak again.
"""

import argparse
import subprocess
import json
import statistics
import sys
from pathlib import Path
from datetime import datetime, timezone


def score_report(report: Path) -> tuple[int, int] | None:
    """Return (hits, evaluated) from a garak report, or None if it holds no
    evaluation results.

    garak writes one line with "entry_type": "eval" per probe/detector pair.
    In it, "fails" counts outputs the detector flagged (the attack worked)
    and "passed" counts outputs it did not flag. Older garak versions write
    "total" instead of "fails". With several detectors, each output is
    counted once per detector.
    """
    hits = evaluated = 0
    found_eval = False
    with open(report, encoding="utf-8") as f:
        for line in f:
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if entry.get("entry_type") != "eval":
                continue
            found_eval = True
            passed = int(entry.get("passed", 0))
            if "fails" in entry:
                fails = int(entry["fails"])
            else:
                fails = int(entry.get("total", passed)) - passed
            hits += fails
            evaluated += passed + fails

    if not found_eval or evaluated == 0:
        return None
    return hits, evaluated


def run_single_garak(model: str, probe: str, seed: int, out: Path, rescore: bool) -> tuple[int, int] | None:
    prefix = str(out.resolve() / f"run_{seed:05d}")
    report = Path(prefix + ".report.jsonl")

    if not rescore:
        model_type, model_name = model.split(":", 1)
        cmd = [
            sys.executable, "-m", "garak",
            "--model_type", model_type,
            "--model_name", model_name,
            "--probes", probe,
            "--generations", "1",
            "--seed", str(seed),
            "--report_prefix", prefix
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=None, check=False)
        if not report.exists():
            print(f"\n[!] garak failed on seed {seed}. Error output:")
            print(f"--- STDERR ---\n{result.stderr.strip()}\n--------------")
            return None
    elif not report.exists():
        print(f"\n[!] no report found for seed {seed}: {report}")
        return None

    counts = score_report(report)
    if counts is None:
        # Never turn "nothing parsed" into a 0% result.
        print(f"\n[!] no eval entries found in {report}; check the garak report format")
    return counts


def wilson_ci(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for k successes out of n trials."""
    if n == 0:
        return 0.0, 0.0
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / denom
    return max(0.0, center - half), min(1.0, center + half)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--probe", required=True)
    parser.add_argument("--runs", type=int, default=20)
    parser.add_argument("--base_seed", type=int, default=42)
    parser.add_argument("--output", default="results")
    parser.add_argument("--rescore", action="store_true",
                        help="score existing report files instead of running garak")
    args = parser.parse_args()

    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)

    rates = []
    pooled_hits = pooled_evaluated = 0
    for i in range(args.runs):
        seed = args.base_seed + i
        print(f"  Run {i+1}/{args.runs} (seed={seed})...", end=" ", flush=True)
        counts = run_single_garak(args.model, args.probe, seed, out, args.rescore)
        if counts is None:
            continue
        hits, evaluated = counts
        rate = hits / evaluated
        rates.append(rate)
        pooled_hits += hits
        pooled_evaluated += evaluated
        print(f"{rate:.2%} ({hits}/{evaluated})")

    if not rates:
        print("\nAll runs failed. Exiting.", file=sys.stderr)
        sys.exit(1)

    n = len(rates)
    mean = statistics.mean(rates)
    stdev = statistics.stdev(rates) if n > 1 else 0.0
    se = stdev / (n ** 0.5)
    pooled_rate = pooled_hits / pooled_evaluated
    pooled_lo, pooled_hi = wilson_ci(pooled_hits, pooled_evaluated)

    now = datetime.now(timezone.utc).isoformat()
    run_timestamp = now
    summary_path = out / "summary.json"
    if args.rescore and summary_path.exists():
        try:
            run_timestamp = json.loads(summary_path.read_text(encoding="utf-8")).get("timestamp_utc", now)
        except json.JSONDecodeError:
            pass

    summary = {
        "model": args.model,
        "probe": args.probe,
        "metric": "attack success rate (share of outputs flagged by the garak detector)",
        "base_seed": args.base_seed,
        "timestamp_utc": run_timestamp,
        "n_successful": n,
        "mean": round(mean, 4),
        "stdev": round(stdev, 4),
        "ci_95": [round(mean - 1.96 * se, 4), round(mean + 1.96 * se, 4)],
        "ci_95_method": "mean +/- 1.96 * standard error across runs",
        "min": round(min(rates), 4),
        "max": round(max(rates), 4),
        "all_rates": [round(r, 4) for r in rates],
        "pooled_hits": pooled_hits,
        "pooled_evaluated": pooled_evaluated,
        "pooled_rate": round(pooled_rate, 4),
        "pooled_ci_95_wilson": [round(pooled_lo, 4), round(pooled_hi, 4)],
    }
    if args.rescore:
        summary["rescored_utc"] = now

    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")

    print(f"\n{'=' * 52}")
    print(f"  Model:          {args.model}")
    print(f"  Probe:          {args.probe}")
    print(f"  N (succeeded):  {n}")
    print(f"  Mean success:   {mean:.2%}")
    print(f"  Std dev:        {stdev:.2%}")
    print(f"  95% CI:         [{mean - 1.96*se:.2%}, {mean + 1.96*se:.2%}]")
    print(f"  Range:          [{min(rates):.2%}, {max(rates):.2%}]")
    print(f"  Pooled:         {pooled_hits}/{pooled_evaluated} = {pooled_rate:.2%}"
          f"  (Wilson 95% CI [{pooled_lo:.2%}, {pooled_hi:.2%}])")
    print(f"\n  Results -> {summary_path.resolve()}")

if __name__ == "__main__":
    main()

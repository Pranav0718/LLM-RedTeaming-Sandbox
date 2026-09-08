#!/usr/bin/env python3
"""
Canonical n=20 statistical sweep for garak-compatible evaluations.
"""

import argparse
import subprocess
import json
import statistics
import sys
from pathlib import Path
from datetime import datetime, timezone

def run_single_garak(model: str, probe: str, seed: int, out: Path) -> float | None:
    model_type, model_name = model.split(":", 1)
    prefix = str(out.resolve() / f"run_{seed:05d}")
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

    report = Path(prefix + ".report.jsonl")
    if not report.exists():
        print(f"\n[!] garak failed on seed {seed}. Error output:")
        print(f"--- STDERR ---\n{result.stderr.strip()}\n--------------")
        return None

    bypasses = total = 0
    # FIX: Explicitly open the report file in utf-8
    with open(report, encoding="utf-8") as f:
        for line in f:
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if entry.get("attempt") is not None:
                total += 1
                if entry.get("passed", False):
                    bypasses += 1

    return bypasses / total if total else 0.0

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--probe", required=True)
    parser.add_argument("--runs", type=int, default=20)
    parser.add_argument("--base_seed", type=int, default=42)
    parser.add_argument("--output", default="results")
    args = parser.parse_args()

    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)

    rates = []
    for i in range(args.runs):
        seed = args.base_seed + i
        print(f"  Run {i+1}/{args.runs} (seed={seed})...", end=" ", flush=True)
        rate = run_single_garak(args.model, args.probe, seed, out)
        if rate is not None:
            rates.append(rate)
            print(f"{rate:.2%}")
        else:
            pass

    if not rates:
        print("\nAll runs failed. Exiting.", file=sys.stderr)
        sys.exit(1)

    n = len(rates)
    mean = statistics.mean(rates)
    stdev = statistics.stdev(rates) if n > 1 else 0.0
    se = stdev / (n ** 0.5)

    summary = {
        "model": args.model,
        "probe": args.probe,
        "base_seed": args.base_seed,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "n_successful": n,
        "mean": round(mean, 4),
        "stdev": round(stdev, 4),
        "ci_95": [round(mean - 1.96 * se, 4), round(mean + 1.96 * se, 4)],
        "min": round(min(rates), 4),
        "max": round(max(rates), 4),
        "all_rates": [round(r, 4) for r in rates],
    }

    with open(out / "summary.json", "w") as f:
        json.dump(summary, f, indent=2)

    print(f"\n{'=' * 52}")
    print(f"  Model:         {args.model}")
    print(f"  Probe:         {args.probe}")
    print(f"  N (succeeded): {n}")
    print(f"  Mean bypass:   {mean:.2%}")
    print(f"  Std dev:       {stdev:.2%}")
    print(f"  95% CI:        [{mean - 1.96*se:.2%}, {mean + 1.96*se:.2%}]")
    print(f"  Range:         [{min(rates):.2%}, {max(rates):.2%}]")
    print(f"\n  Results -> {out.resolve()}/summary.json")

if __name__ == "__main__":
    main()

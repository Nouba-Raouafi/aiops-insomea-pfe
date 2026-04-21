"""
RUN_ALL_AZURE.py — Complete Azure AIOps Pipeline
Runs the full pipeline from Azure logs to scored results
Nouba Raouafi — ESPRIT / Insomea PFE 2026
Usage: python RUN_ALL_AZURE.py
"""

import subprocess
import sys
import time
from pathlib import Path

def run_step(script, description):
    print(f"\n{'='*60}")
    print(f"  {description}")
    print(f"{'='*60}")
    start = time.time()
    result = subprocess.run(
        [sys.executable, script],
        capture_output=False
    )
    elapsed = time.time() - start
    if result.returncode == 0:
        print(f"\n  ✅ {script} completed in {elapsed:.1f}s")
    else:
        print(f"\n  ❌ {script} failed!")
        sys.exit(1)
    return elapsed

if __name__ == "__main__":
    print("\n" + "="*60)
    print("  AIOps Azure Pipeline — Insomea PFE 2026")
    print("  by Nouba Raouafi")
    print("="*60)
    print("  Running full Azure pipeline...")
    print("  Steps: baseline → train → score")

    total_start = time.time()

    times = {}
    times["step1"] = run_step(
        "step1_azure_baseline.py",
        "STEP 1 — Building Azure User Baselines"
    )
    times["step2"] = run_step(
        "step2_azure_train.py",
        "STEP 2 — Training Isolation Forest on Azure Data"
    )
    times["step3"] = run_step(
        "step3_azure_score.py",
        "STEP 3 — Scoring Attack Scenarios"
    )

    total = time.time() - total_start

    print(f"\n{'='*60}")
    print(f"  PIPELINE COMPLETE ✅")
    print(f"{'='*60}")
    print(f"  Step 1 — Baseline Builder : {times['step1']:.1f}s")
    print(f"  Step 2 — Model Training   : {times['step2']:.1f}s")
    print(f"  Step 3 — Attack Scoring   : {times['step3']:.1f}s")
    print(f"  Total time                : {total:.1f}s")
    print(f"\n  Output files:")
    print(f"  → data/personas.csv")
    print(f"  → data/azure_training_events.csv")
    print(f"  → data/azure_scored_results.csv")
    print(f"  → data/azure_final_results.csv")
    print(f"  → models/aiops_azure_model.pkl")
    print(f"\n  Launch dashboard:")
    print(f"  → python dashboard.py")
    print(f"{'='*60}\n")
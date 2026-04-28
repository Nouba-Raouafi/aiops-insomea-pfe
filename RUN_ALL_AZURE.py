"""
RUN_ALL_AZURE.py — AIOps Real Azure Data Pipeline
Nouba Raouafi — ESPRIT / Insomea PFE 2026

Step 1 : step1_azure_baseline.py  — loads real Azure AD JSON exports
Steps 2–6: shared with the synthetic pipeline (unchanged)
Dashboard : python dashboard.py   — same dashboard for both pipelines
"""

import subprocess
import sys
import time

STEPS = [
    ("step1_azure_baseline.py",       "Loading real Azure AD logs → baseline + live events..."),
    ("step2_build_personas.py",       "Building user persona baselines..."),
    ("step3_feature_engineering.py",  "Computing 15 deviation signals..."),
    ("step4_train_and_score.py",      "Training Isolation Forest & scoring..."),
    ("step5_visualise.py",            "Generating 4 charts..."),
    ("step6_root_cause_analysis.py",  "Running Root Cause Analysis engine..."),
]

print("=" * 62)
print("  AIOps Platform — Azure Real-Data Pipeline")
print("  Nouba Raouafi — ESPRIT / Insomea PFE 2026")
print("=" * 62)

for i, (script, label) in enumerate(STEPS, 1):
    print(f"\n[{i}/{len(STEPS)}] {label}")
    print("-" * 62)
    t0     = time.time()
    result = subprocess.run([sys.executable, script], capture_output=False)
    elapsed = time.time() - t0
    if result.returncode != 0:
        print(f"\n  Error in {script} — stopping pipeline.")
        sys.exit(1)
    print(f"  Done in {elapsed:.1f}s")

print("\n" + "=" * 62)
print("  AZURE PIPELINE COMPLETE — files produced:")
print("    data/baseline_30days.csv  — real Azure AD sign-in history")
print("    data/live_events.csv      — recent events + attack scenarios")
print("    data/personas.csv         — per-user behavioral baselines")
print("    data/features.csv         — 15 deviation signals per event")
print("    data/scored_results.csv   — anomaly scores (feeds dashboard)")
print("    data/alerts.csv           — events above alert threshold")
print("    data/rca_report.json      — root cause analysis (machine)")
print("    data/rca_report.txt       — root cause analysis (SOC)")
print("    models/aiops_agent.pkl    — trained Isolation Forest")
print("    charts/                   — 4 visualisation charts")
print("=" * 62)
print("\nNow run:  python dashboard.py")

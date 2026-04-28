"""
azure_run.py — AIOps Platform: Real Azure Pipeline
Uses azure_collect.py to pull real data from Azure Log Analytics,
then runs the same steps 2–6 as the synthetic pipeline.

Required before running:
  export AZURE_WORKSPACE_ID=<your-log-analytics-workspace-guid>
  export AZURE_TENANT_ID=<tenant>      # or: az login
  export AZURE_CLIENT_ID=<app-id>
  export AZURE_CLIENT_SECRET=<secret>
"""

import subprocess
import sys
import time

STEPS = [
    ("azure_collect.py",              "Collecting real data from Azure Log Analytics..."),
    ("step2_build_personas.py",       "Building user persona baselines..."),
    ("step3_feature_engineering.py",  "Computing 15 deviation signals..."),
    ("step4_train_and_score.py",      "Training Isolation Forest & scoring..."),
    ("step5_visualise.py",            "Generating 4 charts..."),
    ("step6_root_cause_analysis.py",  "Running Root Cause Analysis engine..."),
]

print("=" * 62)
print("  AIOps Platform — Azure Real-Data Pipeline")
print("  Nouba — ESPRIT / Insomea PFE 2026")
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
print("    data/live_events.csv      — last 24h events to score")
print("    data/personas.csv         — per-user behavioral baselines")
print("    data/features.csv         — 15 deviation signals")
print("    data/scored_results.csv   — anomaly scores")
print("    data/alerts.csv           — events above score threshold")
print("    data/rca_report.json      — root cause analysis (machine)")
print("    data/rca_report.txt       — root cause analysis (SOC)")
print("    models/aiops_agent.pkl    — trained Isolation Forest")
print("    charts/1_anomaly_scores.png")
print("    charts/2_signal_heatmap.png")
print("    charts/3_ip_reputation.png")
print("    charts/4_domain_signals.png")
print("=" * 62)
print("\nNow run:  python dashboard.py")

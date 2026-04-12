"""
RUN_ALL.py — AIOps Platform v2 (UPGRADED)
15 signals: 8 original + 4 IP + 3 domain
Nouba — ESPRIT / Insomea PFE 2026
"""

import subprocess, sys, time

STEPS = [
    ("step1_generate_data.py",        "Generating synthetic telemetry data (IP + domain)..."),
    ("step2_build_personas.py",       "Building user persona baselines (IP + workstation + groups)..."),
    ("step3_feature_engineering.py",  "Computing 15 deviation signals..."),
    ("step4_train_and_score.py",      "Training Isolation Forest & scoring..."),
    ("step5_visualise.py",            "Generating 4 charts..."),
    ("step6_root_cause_analysis.py",  "Running Root Cause Analysis engine (v2)..."),
]

print("=" * 62)
print("  AIOps Platform v2 — Full Local Pipeline")
print("  Nouba — ESPRIT / Insomea PFE 2026")
print("  15 signals: 8 original + 4 IP + 3 domain")
print("=" * 62)

for i, (script, label) in enumerate(STEPS, 1):
    print(f"\n[{i}/{len(STEPS)}] {label}")
    print("-" * 62)
    t0 = time.time()
    result = subprocess.run([sys.executable, script], capture_output=True)
    elapsed = time.time() - t0
    if result.stdout:
        print(result.stdout.decode(errors="replace").rstrip())
    if result.returncode != 0:
        if result.stderr:
            print(result.stderr.decode(errors="replace").rstrip())
        print(f"\n❌ Error in {script} — stopping pipeline.")
        sys.exit(1)
    print(f"  Done in {elapsed:.1f}s")

print("\n" + "=" * 62)
print("  PIPELINE COMPLETE — files produced:")
print("    data/baseline_60days.csv  — 60-day normal behaviour")
print("    data/personas.csv         — user profiles with IP + domain")
print("    data/features.csv         — 15 signals per event")
print("    data/scored_results.csv   — anomaly scores")
print("    data/alerts.csv           — actionable alerts only")
print("    data/rca_report.json      — root cause analysis (machine)")
print("    data/rca_report.txt       — root cause analysis (SOC)")
print("    models/aiops_agent.pkl    — trained Isolation Forest")
print("    charts/1_anomaly_scores.png")
print("    charts/2_signal_heatmap.png")
print("    charts/3_ip_reputation.png   <- NEW")
print("    charts/4_domain_signals.png  <- NEW")
print("=" * 62)
print("\nNow run:  py dashboard.py")

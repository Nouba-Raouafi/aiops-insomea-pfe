"""
Step 4 — Train Isolation Forest & Score (UPGRADED v2)
Now trains on 15 signals including IP and domain features
Nouba — ESPRIT / Insomea PFE 2026
"""

import sys, pandas as pd
import numpy as np
import os, joblib
from pathlib import Path
from sklearn.ensemble import IsolationForest
sys.stdout.reconfigure(encoding='utf-8')

BASE_DIR   = Path(__file__).parent
DATA_DIR   = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
DATA_DIR.mkdir(exist_ok=True)
MODELS_DIR.mkdir(exist_ok=True)

FEATURE_COLS = [
    # Original 8
    "hour_zscore", "new_country", "auth_downgrade", "weekend_anomaly",
    "login_volume_ratio", "lateral_movement", "failed_login_ratio", "new_device",
    # IP signals (4 new)
    "unknown_ip", "ip_reputation", "ip_blacklisted", "simultaneous_ip",
    # Domain signals (3 new)
    "privilege_change", "new_domain_group", "malicious_process",
]

def build_training_features(baseline_df, personas_df):
    """Build feature matrix from 30-day baseline for training."""
    from step3_feature_engineering import compute_features
    return compute_features(baseline_df, personas_df)

def score_to_severity(score):
    if score >= 0.8:  return "CRITICAL"
    if score >= 0.6:  return "HIGH"
    if score >= 0.4:  return "MEDIUM"
    return "LOW"

if __name__ == "__main__":
    print("Loading data...")
    baseline = pd.read_csv(DATA_DIR / "baseline_30days.csv")
    personas = pd.read_csv(DATA_DIR / "personas.csv")
    features = pd.read_csv(DATA_DIR / "features.csv")

    print("Building training matrix from 30-day baseline...")
    from step3_feature_engineering import compute_features
    train_feats = compute_features(baseline, personas)
    X_train = train_feats[FEATURE_COLS].fillna(0).values
    print(f"  Training set: {len(X_train)} events, {len(FEATURE_COLS)} signals")

    print("\nTraining global Isolation Forest agent...")
    model = IsolationForest(
        n_estimators=200,
        contamination=0.03,
        max_samples="auto",
        random_state=42
    )
    model.fit(X_train)
    # Compute normalization range from training scores for stable single-event scoring
    train_raw   = model.score_samples(X_train)
    score_min   = float(train_raw.min())
    score_max   = float(train_raw.max())
    joblib.dump({"model": model, "score_min": score_min, "score_max": score_max}, MODELS_DIR / "aiops_agent.pkl")
    print(f"  Model trained · 200 trees · 15 signals · saved → models/aiops_agent.pkl")

    print("\nScoring live events...")
    X_live = features[FEATURE_COLS].fillna(0).values
    raw_scores = model.score_samples(X_live)
    # Normalize using training-set range so single-event scores stay comparable
    norm_scores = np.clip(1 - (raw_scores - score_min) / (score_max - score_min + 1e-9), 0, 1)

    results = features.copy()
    results["anomaly_score"] = np.round(norm_scores, 3)
    results["severity"]      = results["anomaly_score"].apply(score_to_severity)

    # Ground truth
    gt_map = {
        "A_late_login":      ("normal",       False),
        "B_critical_attack": ("TRUE ANOMALY", True),
        "C_new_country":     ("normal",       False),
        "D_lateral_movement":("TRUE ANOMALY", True),
        "E_vm_spike":        ("TRUE ANOMALY", True),
    }
    results["ground_truth"] = results["scenario"].map(lambda s: gt_map.get(s, ("unknown", False))[0])
    results["is_anomaly"]   = results["scenario"].map(lambda s: gt_map.get(s, ("unknown", False))[1])

    # Save
    results.to_csv(DATA_DIR / "scored_results.csv", index=False)
    alerts = results[results["anomaly_score"] >= 0.4]
    alerts.to_csv(DATA_DIR / "alerts.csv", index=False)

    # Print results
    print("\n" + "═"*75)
    print("  AIOPS PLATFORM v2 — SCORING RESULTS (15 signals)")
    print("═"*75)
    print(f"{'Scenario':<22} {'Score':>6} {'Severity':<10} {'IP':<18} {'Ground truth'}")
    print("-"*75)
    for _, r in results.iterrows():
        detected = " ✓ DETECTED" if r["is_anomaly"] and r["anomaly_score"] >= 0.4 else ""
        print(f"{r['scenario']:<22} {r['anomaly_score']:>6.3f} {r['severity']:<10} "
              f"{r['ip_address']:<18} {r['ground_truth']}{detected}")

    print(f"\n── Alert Summary ────────────────────────────────────")
    for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        n = len(results[results["severity"]==sev])
        print(f"  {sev:<10}: {n} event(s)")

    tp = len(results[results["is_anomaly"] & (results["anomaly_score"] >= 0.4)])
    fn = len(results[results["is_anomaly"] & (results["anomaly_score"] < 0.4)])
    fp = len(results[~results["is_anomaly"] & (results["anomaly_score"] >= 0.4)])
    print(f"\n── Model Performance ────────────────────────────────")
    print(f"  True positives  (attacks caught) : {tp}")
    print(f"  False negatives (attacks missed) : {fn}")
    print(f"  False positives (false alarms)   : {fp}")
    print(f"\nResults saved → data/scored_results.csv")
    print("Step 4 complete.")

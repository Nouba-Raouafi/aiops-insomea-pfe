"""
Step 2 — Azure Isolation Forest Training
Nouba Raouafi — ESPRIT / Insomea PFE 2026
"""

import pandas as pd
import numpy as np
import joblib
from pathlib import Path
from sklearn.ensemble import IsolationForest

DATA_DIR   = Path("./data")
MODELS_DIR = Path("./models")
MODELS_DIR.mkdir(exist_ok=True)

FEATURE_COLS = [
    "hour_zscore", "new_country", "auth_downgrade", "weekend_anomaly",
    "login_volume_ratio", "lateral_movement", "failed_login_ratio",
    "new_device", "unknown_ip", "ip_reputation", "ip_blacklisted",
    "simultaneous_ip", "privilege_change", "new_domain_group", "malicious_process"
]

def load_training_data():
    # Use the ORIGINAL azure training events with real values
    path = DATA_DIR / "azure_training_events.csv"
    if not path.exists():
        print("  [ERROR] Run step1_azure_baseline.py first!")
        exit()
    df = pd.read_csv(path)
    print(f"  Total events : {len(df)}")
    print(f"  Unique users : {df['user'].nunique()}")
    return df

def train_model(df):
    X = df[FEATURE_COLS].fillna(0).values

    # Check variance
    variances = X.var(axis=0)
    print(f"\n  Feature variances (top 5):")
    for i, col in enumerate(FEATURE_COLS):
        if variances[i] > 0:
            print(f"    {col:<25} var={variances[i]:.4f}")

    model = IsolationForest(
        n_estimators=200,
        contamination=0.1,
        max_samples=min(256, len(X)),
        random_state=42
    )
    model.fit(X)

    # Get raw scores
    raw_scores = model.score_samples(X)
    print(f"\n  Raw score range: min={raw_scores.min():.4f}  max={raw_scores.max():.4f}")

    # Normalize using ACTUAL min/max of this model
    score_min = raw_scores.min()
    score_max = raw_scores.max()

    if score_max == score_min:
        print("  [WARN] All scores identical — data has no variance!")
        normalized = np.zeros(len(raw_scores))
    else:
        normalized = (raw_scores - score_min) / (score_max - score_min)
        normalized = 1 - normalized  # invert: higher = more anomalous

    normalized = np.clip(normalized, 0, 1)

    df = df.copy()
    df["anomaly_score"] = normalized.round(3)
    df["severity"] = df["anomaly_score"].apply(
        lambda s: "CRITICAL" if s >= 0.85 else
                  "HIGH"     if s >= 0.65 else
                  "MEDIUM"   if s >= 0.45 else "LOW"
    )

    # Save model with normalization params
    model_data = {
        "model": model,
        "score_min": score_min,
        "score_max": score_max,
        "feature_cols": FEATURE_COLS
    }
    joblib.dump(model_data, MODELS_DIR / "aiops_azure_model.pkl")
    print(f"\n  ✅ Model saved → models/aiops_azure_model.pkl")

    print(f"\n  Score distribution:")
    print(f"  CRITICAL (>=0.85) : {len(df[df.severity=='CRITICAL']):>4}")
    print(f"  HIGH     (>=0.65) : {len(df[df.severity=='HIGH']):>4}")
    print(f"  MEDIUM   (>=0.45) : {len(df[df.severity=='MEDIUM']):>4}")
    print(f"  LOW      (<0.45)  : {len(df[df.severity=='LOW']):>4}")

    print(f"\n  Top 5 anomalous users:")
    top = df.groupby("user")["anomaly_score"].max().sort_values(ascending=False).head(5)
    for user, score in top.items():
        sev = "CRITICAL" if score>=0.85 else "HIGH" if score>=0.65 else "MEDIUM" if score>=0.45 else "LOW"
        print(f"    {score:.3f} {sev:<10} {user}")

    df.to_csv(DATA_DIR / "azure_scored_results.csv", index=False)
    print(f"\n  ✅ Saved → data/azure_scored_results.csv")
    return df

if __name__ == "__main__":
    print("=" * 60)
    print("  AIOps Azure Model Training — Insomea PFE 2026")
    print("=" * 60)

    # Step 1 — restore real values in step1
    print("\n[1] Loading training data with real values...")
    df = load_training_data()

    print("\n[2] Training Isolation Forest...")
    df_scored = train_model(df)

    print("\n✅ Done! Run step3_azure_score.py next!")
    print("=" * 60)
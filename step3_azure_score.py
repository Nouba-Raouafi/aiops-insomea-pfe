"""
Step 3 — Azure Attack Scoring
Injects real attack scenarios and scores with Azure-trained model
Nouba Raouafi — ESPRIT / Insomea PFE 2026
"""

import pandas as pd
import numpy as np
import joblib
from pathlib import Path

# ─── CONFIGURATION ────────────────────────────────────────────────
DATA_DIR   = Path("./data")
MODELS_DIR = Path("./models")

FEATURE_COLS = [
    "hour_zscore", "new_country", "auth_downgrade", "weekend_anomaly",
    "login_volume_ratio", "lateral_movement", "failed_login_ratio",
    "new_device", "unknown_ip", "ip_reputation", "ip_blacklisted",
    "simultaneous_ip", "privilege_change", "new_domain_group", "malicious_process"
]

# ─── LOAD MODEL ───────────────────────────────────────────────────
def load_model():
    path = MODELS_DIR / "aiops_azure_model.pkl"
    if not path.exists():
        print("  [ERROR] Run step2_azure_train.py first!")
        exit()
    data = joblib.load(path)
    print(f"  ✅ Model loaded")
    print(f"  Score range: min={data['score_min']:.4f}  max={data['score_max']:.4f}")
    return data

# ─── SCORE FUNCTION ───────────────────────────────────────────────
def score_events(model_data, df):
    model     = model_data["model"]
    score_min = model_data["score_min"]
    score_max = model_data["score_max"]

    X = df[FEATURE_COLS].fillna(0).values
    raw_scores = model.score_samples(X)

    if score_max == score_min:
        # Fallback — use feature sum for scoring
        feature_sum = X.sum(axis=1)
        normalized = np.clip(feature_sum / 15.0, 0, 1)
    else:
        normalized = (raw_scores - score_min) / (score_max - score_min)
        normalized = 1 - normalized

    normalized = np.clip(normalized, 0, 1)
    df = df.copy()
    df["anomaly_score"] = normalized.round(3)
    df["severity"] = df["anomaly_score"].apply(
        lambda s: "CRITICAL" if s >= 0.85 else
                  "HIGH"     if s >= 0.65 else
                  "MEDIUM"   if s >= 0.45 else "LOW"
    )
    return df

# ─── ATTACK SCENARIOS ─────────────────────────────────────────────
def create_attack_scenarios():
    """Create realistic attack events based on real Insomea users."""
    attacks = [
        # Scenario 1 — Brute Force
        {
            "user":               "nouba.raouafi@intern-insomea.com",
            "scenario":           "Brute Force Attack",
            "hour_zscore":        5.0,    # login at 3AM vs normal 9AM
            "new_country":        0,
            "auth_downgrade":     1,      # NTLM instead of Kerberos
            "weekend_anomaly":    0,
            "login_volume_ratio": 2.0,
            "lateral_movement":   1.5,
            "failed_login_ratio": 280.0,  # 280x above baseline!
            "new_device":         1,
            "unknown_ip":         1,
            "ip_reputation":      0.0,
            "ip_blacklisted":     0,
            "simultaneous_ip":    1,
            "privilege_change":   0,
            "new_domain_group":   0,
            "malicious_process":  0,
            "ip_address":         "185.234.72.19",
            "country":            "RU",
        },
        # Scenario 2 — Lateral Movement
        {
            "user":               "ali.debbich@intern-insomea.com",
            "scenario":           "Lateral Movement",
            "hour_zscore":        4.2,
            "new_country":        0,
            "auth_downgrade":     1,
            "weekend_anomaly":    1,
            "login_volume_ratio": 15.0,
            "lateral_movement":   19.6,   # 19.6x spread!
            "failed_login_ratio": 5.0,
            "new_device":         1,
            "unknown_ip":         1,
            "ip_reputation":      0.3,
            "ip_blacklisted":     0,
            "simultaneous_ip":    1,
            "privilege_change":   1,
            "new_domain_group":   1,
            "malicious_process":  0,
            "ip_address":         "10.0.1.45",
            "country":            "TN",
        },
        # Scenario 3 — Mimikatz / Credential Dump
        {
            "user":               "amine.gongi@insomea.com",
            "scenario":           "Credential Dumping (Mimikatz-like)",
            "hour_zscore":        3.5,
            "new_country":        1,
            "auth_downgrade":     1,
            "weekend_anomaly":    0,
            "login_volume_ratio": 8.0,
            "lateral_movement":   12.0,
            "failed_login_ratio": 15.0,
            "new_device":         1,
            "unknown_ip":         1,
            "ip_reputation":      0.95,
            "ip_blacklisted":     1,      # known C2 server!
            "simultaneous_ip":    1,
            "privilege_change":   1,
            "new_domain_group":   1,
            "malicious_process":  1,      # mimikatz detected!
            "ip_address":         "91.108.56.22",
            "country":            "CN",
        },
        # Scenario 4 — VM Deployment Spike
        {
            "user":               "abdelwaheb.gharbi@intern-insomea.com",
            "scenario":           "VM Deployment Spike",
            "hour_zscore":        6.0,
            "new_country":        0,
            "auth_downgrade":     0,
            "weekend_anomaly":    1,
            "login_volume_ratio": 20.0,   # 20x resources!
            "lateral_movement":   18.0,
            "failed_login_ratio": 2.0,
            "new_device":         1,
            "unknown_ip":         0,
            "ip_reputation":      0.45,
            "ip_blacklisted":     0,
            "simultaneous_ip":    0,
            "privilege_change":   0,
            "new_domain_group":   0,
            "malicious_process":  1,
            "ip_address":         "104.218.63.72",
            "country":            "TN",
        },
        # Normal event — for comparison
        {
            "user":               "nouba.raouafi@intern-insomea.com",
            "scenario":           "Normal Login",
            "hour_zscore":        0.2,
            "new_country":        0,
            "auth_downgrade":     0,
            "weekend_anomaly":    0,
            "login_volume_ratio": 1.0,
            "lateral_movement":   1.0,
            "failed_login_ratio": 0.0,
            "new_device":         0,
            "unknown_ip":         0,
            "ip_reputation":      0.0,
            "ip_blacklisted":     0,
            "simultaneous_ip":    0,
            "privilege_change":   0,
            "new_domain_group":   0,
            "malicious_process":  0,
            "ip_address":         "41.227.38.163",
            "country":            "TN",
        },
    ]
    return pd.DataFrame(attacks)

# ─── DISPLAY RESULTS ──────────────────────────────────────────────
def display_results(df):
    print(f"\n  {'User':<45} {'Scenario':<35} {'Score':<8} {'Severity'}")
    print(f"  {'-'*45} {'-'*35} {'-'*8} {'-'*10}")
    for _, row in df.iterrows():
        user     = str(row["user"])[:44]
        scenario = str(row["scenario"])[:34]
        score    = row["anomaly_score"]
        sev      = row["severity"]
        emoji    = "🔴" if sev=="CRITICAL" else "🟠" if sev=="HIGH" else "🟡" if sev=="MEDIUM" else "🟢"
        print(f"  {user:<45} {scenario:<35} {score:<8.3f} {emoji} {sev}")

# ─── MAIN ──────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 60)
    print("  AIOps Azure Attack Scoring — Insomea PFE 2026")
    print("=" * 60)

    print("\n[1] Loading Azure model...")
    model_data = load_model()

    print("\n[2] Loading normal baseline events...")
    baseline_df = pd.read_csv(DATA_DIR / "azure_training_events.csv")
    baseline_df["scenario"] = "Normal Baseline"
    baseline_df["ip_address"] = "internal"
    baseline_df["country"] = "TN"

    print("\n[3] Creating attack scenarios...")
    attack_df = create_attack_scenarios()
    print(f"  {len(attack_df)} attack scenarios created")

    print("\n[4] Scoring all events...")
    baseline_scored = score_events(model_data, baseline_df)
    attack_scored   = score_events(model_data, attack_df)

    print("\n[5] Attack scenario results:")
    print("  " + "="*130)
    display_results(attack_scored)
    print("  " + "="*130)

    print(f"\n[6] Summary:")
    print(f"  Normal baseline events:")
    for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        count = len(baseline_scored[baseline_scored.severity==sev])
        print(f"    {sev:<10} : {count:>4} events")

    print(f"\n  Attack scenarios:")
    for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        count = len(attack_scored[attack_scored.severity==sev])
        print(f"    {sev:<10} : {count:>4} events")

    # Save combined results
    combined = pd.concat([baseline_scored, attack_scored], ignore_index=True)
    combined.to_csv(DATA_DIR / "azure_final_results.csv", index=False)
    print(f"\n  ✅ Final results → data/azure_final_results.csv")

    print("\n✅ Scoring complete! Run RUN_ALL_AZURE.py next!")
    print("=" * 60)
import json
import pandas as pd
import numpy as np
from pathlib import Path
import joblib
from datetime import datetime

# ─── CONFIGURATION ────────────────────────────────────────────────
AZURE_LOGS_DIR = Path("./azure_logs")
OUTPUT_DIR     = Path("./data")
OUTPUT_DIR.mkdir(exist_ok=True)

# ─── CHARGE LES LOGS AZURE ────────────────────────────────────────
def load_azure_logs():
    """Charge tous les fichiers JSON Azure logs."""
    all_events = []
    for file in AZURE_LOGS_DIR.glob("*.json"):
        print(f"  Loading: {file.name}")
        with open(file, encoding="utf-8") as f:
            try:
                data = json.load(f)
                if isinstance(data, list):
                    all_events.extend(data)
                elif isinstance(data, dict) and "value" in data:
                    all_events.extend(data["value"])
            except Exception as e:
                print(f"  [WARN] {file.name}: {e}")
    print(f"\n  Total events loaded: {len(all_events)}")
    return all_events

# ─── MAPPING AZURE → 15 FEATURES ──────────────────────────────────
def extract_features(events):
    """Mappe les champs Azure vers tes 15 features Isolation Forest."""
    records = []

    # Groupe par utilisateur
    from collections import defaultdict
    user_events = defaultdict(list)
    for ev in events:
        user = ev.get("userPrincipalName") or ev.get("userId", "unknown")
        user_events[user].append(ev)

    for user, evs in user_events.items():
        if user == "unknown":
            continue

        # Calcule les features par user
        hours = []
        failed = 0
        success = 0
        ips = set()
        countries = set()
        apps = set()
        auth_methods = set()

        for ev in evs:
            # Heure de connexion
            ts = ev.get("createdDateTime", "")
            if ts:
                try:
                    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                    hours.append(dt.hour)
                except:
                    pass

            # Status
            status = ev.get("status", {})
            if status.get("errorCode", 0) == 0:
                success += 1
            else:
                failed += 1

            # IP
            ip = ev.get("ipAddress", "")
            if ip:
                ips.add(ip)

            # Pays
            loc = ev.get("location", {})
            country = loc.get("countryOrRegion", "")
            if country:
                countries.add(country)

            # Application
            app = ev.get("appDisplayName", "")
            if app:
                apps.add(app)

            # Auth method
            auth = ev.get("authenticationProtocol", "") or ev.get("clientAppUsed", "")
            if auth:
                auth_methods.add(auth)

        if not hours:
            continue

        # ── Calcule les 15 features ──────────────────────────────
        avg_hour = np.mean(hours)
        hour_std = np.std(hours) if len(hours) > 1 else 1
        current_hour = hours[-1] if hours else 9
        hour_zscore = abs(current_hour - avg_hour) / max(hour_std, 1)

        # Baseline estimates
        avg_resources = max(len(apps), 1)
        avg_failed = max(failed * 0.1, 0.1)

        features = {
            "user":               user,
            "total_events":       len(evs),
            "hour_zscore":        round(min(hour_zscore, 15.0), 3),
            "new_country":        1 if len(countries) > 1 else 0,
            "auth_downgrade":     1 if "Legacy" in str(auth_methods) or "Basic" in str(auth_methods) else 0,
            "weekend_anomaly":    0,
            "login_volume_ratio": round(len(evs) / max(avg_resources, 1), 3),
            "lateral_movement":   round(len(apps) / max(avg_resources, 1), 3),
            "failed_login_ratio": round(failed / max(avg_failed, 0.1), 3),
            "new_device":         1 if len(ips) > 2 else 0,
            "unknown_ip":         1 if len(ips) > 1 else 0,
            "ip_reputation":      0.0,
            "ip_blacklisted":     0,
            "simultaneous_ip":    1 if len(ips) > 1 else 0,
            "privilege_change":   0,
            "new_domain_group":   0,
            "malicious_process":  0,
            "country":            ", ".join(list(countries)[:3]),
            "ip_address":         list(ips)[0] if ips else "—",
            "apps_accessed":      len(apps),
            "failed_logins":      failed,
            "success_logins":     success,
        }
        records.append(features)

    return pd.DataFrame(records)

# ─── SCORE AVEC ISOLATION FOREST ──────────────────────────────────
FEATURE_COLS = [
    "hour_zscore", "new_country", "auth_downgrade", "weekend_anomaly",
    "login_volume_ratio", "lateral_movement", "failed_login_ratio",
    "new_device", "unknown_ip", "ip_reputation", "ip_blacklisted",
    "simultaneous_ip", "privilege_change", "new_domain_group", "malicious_process"
]

def score_events(df):
    """Score avec ton Isolation Forest existant."""
    try:
        model = joblib.load("models/aiops_agent.pkl")
        X = df[FEATURE_COLS].fillna(0).values
        raw_scores = model.score_samples(X)
        normalized = 1 - (raw_scores - (-0.5)) / (0 - (-0.5))
        normalized = np.clip(normalized, 0, 1)
        df["anomaly_score"] = normalized.round(3)
        df["severity"] = df["anomaly_score"].apply(
            lambda s: "CRITICAL" if s >= 0.85 else "HIGH" if s >= 0.65 else "MEDIUM" if s >= 0.45 else "LOW"
        )
    except Exception as e:
        print(f"  [WARN] Model error: {e}")
        df["anomaly_score"] = 0.0
        df["severity"] = "LOW"
    return df

# ─── MAIN ──────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 60)
    print("  AIOps Azure Log Parser — Insomea PFE 2026")
    print("=" * 60)

    print("\n[1] Loading Azure logs...")
    events = load_azure_logs()

    print("\n[2] Extracting 15 features...")
    df = extract_features(events)
    print(f"  Users found: {len(df)}")

    print("\n[3] Scoring with Isolation Forest...")
    df = score_events(df)

    print("\n[4] Results:")
    print(f"  CRITICAL : {len(df[df.severity=='CRITICAL'])}")
    print(f"  HIGH     : {len(df[df.severity=='HIGH'])}")
    print(f"  MEDIUM   : {len(df[df.severity=='MEDIUM'])}")
    print(f"  LOW      : {len(df[df.severity=='LOW'])}")

    print("\n[5] Top anomalies:")
    top = df.nlargest(5, "anomaly_score")[["user","anomaly_score","severity","failed_logins","apps_accessed","country"]]
    print(top.to_string(index=False))

    # Sauvegarde
    df.to_csv("data/azure_scored_results.csv", index=False)
    print(f"\n✅ Saved → data/azure_scored_results.csv")
    print("=" * 60)
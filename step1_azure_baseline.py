"""
Step 1 — Azure Real-Data Baseline Builder (v2)
Loads Azure AD sign-in JSON exports and produces:
  • data/baseline_30days.csv  — historical events for persona building (steps 2–4)
  • data/live_events.csv      — recent events + attack scenarios to score

Output schema is IDENTICAL to step1_generate_data.py so steps 2–6 and
dashboard.py work unchanged for both the synthetic and Azure pipelines.

Nouba Raouafi — ESPRIT / Insomea PFE 2026
"""

import json
import pandas as pd
import numpy as np
from pathlib import Path
from datetime import datetime
from collections import defaultdict

BASE_DIR       = Path(__file__).parent
AZURE_LOGS_DIR = BASE_DIR / "azure_logs"
DATA_DIR       = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

# ─── CONSTANTS ────────────────────────────────────────────────────
BLACKLISTED_PREFIXES = [
    "185.234", "91.108", "45.142", "194.165",
    "45.77.65", "194.61", "79.141", "185.220",
]
INTERNAL_PREFIXES = (
    "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
    "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.",
    "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
    "192.168.", "127.", "::1",
)
# Maps Azure app names → Windows process equivalents
# so step3's malicious_process heuristic works correctly
APP_TO_PROCESS = {
    "Microsoft Teams":                   "teams.exe",
    "Exchange Online":                   "outlook.exe",
    "Microsoft Office 365":              "outlook.exe",
    "Office 365 Exchange Online":        "outlook.exe",
    "Outlook":                           "outlook.exe",
    "SharePoint Online":                 "chrome.exe",
    "OneDrive":                          "chrome.exe",
    "Azure Portal":                      "chrome.exe",
    "Microsoft Azure":                   "chrome.exe",
    "Windows Sign In":                   "explorer.exe",
    "Microsoft Authentication Library":  "explorer.exe",
    "Azure Active Directory PowerShell": "powershell.exe",
    "Microsoft Azure PowerShell":        "powershell.exe",
    "Azure CLI":                         "cmd.exe",
    "Visual Studio Code":                "vscode.exe",
    "GitHub":                            "git.exe",
    "Microsoft Graph":                   "powershell.exe",
}


# ─── HELPERS ──────────────────────────────────────────────────────
def get_ip_rep(ip: str) -> tuple:
    """Returns (score_0_to_100, type_str, is_blacklisted)."""
    if not ip:
        return 0, "unknown", False
    if any(ip.startswith(p) for p in BLACKLISTED_PREFIXES):
        return 90, "blacklisted", True
    if any(ip.startswith(p) for p in INTERNAL_PREFIXES):
        return 0, "internal", False
    return 15, "external", False


def parse_auth(raw: str) -> str:
    s = str(raw).lower()
    if any(k in s for k in ("mfa", "multifactor", "authenticator",
                             "phone sign-in", "oath", "fido")):
        return "mfa"
    if any(k in s for k in ("sso", "federat", "seamless", "saml", "oauth2")):
        return "sso"
    return "password"


# ─── LOAD LOGS ────────────────────────────────────────────────────
def load_all_logs() -> list:
    all_events = []
    for fp in sorted(AZURE_LOGS_DIR.glob("*.json")):
        print(f"  → Loading {fp.name}")
        try:
            data  = json.loads(fp.read_text(encoding="utf-8"))
            chunk = data if isinstance(data, list) else data.get("value", [])
            all_events.extend(chunk)
        except Exception as e:
            print(f"  [WARN] {fp.name}: {e}")
    return all_events


# ─── DAILY AGGREGATES ─────────────────────────────────────────────
def compute_daily_aggregates(events: list) -> dict:
    """
    {(user, date): {"logins": int, "apps": set, "failed": int}}
    Used to compute resources_accessed and failed_logins per event row.
    """
    daily = defaultdict(lambda: {"logins": 0, "apps": set(), "failed": 0})
    for ev in events:
        user = ev.get("userPrincipalName", "")
        ts   = ev.get("createdDateTime", "")
        if not user or not ts:
            continue
        try:
            dt  = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            key = (user, dt.date())
        except ValueError:
            continue
        status = ev.get("status") or {}
        if status.get("errorCode", 0) == 0:
            daily[key]["logins"] += 1
            app = ev.get("appDisplayName", "")
            if app:
                daily[key]["apps"].add(app)
        else:
            daily[key]["failed"] += 1
    return daily


# ─── SIMULTANEOUS SESSION DETECTION ──────────────────────────────
def find_simultaneous_sessions(events: list) -> set:
    """
    Returns set of (user, date) where the same user had sign-ins
    from two different IPs within 5 minutes — credential compromise indicator.
    """
    sessions = defaultdict(list)
    for ev in events:
        user = ev.get("userPrincipalName", "")
        ts   = ev.get("createdDateTime", "")
        ip   = ev.get("ipAddress", "")
        if not (user and ts and ip):
            continue
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            sessions[(user, dt.date())].append((dt, ip))
        except ValueError:
            pass

    flagged = set()
    for key, evts in sessions.items():
        evts.sort(key=lambda x: x[0])
        for i, (t1, ip1) in enumerate(evts):
            for t2, ip2 in evts[i + 1:]:
                if (t2 - t1).total_seconds() > 300:
                    break
                if ip2 != ip1:
                    flagged.add(key)
                    break
    return flagged


# ─── CONVERT EVENTS → STANDARD SCHEMA ────────────────────────────
def events_to_dataframe(events: list, daily_agg: dict,
                        sim_flagged: set, scenario: str) -> pd.DataFrame:
    """
    Converts raw Azure AD JSON events to the standard CSV schema
    (same columns as step1_generate_data.py) so steps 2–6 work unchanged.
    """
    rows = []
    for ev in events:
        user = ev.get("userPrincipalName", "")
        if not user:
            continue

        ts = ev.get("createdDateTime", "")
        dt = None
        if ts:
            try:
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            except ValueError:
                pass

        hour       = round(dt.hour + dt.minute / 60.0, 2) if dt else 9.0
        is_weekend = (dt.weekday() >= 5) if dt else False
        day_key    = (user, dt.date()) if dt else None

        loc     = ev.get("location") or {}
        country = loc.get("countryOrRegion") or "TN"

        auth_raw    = ev.get("authenticationProtocol") or ev.get("clientAppUsed") or ""
        auth_method = parse_auth(auth_raw)

        ip            = ev.get("ipAddress") or ""
        score, typ, blk = get_ip_rep(ip)

        dev = ev.get("deviceDetail") or {}
        if isinstance(dev, str):
            try:
                dev = json.loads(dev)
            except Exception:
                dev = {}
        workstation = dev.get("displayName") or dev.get("deviceId") or "Azure-Device"

        app_name     = ev.get("appDisplayName") or "unknown"
        process_name = APP_TO_PROCESS.get(app_name, app_name)

        d            = daily_agg.get(day_key, {"logins": 1, "apps": set(), "failed": 0})
        resources    = max(len(d["apps"]), 1)
        failed_day   = d["failed"]
        sim_session  = (day_key in sim_flagged) if day_key else False

        rows.append({
            "timestamp":            dt.isoformat() if dt else ts,
            "user":                 user,
            "department":           "Azure",
            "role":                 "User",
            "hour":                 hour,
            "country":              country,
            "auth_method":          auth_method,
            "resources_accessed":   resources,
            "ip_address":           ip,
            "ip_reputation_score":  score,
            "ip_type":              typ,
            "ip_blacklisted":       blk,
            "workstation":          workstation,
            "domain_groups":        "Users",
            "process_name":         process_name,
            "privilege_changed":    False,
            "new_group_added":      "",
            "failed_logins":        failed_day,
            "is_weekend":           is_weekend,
            "is_service_account":   False,
            "simultaneous_session": sim_session,
            "scenario":             scenario,
        })

    return pd.DataFrame(rows)


# ─── ATTACK SCENARIOS ─────────────────────────────────────────────
def build_attack_scenarios(users: list) -> pd.DataFrame:
    """
    Creates realistic attack events using real Insomea user identities.
    These are scored by the model and displayed in the dashboard.
    """
    def pick(needle):
        for u in users:
            if needle in u.lower():
                return u
        return users[0] if users else "user@insomea.com"

    nouba      = pick("nouba")
    ali        = pick("ali.debbich")
    amine      = pick("amine.gongi@insomea.com")
    abdelwaheb = pick("abdelwaheb")

    base = datetime(2026, 4, 19)   # Saturday — outside normal work hours

    return pd.DataFrame([
        # A — Normal login (baseline comparison)
        {
            "timestamp": base.replace(hour=9, minute=5).isoformat(),
            "user": nouba, "department": "Azure", "role": "User",
            "hour": 9.08, "country": "TN", "auth_method": "mfa",
            "resources_accessed": 3, "ip_address": "41.227.38.163",
            "ip_reputation_score": 0, "ip_type": "external", "ip_blacklisted": False,
            "workstation": "Azure-Device", "domain_groups": "Users",
            "process_name": "outlook.exe", "privilege_changed": False,
            "new_group_added": "", "failed_logins": 0,
            "is_weekend": True, "is_service_account": False,
            "simultaneous_session": False, "scenario": "A_normal_login",
        },
        # B — Brute Force from Russia (blacklisted C2 IP)
        {
            "timestamp": base.replace(hour=3, minute=17).isoformat(),
            "user": nouba, "department": "Azure", "role": "User",
            "hour": 3.28, "country": "RU", "auth_method": "password",
            "resources_accessed": 23, "ip_address": "185.234.72.19",
            "ip_reputation_score": 95, "ip_type": "blacklisted", "ip_blacklisted": True,
            "workstation": "UNKNOWN-RU-PC", "domain_groups": "Users,Domain Admins",
            "process_name": "svc_update.exe", "privilege_changed": True,
            "new_group_added": "Domain Admins", "failed_logins": 12,
            "is_weekend": True, "is_service_account": False,
            "simultaneous_session": True, "scenario": "B_brute_force",
        },
        # C — Lateral Movement (Pass-the-Hash via Mimikatz)
        {
            "timestamp": base.replace(hour=2, minute=45).isoformat(),
            "user": ali, "department": "Azure", "role": "User",
            "hour": 2.75, "country": "TN", "auth_method": "password",
            "resources_accessed": 40, "ip_address": "10.0.1.45",
            "ip_reputation_score": 0, "ip_type": "internal", "ip_blacklisted": False,
            "workstation": "WS-DC01", "domain_groups": "Users,Domain Admins",
            "process_name": "mimikatz.exe", "privilege_changed": True,
            "new_group_added": "Domain Admins", "failed_logins": 0,
            "is_weekend": True, "is_service_account": False,
            "simultaneous_session": True, "scenario": "C_lateral_movement",
        },
        # D — Credential Dump from China (blacklisted IP)
        {
            "timestamp": base.replace(hour=1, minute=30).isoformat(),
            "user": amine, "department": "Azure", "role": "User",
            "hour": 1.5, "country": "CN", "auth_method": "password",
            "resources_accessed": 30, "ip_address": "91.108.56.22",
            "ip_reputation_score": 88, "ip_type": "blacklisted", "ip_blacklisted": True,
            "workstation": "UNKNOWN-CN-PC", "domain_groups": "Users,Enterprise Admins",
            "process_name": "mimikatz.exe", "privilege_changed": True,
            "new_group_added": "Enterprise Admins", "failed_logins": 5,
            "is_weekend": True, "is_service_account": False,
            "simultaneous_session": True, "scenario": "D_credential_dump",
        },
        # E — VM Deployment Spike (real Insomea incident)
        {
            "timestamp": base.replace(hour=2, minute=5).isoformat(),
            "user": abdelwaheb, "department": "Azure", "role": "User",
            "hour": 2.08, "country": "TN", "auth_method": "sso",
            "resources_accessed": 47, "ip_address": "104.218.63.72",
            "ip_reputation_score": 45, "ip_type": "vpn", "ip_blacklisted": False,
            "workstation": "UNKNOWN-SCRIPT", "domain_groups": "Users",
            "process_name": "az_deploy_bot.exe", "privilege_changed": False,
            "new_group_added": "", "failed_logins": 0,
            "is_weekend": True, "is_service_account": True,
            "simultaneous_session": False, "scenario": "E_vm_spike",
        },
    ])


# ─── MAIN ─────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 62)
    print("  AIOps Azure Baseline Builder v2 — Insomea PFE 2026")
    print("=" * 62)

    print("\n[1] Loading Azure logs...")
    events = load_all_logs()
    print(f"  Total events loaded: {len(events)}")
    if not events:
        print("  [ERROR] No JSON files found in ./azure_logs/")
        raise SystemExit(1)

    print("\n[2] Computing daily aggregates & session analysis...")
    daily_agg = compute_daily_aggregates(events)
    sim_users = find_simultaneous_sessions(events)
    print(f"  User × day buckets    : {len(daily_agg)}")
    print(f"  Simultaneous sessions : {len(sim_users)}")

    print("\n[3] Building baseline_30days.csv (all historical events)...")
    baseline_df = events_to_dataframe(events, daily_agg, sim_users, scenario="normal")
    baseline_df.to_csv(DATA_DIR / "baseline_30days.csv", index=False)
    print(f"  ✅ {len(baseline_df)} events · "
          f"{baseline_df['user'].nunique()} users · "
          f"{baseline_df['country'].nunique()} countries")

    print("\n[4] Building live_events.csv (recent events + attack scenarios)...")
    # Most recent date in the data becomes the "live" window
    latest_date  = pd.to_datetime(baseline_df["timestamp"]).dt.date.max()
    live_normal  = baseline_df[
        pd.to_datetime(baseline_df["timestamp"]).dt.date == latest_date
    ].copy()
    live_normal["scenario"] = "azure_recent"

    users_list = sorted(baseline_df["user"].unique().tolist())
    attack_df  = build_attack_scenarios(users_list)
    live_df    = pd.concat([live_normal, attack_df], ignore_index=True)
    live_df.to_csv(DATA_DIR / "live_events.csv", index=False)
    print(f"  ✅ {len(live_normal)} recent events + "
          f"{len(attack_df)} attack scenarios = {len(live_df)} total")

    print("\n[5] Summary:")
    print(f"  Users               : {baseline_df['user'].nunique()}")
    print(f"  Countries detected  : {baseline_df['country'].nunique()}")
    print(f"  Apps (as processes) : {baseline_df['process_name'].nunique()}")
    print(f"  Baseline events     : {len(baseline_df)}")
    print(f"  Live events to score: {len(live_df)}")

    print("\n✅ Step 1 complete — run RUN_ALL_AZURE.py for full pipeline")
    print("=" * 62)

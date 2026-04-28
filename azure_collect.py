"""
azure_collect.py — Azure Log Analytics Data Collector
Replaces step1_generate_data.py with real Azure AD + Activity logs.
Outputs the same CSV schema so steps 2–6 run unchanged.

Required env vars:
  AZURE_WORKSPACE_ID   — Log Analytics workspace GUID

Authentication (first match wins):
  Service principal  : set AZURE_TENANT_ID + AZURE_CLIENT_ID + AZURE_CLIENT_SECRET
  Azure CLI session  : run `az login` then set only AZURE_WORKSPACE_ID

Optional tuning:
  AIOPS_BASELINE_DAYS  — days of historical baseline  (default 30)
  AIOPS_LIVE_HOURS     — hours of live events to score (default 24)
"""

import os
import sys
import json
import datetime
import pandas as pd
from pathlib import Path
from collections import defaultdict

sys.stdout.reconfigure(encoding="utf-8")

BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

# ─── CONFIGURATION ────────────────────────────────────────────────────────────
WORKSPACE_ID   = os.environ.get("AZURE_WORKSPACE_ID", "")
BASELINE_DAYS  = int(os.environ.get("AIOPS_BASELINE_DAYS", "30"))
LIVE_HOURS     = int(os.environ.get("AIOPS_LIVE_HOURS",    "24"))

if not WORKSPACE_ID:
    raise RuntimeError(
        "AZURE_WORKSPACE_ID env var is not set.\n"
        "  export AZURE_WORKSPACE_ID=<your-log-analytics-workspace-guid>"
    )

# ─── AZURE SDK IMPORT ─────────────────────────────────────────────────────────
try:
    from azure.identity import DefaultAzureCredential, ClientSecretCredential
    from azure.monitor.query import LogsQueryClient, LogsQueryStatus
except ImportError:
    print("ERROR: Azure SDK missing. Run:")
    print("  pip install azure-identity azure-monitor-query")
    sys.exit(1)

# ─── KNOWN APP → PROCESS-NAME MAPPING ────────────────────────────────────────
# Maps Azure AD app display names to Windows process equivalents
# so step3's malicious_process heuristic works correctly.
APP_TO_PROCESS: dict[str, str] = {
    "Microsoft Teams":                   "teams.exe",
    "Microsoft Teams - Device Admin Agent": "teams.exe",
    "Exchange Online":                   "outlook.exe",
    "Microsoft Office 365":              "outlook.exe",
    "Office 365 Exchange Online":        "outlook.exe",
    "SharePoint Online":                 "chrome.exe",
    "OneDrive":                          "chrome.exe",
    "Azure Portal":                      "chrome.exe",
    "Microsoft Azure":                   "chrome.exe",
    "Windows Sign In":                   "explorer.exe",
    "Microsoft Authentication Library":  "explorer.exe",
    "Microsoft Graph":                   "powershell.exe",
    "Azure Active Directory PowerShell": "powershell.exe",
    "Azure CLI":                         "cmd.exe",
    "Microsoft Azure PowerShell":        "powershell.exe",
    "Visual Studio Code":                "vscode.exe",
    "GitHub":                            "git.exe",
}

# IPs that should always be flagged regardless of threat-intel data
HARD_BLACKLIST_PREFIXES = [
    "185.234", "91.108", "45.142", "194.165",
    "45.77.65", "194.61", "79.141", "185.220",
]


# ─── AUTHENTICATION ───────────────────────────────────────────────────────────
def get_credential():
    tenant = os.environ.get("AZURE_TENANT_ID")
    cid    = os.environ.get("AZURE_CLIENT_ID")
    secret = os.environ.get("AZURE_CLIENT_SECRET")
    if tenant and cid and secret:
        print("  Auth: service principal")
        return ClientSecretCredential(tenant_id=tenant, client_id=cid, client_secret=secret)
    print("  Auth: DefaultAzureCredential (az login / managed identity)")
    return DefaultAzureCredential()


# ─── KQL HELPERS ─────────────────────────────────────────────────────────────
def run_kql(client: LogsQueryClient, query: str, timespan: datetime.timedelta) -> list[dict]:
    """Execute a KQL query and return rows as list of dicts. Returns [] on failure."""
    try:
        result = client.query_workspace(WORKSPACE_ID, query, timespan=timespan)
    except Exception as e:
        print(f"  [WARN] Query error: {e}")
        return []
    if result.status != LogsQueryStatus.SUCCESS:
        print(f"  [WARN] Query partial error: {result.partial_error}")
    if not result.tables:
        return []
    table = result.tables[0]
    cols  = [c.name for c in table.columns]
    return [dict(zip(cols, row)) for row in table.rows]


def _parse_json_field(value) -> dict | list:
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (json.JSONDecodeError, ValueError):
            pass
    return {}


def _to_datetime(value) -> datetime.datetime:
    if isinstance(value, datetime.datetime):
        return value.replace(tzinfo=None)
    try:
        return datetime.datetime.fromisoformat(str(value)).replace(tzinfo=None)
    except (ValueError, TypeError):
        return datetime.datetime.utcnow()


# ─── IP REPUTATION ────────────────────────────────────────────────────────────
def get_ip_reputation(ip: str) -> dict:
    """
    Heuristic IP reputation. Extend by querying ThreatIntelligenceIndicator
    in your Sentinel workspace for production use.
    """
    if not ip or ip in ("", "-", "0.0.0.0"):
        return {"score": 0, "type": "unknown", "blacklisted": False}
    if any(ip.startswith(p) for p in ["10.", "172.", "192.168.", "127.", "::1"]):
        return {"score": 0, "type": "internal", "blacklisted": False}
    if any(ip.startswith(p) for p in HARD_BLACKLIST_PREFIXES):
        return {"score": 88, "type": "blacklisted", "blacklisted": True}
    return {"score": 10, "type": "external", "blacklisted": False}


# ─── SIMULTANEOUS SESSION DETECTION ──────────────────────────────────────────
def detect_simultaneous_sessions(records: list[dict]) -> set[str]:
    """
    Returns set of users who had sign-ins from two different IPs
    within a 5-minute window — strong indicator of credential compromise.
    """
    user_events: dict[str, list] = defaultdict(list)
    for r in records:
        user_events[r["user"]].append({
            "ts": _to_datetime(r["timestamp"]),
            "ip": r["ip_address"],
        })

    simultaneous: set[str] = set()
    for user, events in user_events.items():
        events.sort(key=lambda x: x["ts"])
        for i, ev in enumerate(events):
            for j in range(i + 1, len(events)):
                diff = (events[j]["ts"] - ev["ts"]).total_seconds()
                if diff > 300:
                    break
                if events[j]["ip"] != ev["ip"]:
                    simultaneous.add(user)
                    break
    return simultaneous


# ─── QUERY: SIGN-IN LOGS ──────────────────────────────────────────────────────
def collect_signin_logs(client: LogsQueryClient, timespan: datetime.timedelta,
                        scenario_label: str = "normal") -> list[dict]:
    """
    Successful sign-in events → one row per event in the standard schema.
    """
    query = """
    SigninLogs
    | where ResultType == 0
    | project
        TimeGenerated,
        UserPrincipalName,
        IPAddress,
        AppDisplayName,
        DeviceDetail,
        LocationDetails,
        AuthenticationDetails,
        ConditionalAccessStatus,
        RiskLevelDuringSignIn,
        CorrelationId
    | order by TimeGenerated asc
    """
    rows = run_kql(client, query, timespan)
    if not rows:
        print(f"  [WARN] No SigninLogs returned for timespan={timespan}. "
              "Check that Azure AD diagnostic settings stream to this workspace.")

    records = []
    for row in rows:
        dt   = _to_datetime(row.get("TimeGenerated"))
        user = row.get("UserPrincipalName") or "unknown@tenant.com"
        ip   = row.get("IPAddress") or ""
        rep  = get_ip_reputation(ip)

        loc     = _parse_json_field(row.get("LocationDetails"))
        country = (loc.get("countryOrRegion") or "Unknown") if isinstance(loc, dict) else "Unknown"

        auth_raw    = _parse_json_field(row.get("AuthenticationDetails"))
        auth_list   = auth_raw if isinstance(auth_raw, list) else [auth_raw]
        auth_method = "password"
        if auth_list:
            method_str = (auth_list[0].get("authenticationMethod") or "").lower()
            if any(k in method_str for k in ("mfa", "phone", "authenticator", "push", "oath")):
                auth_method = "mfa"
            elif any(k in method_str for k in ("sso", "federat", "seamless", "saml")):
                auth_method = "sso"

        device      = _parse_json_field(row.get("DeviceDetail"))
        workstation = (
            (device.get("displayName") or device.get("deviceId") or "UNKNOWN-DEVICE")
            if isinstance(device, dict) else "UNKNOWN-DEVICE"
        )

        app_name    = row.get("AppDisplayName") or "unknown"
        process_name = APP_TO_PROCESS.get(app_name, app_name)

        records.append({
            "timestamp":            dt.isoformat(),
            "user":                 user,
            "department":           "Azure",
            "role":                 "User",
            "hour":                 round(dt.hour + dt.minute / 60.0, 2),
            "country":              country,
            "auth_method":          auth_method,
            "resources_accessed":   1,
            "ip_address":           ip,
            "ip_reputation_score":  rep["score"],
            "ip_type":              rep["type"],
            "ip_blacklisted":       rep["blacklisted"],
            "workstation":          workstation,
            "domain_groups":        "Users",
            "process_name":         process_name,
            "privilege_changed":    False,
            "new_group_added":      "",
            "failed_logins":        0,
            "is_weekend":           dt.weekday() >= 5,
            "is_service_account":   False,
            "simultaneous_session": False,
            "scenario":             scenario_label,
        })

    return records


# ─── QUERY: FAILED LOGINS PER USER ───────────────────────────────────────────
def collect_failed_logins(client: LogsQueryClient,
                          timespan: datetime.timedelta) -> dict[str, int]:
    """Returns {user: failed_count} over the timespan."""
    query = """
    SigninLogs
    | where ResultType != 0
    | summarize failed_count = count() by UserPrincipalName
    """
    rows = run_kql(client, query, timespan)
    return {r["UserPrincipalName"]: int(r.get("failed_count") or 0) for r in rows}


# ─── QUERY: AUDIT LOGS (privilege / group changes) ───────────────────────────
def collect_audit_events(client: LogsQueryClient,
                         timespan: datetime.timedelta) -> dict[str, dict]:
    """
    Returns {user: {privilege_changed, new_group_added}} for users
    who had privilege escalations or group membership changes.
    """
    query = """
    AuditLogs
    | where Category in ("GroupManagement", "UserManagement", "RoleManagement")
    | where ActivityDisplayName in (
        "Add member to group",
        "Add member to role",
        "Add owner to group",
        "Update user",
        "Reset user password"
    )
    | project TimeGenerated, ActivityDisplayName, InitiatedBy, TargetResources
    """
    rows = run_kql(client, query, timespan)

    result: dict[str, dict] = {}
    for row in rows:
        initiated = _parse_json_field(row.get("InitiatedBy"))
        user_obj  = (initiated.get("user") or {}) if isinstance(initiated, dict) else {}
        user      = user_obj.get("userPrincipalName") or "unknown"

        targets    = _parse_json_field(row.get("TargetResources"))
        target_list = targets if isinstance(targets, list) else [targets]
        group_name  = ""
        for t in target_list:
            if isinstance(t, dict) and t.get("displayName"):
                group_name = t["displayName"]
                break

        is_role_op = "role" in (row.get("ActivityDisplayName") or "").lower()
        if user not in result:
            result[user] = {"privilege_changed": False, "new_group_added": ""}
        if is_role_op:
            result[user]["privilege_changed"] = True
        if group_name and not result[user]["new_group_added"]:
            result[user]["new_group_added"] = group_name

    return result


# ─── QUERY: AZURE ACTIVITY (VM provisioning spike) ───────────────────────────
def collect_vm_activity(client: LogsQueryClient,
                        timespan: datetime.timedelta) -> list[dict]:
    """
    Detects VM provisioning bursts per caller.
    Each burst becomes one live-event row with resources_accessed = vm_count.
    Only callers with more than 3 operations are included.
    """
    query = """
    AzureActivity
    | where OperationNameValue has_any (
        "MICROSOFT.COMPUTE/VIRTUALMACHINES/WRITE",
        "MICROSOFT.COMPUTE/VIRTUALMACHINES/DELETE",
        "MICROSOFT.RESOURCES/DEPLOYMENTS/WRITE"
    )
    | where ActivityStatusValue == "Success"
    | summarize
        vm_count    = count(),
        first_event = min(TimeGenerated),
        last_event  = max(TimeGenerated)
      by Caller, ResourceGroup
    | where vm_count > 3
    | order by vm_count desc
    """
    rows = run_kql(client, query, timespan)

    records = []
    for row in rows:
        caller   = row.get("Caller") or "unknown@tenant.com"
        vm_count = int(row.get("vm_count") or 0)
        dt       = _to_datetime(row.get("first_event"))
        rep      = get_ip_reputation("")

        records.append({
            "timestamp":            dt.isoformat(),
            "user":                 caller,
            "department":           "Azure",
            "role":                 "Service Account" if "#" in caller else "User",
            "hour":                 round(dt.hour + dt.minute / 60.0, 2),
            "country":              "Azure",
            "auth_method":          "sso",
            "resources_accessed":   vm_count,
            "ip_address":           "0.0.0.0",
            "ip_reputation_score":  rep["score"],
            "ip_type":              rep["type"],
            "ip_blacklisted":       rep["blacklisted"],
            "workstation":          "AZURE-API",
            "domain_groups":        "Users",
            "process_name":         "az_deploy",
            "privilege_changed":    False,
            "new_group_added":      "",
            "failed_logins":        0,
            "is_weekend":           dt.weekday() >= 5,
            "is_service_account":   "#" in caller,
            "simultaneous_session": False,
            "scenario":             "azure_vm_activity",
        })

    return records


# ─── ENRICHMENT ───────────────────────────────────────────────────────────────
def enrich_records(records: list[dict], audit_map: dict[str, dict],
                   failed_map: dict[str, int],
                   simultaneous_users: set[str]) -> list[dict]:
    """
    Merge failed logins, audit events, and simultaneous session flags
    into the sign-in records produced by collect_signin_logs().
    """
    for rec in records:
        user = rec["user"]
        # failed logins: apply per-user total to each event row
        rec["failed_logins"] = failed_map.get(user, 0)
        # privilege / group changes from AuditLogs
        if user in audit_map:
            rec["privilege_changed"] = audit_map[user]["privilege_changed"]
            rec["new_group_added"]   = audit_map[user]["new_group_added"]
        # simultaneous session flag
        rec["simultaneous_session"] = user in simultaneous_users
    return records


# ─── MAIN COLLECTION LOGIC ────────────────────────────────────────────────────
def collect_baseline(client: LogsQueryClient) -> pd.DataFrame:
    """Collect BASELINE_DAYS days of historical sign-ins for persona building."""
    span = datetime.timedelta(days=BASELINE_DAYS)
    print(f"  Querying {BASELINE_DAYS}-day baseline from Log Analytics...")

    records   = collect_signin_logs(client, span, scenario_label="normal")
    failed    = collect_failed_logins(client, span)
    audit     = collect_audit_events(client, span)
    sim_users = detect_simultaneous_sessions(records)
    records   = enrich_records(records, audit, failed, sim_users)

    print(f"  Baseline: {len(records)} sign-in events, "
          f"{len({r['user'] for r in records})} unique users")
    return pd.DataFrame(records)


def collect_live_events(client: LogsQueryClient) -> pd.DataFrame:
    """Collect the last LIVE_HOURS hours of events to score for anomalies."""
    span = datetime.timedelta(hours=LIVE_HOURS)
    print(f"  Querying last {LIVE_HOURS}h of live events from Log Analytics...")

    records   = collect_signin_logs(client, span, scenario_label="azure_recent")
    failed    = collect_failed_logins(client, span)
    audit     = collect_audit_events(client, span)
    vm_events = collect_vm_activity(client, span)
    sim_users = detect_simultaneous_sessions(records + vm_events)
    records   = enrich_records(records, audit, failed, sim_users)

    all_events = records + vm_events
    print(f"  Live events: {len(records)} sign-ins + {len(vm_events)} VM bursts "
          f"= {len(all_events)} total")
    return pd.DataFrame(all_events)


# ─── ENTRY POINT ──────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 62)
    print("  AIOps Platform — Azure Data Collector")
    print(f"  Workspace : {WORKSPACE_ID[:8]}...{WORKSPACE_ID[-4:]}")
    print(f"  Baseline  : {BASELINE_DAYS} days")
    print(f"  Live      : last {LIVE_HOURS} hours")
    print("=" * 62)

    credential = get_credential()
    client     = LogsQueryClient(credential)

    print("\n[1/2] Collecting baseline data...")
    baseline = collect_baseline(client)
    if baseline.empty:
        print("\n  [ERROR] Baseline is empty — check that SigninLogs are streaming")
        print("  to this Log Analytics workspace and the workspace ID is correct.")
        sys.exit(1)
    baseline.to_csv(DATA_DIR / "baseline_30days.csv", index=False)
    print(f"  Saved → data/baseline_30days.csv  ({len(baseline)} rows)")

    print("\n[2/2] Collecting live events...")
    live = collect_live_events(client)
    if live.empty:
        print("  [WARN] No live events found in the last "
              f"{LIVE_HOURS}h — writing empty file so pipeline continues.")
    live.to_csv(DATA_DIR / "live_events.csv", index=False)
    print(f"  Saved → data/live_events.csv  ({len(live)} rows)")

    print("\nAzure collection complete.")
    print("  Next: python azure_run.py  (or continue manually with steps 2–6)")

"""
Step 1 — Synthetic Data Generator (UPGRADED v3)
25 employees · 6 departments · 60-day baseline · 10 attack scenarios
IP addresses · Domain signals · Realistic Insomea profiles
Nouba — ESPRIT / Insomea PFE 2026
"""

import sys, pandas as pd
import numpy as np
import os, random
from datetime import datetime, timedelta
from pathlib import Path
sys.stdout.reconfigure(encoding='utf-8')

random.seed(42)
np.random.seed(42)
BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

# ─── 25 Employees ─────────────────────────────────────────────────────────────
USERS = {
    # IT (5)
    "ahmed.ben.ali@insomea.com":      {"dept":"IT","role":"Sysadmin","avg_hour":8.0,"std_hour":0.6,"country":"Tunisia","auth":"mfa","avg_resources":8.0,"std_resources":2.0,"known_ips":["10.0.1.201","10.0.1.202"],"workstation":"WS-IT-AHMED","domain_groups":["IT","Domain Admins","Users"],"processes":["powershell.exe","putty.exe","vscode.exe","chrome.exe"]},
    "karim.mansour@insomea.com":      {"dept":"IT","role":"Network Engineer","avg_hour":7.5,"std_hour":0.6,"country":"Tunisia","auth":"mfa","avg_resources":12.0,"std_resources":3.0,"known_ips":["10.0.1.301","10.0.1.302"],"workstation":"WS-IT-KARIM","domain_groups":["IT","Network","Users"],"processes":["wireshark.exe","putty.exe","chrome.exe","cmd.exe"]},
    "yassine.tlili@insomea.com":      {"dept":"IT","role":"DevOps","avg_hour":9.0,"std_hour":1.0,"country":"Tunisia","auth":"mfa","avg_resources":15.0,"std_resources":4.0,"known_ips":["10.0.1.311","10.0.1.312"],"workstation":"WS-IT-YASSINE","domain_groups":["IT","DevOps","Users"],"processes":["docker.exe","vscode.exe","chrome.exe","git.exe"]},
    "mehdi.chaabane@insomea.com":     {"dept":"IT","role":"IT Support","avg_hour":8.5,"std_hour":0.5,"country":"Tunisia","auth":"mfa","avg_resources":5.0,"std_resources":1.5,"known_ips":["10.0.1.321","10.0.1.322"],"workstation":"WS-IT-MEHDI","domain_groups":["IT","Support","Users"],"processes":["teamviewer.exe","chrome.exe","outlook.exe"]},
    "sami.khelil@insomea.com":        {"dept":"IT","role":"Security Analyst","avg_hour":9.0,"std_hour":0.7,"country":"Tunisia","auth":"mfa","avg_resources":10.0,"std_resources":2.5,"known_ips":["10.0.1.331","10.0.1.332"],"workstation":"WS-SOC-SAMI","domain_groups":["IT","SOC","Users"],"processes":["wireshark.exe","splunk.exe","chrome.exe","powershell.exe"]},
    # Finance (5)
    "nouba.raouafi@insomea.com":      {"dept":"Finance","role":"Financial Analyst","avg_hour":9.0,"std_hour":0.5,"country":"Tunisia","auth":"mfa","avg_resources":3.0,"std_resources":0.8,"known_ips":["10.0.2.101","10.0.2.102"],"workstation":"WS-FIN-NOUBA","domain_groups":["Finance","Users"],"processes":["excel.exe","outlook.exe","chrome.exe","word.exe"]},
    "ines.hamdi@insomea.com":         {"dept":"Finance","role":"Accountant","avg_hour":8.5,"std_hour":0.5,"country":"Tunisia","auth":"mfa","avg_resources":4.0,"std_resources":1.0,"known_ips":["10.0.2.111","10.0.2.112"],"workstation":"WS-FIN-INES","domain_groups":["Finance","Users"],"processes":["excel.exe","sage.exe","outlook.exe","chrome.exe"]},
    "rania.ben.salah@insomea.com":    {"dept":"Finance","role":"Controller","avg_hour":9.5,"std_hour":0.6,"country":"Tunisia","auth":"mfa","avg_resources":5.0,"std_resources":1.2,"known_ips":["10.0.2.121","10.0.2.122"],"workstation":"WS-FIN-RANIA","domain_groups":["Finance","Users"],"processes":["excel.exe","word.exe","outlook.exe","powerbi.exe"]},
    "fares.guizani@insomea.com":      {"dept":"Finance","role":"Auditor","avg_hour":10.0,"std_hour":0.8,"country":"Tunisia","auth":"mfa","avg_resources":6.0,"std_resources":1.5,"known_ips":["10.0.2.131","10.0.2.132"],"workstation":"WS-FIN-FARES","domain_groups":["Finance","Audit","Users"],"processes":["excel.exe","word.exe","outlook.exe","chrome.exe"]},
    "lina.cherif@insomea.com":        {"dept":"Finance","role":"CFO Assistant","avg_hour":8.0,"std_hour":0.4,"country":"Tunisia","auth":"mfa","avg_resources":4.0,"std_resources":1.0,"known_ips":["10.0.2.141","10.0.2.142"],"workstation":"WS-FIN-LINA","domain_groups":["Finance","Management","Users"],"processes":["excel.exe","outlook.exe","powerpoint.exe","chrome.exe"]},
    # Management (4)
    "tarek.nasri@insomea.com":        {"dept":"Management","role":"CEO","avg_hour":8.0,"std_hour":1.5,"country":"Tunisia","auth":"mfa","avg_resources":3.0,"std_resources":1.0,"known_ips":["10.0.3.101","10.0.3.102","192.168.1.5"],"workstation":"WS-MGT-TAREK","domain_groups":["Management","Executive","Users"],"processes":["outlook.exe","powerpoint.exe","teams.exe","chrome.exe"]},
    "sarra.belhaj@insomea.com":       {"dept":"Management","role":"COO","avg_hour":8.5,"std_hour":1.2,"country":"Tunisia","auth":"sso","avg_resources":2.0,"std_resources":0.7,"known_ips":["10.0.3.111","10.0.3.112"],"workstation":"WS-MGT-SARRA","domain_groups":["Management","Executive","Users"],"processes":["outlook.exe","teams.exe","chrome.exe","word.exe"]},
    "walid.ferchichi@insomea.com":    {"dept":"Management","role":"CTO","avg_hour":9.0,"std_hour":1.0,"country":"Tunisia","auth":"mfa","avg_resources":5.0,"std_resources":1.5,"known_ips":["10.0.3.121","10.0.3.122"],"workstation":"WS-MGT-WALID","domain_groups":["Management","IT","Executive","Users"],"processes":["vscode.exe","chrome.exe","teams.exe","outlook.exe"]},
    "amira.dridi@insomea.com":        {"dept":"Management","role":"CFO","avg_hour":7.5,"std_hour":0.8,"country":"Tunisia","auth":"mfa","avg_resources":4.0,"std_resources":1.0,"known_ips":["10.0.3.131","10.0.3.132"],"workstation":"WS-MGT-AMIRA","domain_groups":["Management","Finance","Executive","Users"],"processes":["excel.exe","outlook.exe","teams.exe","powerpoint.exe"]},
    # HR (4)
    "mariem.oueslati@insomea.com":    {"dept":"HR","role":"HR Manager","avg_hour":9.0,"std_hour":0.6,"country":"Tunisia","auth":"password","avg_resources":4.0,"std_resources":1.0,"known_ips":["10.0.4.101","10.0.4.102"],"workstation":"WS-HR-MARIEM","domain_groups":["HR","Users"],"processes":["word.exe","excel.exe","outlook.exe","chrome.exe"]},
    "nadia.ben.romdhane@insomea.com": {"dept":"HR","role":"Recruiter","avg_hour":9.5,"std_hour":0.7,"country":"Tunisia","auth":"password","avg_resources":3.0,"std_resources":0.8,"known_ips":["10.0.4.111","10.0.4.112"],"workstation":"WS-HR-NADIA","domain_groups":["HR","Users"],"processes":["chrome.exe","outlook.exe","word.exe"]},
    "bilel.trabelsi@insomea.com":     {"dept":"HR","role":"Payroll Manager","avg_hour":8.0,"std_hour":0.5,"country":"Tunisia","auth":"mfa","avg_resources":5.0,"std_resources":1.2,"known_ips":["10.0.4.121","10.0.4.122"],"workstation":"WS-HR-BILEL","domain_groups":["HR","Payroll","Users"],"processes":["sage.exe","excel.exe","outlook.exe","chrome.exe"]},
    "salma.jendoubi@insomea.com":     {"dept":"HR","role":"HR Assistant","avg_hour":9.0,"std_hour":0.6,"country":"Tunisia","auth":"password","avg_resources":2.0,"std_resources":0.6,"known_ips":["10.0.4.131","10.0.4.132"],"workstation":"WS-HR-SALMA","domain_groups":["HR","Users"],"processes":["word.exe","outlook.exe","chrome.exe"]},
    # Sales (3)
    "omar.ben.youssef@insomea.com":   {"dept":"Sales","role":"Sales Manager","avg_hour":8.5,"std_hour":1.0,"country":"Tunisia","auth":"sso","avg_resources":4.0,"std_resources":1.2,"known_ips":["10.0.5.101","10.0.5.102"],"workstation":"WS-SAL-OMAR","domain_groups":["Sales","Users"],"processes":["salesforce.exe","outlook.exe","chrome.exe","teams.exe"]},
    "hajer.mhiri@insomea.com":        {"dept":"Sales","role":"Account Manager","avg_hour":9.0,"std_hour":0.8,"country":"Tunisia","auth":"sso","avg_resources":3.0,"std_resources":0.9,"known_ips":["10.0.5.111","10.0.5.112"],"workstation":"WS-SAL-HAJER","domain_groups":["Sales","Users"],"processes":["salesforce.exe","outlook.exe","chrome.exe","word.exe"]},
    "zied.gharbi@insomea.com":        {"dept":"Sales","role":"Business Developer","avg_hour":10.0,"std_hour":1.2,"country":"Tunisia","auth":"sso","avg_resources":3.0,"std_resources":1.0,"known_ips":["10.0.5.121","10.0.5.122"],"workstation":"WS-SAL-ZIED","domain_groups":["Sales","Users"],"processes":["chrome.exe","outlook.exe","teams.exe","powerpoint.exe"]},
    # SOC (4)
    "anis.mejri@insomea.com":         {"dept":"SOC","role":"SOC Lead","avg_hour":8.0,"std_hour":0.5,"country":"Tunisia","auth":"mfa","avg_resources":20.0,"std_resources":5.0,"known_ips":["10.0.6.101","10.0.6.102"],"workstation":"WS-SOC-ANIS","domain_groups":["SOC","IT","Users"],"processes":["splunk.exe","wireshark.exe","chrome.exe","powershell.exe"]},
    "rim.karray@insomea.com":         {"dept":"SOC","role":"SOC Analyst","avg_hour":9.0,"std_hour":0.6,"country":"Tunisia","auth":"mfa","avg_resources":15.0,"std_resources":4.0,"known_ips":["10.0.6.111","10.0.6.112"],"workstation":"WS-SOC-RIM","domain_groups":["SOC","IT","Users"],"processes":["splunk.exe","nmap.exe","chrome.exe","python.exe"]},
    "bassem.ghariani@insomea.com":    {"dept":"SOC","role":"Threat Hunter","avg_hour":7.0,"std_hour":1.5,"country":"Tunisia","auth":"mfa","avg_resources":25.0,"std_resources":6.0,"known_ips":["10.0.6.121","10.0.6.122"],"workstation":"WS-SOC-BASSEM","domain_groups":["SOC","IT","Users"],"processes":["wireshark.exe","ida.exe","python.exe","chrome.exe"]},
    "ghada.ben.fredj@insomea.com":    {"dept":"SOC","role":"Incident Responder","avg_hour":8.5,"std_hour":0.7,"country":"Tunisia","auth":"mfa","avg_resources":18.0,"std_resources":4.5,"known_ips":["10.0.6.131","10.0.6.132"],"workstation":"WS-SOC-GHADA","domain_groups":["SOC","IT","Users"],"processes":["volatility.exe","autopsy.exe","chrome.exe","powershell.exe"]},
}

IP_REPUTATION = {
    "185.234.72.19": {"score":95,"type":"C2","blacklisted":True},
    "45.77.65.211":  {"score":88,"type":"exfil","blacklisted":True},
    "194.165.16.72": {"score":72,"type":"botnet","blacklisted":True},
    "91.108.4.100":  {"score":80,"type":"tor_exit","blacklisted":True},
    "104.218.63.72": {"score":45,"type":"vpn","blacklisted":False},
    "185.220.101.45":{"score":50,"type":"vpn","blacklisted":False},
    "92.184.64.12":  {"score":5, "type":"clean","blacklisted":False},
    "45.77.65.100":  {"score":88,"type":"exfil","blacklisted":True},
}

COUNTRY_IP = {
    "Tunisia":     ["10.0.1.","10.0.2.","10.0.3.","10.0.4.","10.0.5.","10.0.6.","197.0.2."],
    "Russia":      ["185.234.72.","194.165.16.","91.108.4."],
    "France":      ["92.184.64.","77.158.32."],
    "Netherlands": ["45.77.65.","89.149.32."],
    "UAE":         ["185.220.","84.200."],
}

def get_ip(country, known_ips):
    if random.random() < 0.82:
        return random.choice(known_ips)
    prefix = random.choice(COUNTRY_IP.get(country, ["10.0.1."]))
    return prefix + str(random.randint(1,254))

def get_rep(ip):
    if ip in IP_REPUTATION: return IP_REPUTATION[ip]
    if any(ip.startswith(p) for p in ["10.","192.168.","172."]):
        return {"score":0,"type":"internal","blacklisted":False}
    return {"score":random.randint(0,15),"type":"clean","blacklisted":False}

def generate_baseline(days=60):
    records = []
    base = datetime(2025, 12, 1)
    for day in range(days):
        date = base + timedelta(days=day)
        is_wk = date.weekday() >= 5
        for user, p in USERS.items():
            skip = 0.95 if p["role"] in ["CEO","COO","CFO"] else 0.90
            if is_wk and random.random() < skip: continue
            n = random.choices([1,2,3],[0.6,0.3,0.1])[0]
            for _ in range(n):
                hour = float(np.clip(np.random.normal(p["avg_hour"],p["std_hour"]),6,21))
                ip   = get_ip(p["country"], p["known_ips"])
                rep  = get_rep(ip)
                res  = max(1, int(np.random.normal(p["avg_resources"],p["std_resources"])))
                records.append({
                    "timestamp":            (date.replace(hour=int(hour),minute=random.randint(0,59))).isoformat(),
                    "user":                 user,
                    "department":           p["dept"],
                    "role":                 p["role"],
                    "hour":                 round(hour,2),
                    "country":              p["country"],
                    "auth_method":          p["auth"],
                    "resources_accessed":   res,
                    "ip_address":           ip,
                    "ip_reputation_score":  rep["score"],
                    "ip_type":              rep["type"],
                    "ip_blacklisted":       rep["blacklisted"],
                    "workstation":          p["workstation"],
                    "domain_groups":        ",".join(p["domain_groups"]),
                    "process_name":         random.choice(p["processes"]),
                    "privilege_changed":    False,
                    "new_group_added":      "",
                    "failed_logins":        random.choices([0,1,2],[0.85,0.12,0.03])[0],
                    "is_weekend":           is_wk,
                    "is_service_account":   False,
                    "simultaneous_session": False,
                    "scenario":             "normal"
                })
    return pd.DataFrame(records)

def make_event(scenario, user, hour, country, auth, resources, ip, ip_score, ip_type,
               ip_blk, ws, groups, process, priv, new_grp, failed, wknd, svc, sim, oh, om):
    t = datetime(2026,2,1) + timedelta(hours=oh, minutes=om)
    u = USERS.get(user,{})
    return {
        "timestamp":t.isoformat(),"user":user,
        "department":u.get("dept","Unknown"),"role":u.get("role","Unknown"),
        "hour":hour,"country":country,"auth_method":auth,"resources_accessed":resources,
        "ip_address":ip,"ip_reputation_score":ip_score,"ip_type":ip_type,"ip_blacklisted":ip_blk,
        "workstation":ws,"domain_groups":groups,"process_name":process,
        "privilege_changed":priv,"new_group_added":new_grp,"failed_logins":failed,
        "is_weekend":wknd,"is_service_account":svc,"simultaneous_session":sim,"scenario":scenario
    }

def generate_live_events():
    E = make_event
    return pd.DataFrame([
        # Normal
        E("A_late_login",          "nouba.raouafi@insomea.com",   11.08,"Tunisia","mfa",    3, "10.0.2.101",  0,"internal",False,"WS-FIN-NOUBA",         "Finance,Users",              "excel.exe",       False,"",          0,False,False,False, 11,5),
        E("B_business_trip",       "ahmed.ben.ali@insomea.com",    8.30,"France", "mfa",    7, "92.184.64.12",5,"clean",   False,"WS-IT-AHMED",           "IT,Domain Admins,Users",     "powershell.exe",  False,"",          0,False,False,False,  8,18),
        # Attacks
        E("C_credential_theft",    "nouba.raouafi@insomea.com",    3.28,"Russia", "password",23,"185.234.72.19",95,"C2",  True, "UNKNOWN-RU-PC",          "Finance,Users,Domain Admins","svc_update.exe",  True, "Domain Admins",12,True, False,True,  3,17),
        E("D_vm_spike",            "sarra.belhaj@insomea.com",     2.08,"Tunisia","sso",    47,"104.218.63.72",45,"vpn",  False,"UNKNOWN-SCRIPT",          "Management,Executive,Users", "az_deploy_bot.exe",False,"",          0,True, True, False,  2,5),
        E("E_lateral_movement",    "karim.mansour@insomea.com",    2.75,"Tunisia","mfa",    40,"10.0.1.301",  0,"internal",False,"WS-DC01",               "IT,Network,Users,Domain Admins","mimikatz.exe", True, "Domain Admins",0,False,False,True,  2,45),
        E("F_insider_threat",      "ines.hamdi@insomea.com",      22.30,"Tunisia","mfa",    18,"10.0.2.111",  0,"internal",False,"WS-FIN-INES",           "Finance,Users",              "sage.exe",        False,"",          0,False,False,False, 22,18),
        E("G_ceo_compromise",      "tarek.nasri@insomea.com",      4.15,"UAE",    "password",15,"185.220.101.45",50,"vpn",False,"UNKNOWN-UAE-PC",          "Management,Executive,Users,Domain Admins","cmd.exe",True,"Domain Admins",8,True,False,True, 4,9),
        E("H_data_exfil",          "bilel.trabelsi@insomea.com",  23.45,"Tunisia","mfa",    35,"10.0.4.121",  0,"internal",False,"WS-HR-BILEL",           "HR,Payroll,Users",           "sage.exe",        False,"",          0,True, False,False, 23,27),
        E("I_account_sharing",     "omar.ben.youssef@insomea.com",14.20,"Tunisia","sso",     5,"10.0.5.103",  0,"internal",False,"WS-SAL-OMAR2",          "Sales,Users",                "salesforce.exe",  False,"",          0,False,False,True, 14,12),
        E("J_ransomware",          "yassine.tlili@insomea.com",    1.30,"Netherlands","mfa",60,"45.77.65.211",88,"exfil", True, "UNKNOWN-NL-PC",          "IT,DevOps,Users,Domain Admins,Enterprise Admins","encrypt_all.exe",True,"Enterprise Admins",5,True,False,True, 1,18),
    ])

if __name__ == "__main__":
    print("Generating 60-day baseline (25 employees · 6 departments)...")
    baseline = generate_baseline(days=60)
    baseline.to_csv(DATA_DIR / "baseline_30days.csv", index=False)
    print(f"  Baseline: {len(baseline)} events · {baseline['user'].nunique()} users → data/baseline_30days.csv")
    print("\n  Department breakdown:")
    for dept, cnt in baseline.groupby("department")["user"].nunique().items():
        users_in_dept = [u for u,p in USERS.items() if p["dept"]==dept]
        print(f"    {dept:<15} {cnt} employees")

    print("\nGenerating 10 attack scenarios...")
    live = generate_live_events()
    live.to_csv(DATA_DIR / "live_events.csv", index=False)
    print(f"  Live events: {len(live)} saved → data/live_events.csv")
    print("\n  Scenarios:")
    for _, row in live.iterrows():
        flag = " ← ATTACK" if row["scenario"] not in ["A_late_login","B_business_trip"] else " ← normal"
        print(f"  [{row['scenario']:<22}] {row['user']:<38} ip={row['ip_address']:<18}{flag}")
    print("\nStep 1 complete.")

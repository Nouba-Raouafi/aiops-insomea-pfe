"""
AIOps SOC Dashboard v5 — Final Design
LogicMonitor palette · Collapsible RCA & Personas · MITRE ATT&CK grid · Bottom stats
Nouba — ESPRIT / Insomea PFE 2026
Run: py dashboard.py → open http://localhost:5000
"""

import socket
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn

class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
import json, csv, os, time, threading, webbrowser, subprocess, sys, random
from collections import defaultdict

sim_state = {"running":False,"step":0,"score":0.0,"signals":{},"scenario":None,"log":[]}
sim_lock  = threading.Lock()
csv_lock  = threading.Lock()  # serialises inject/undo read-modify-write on scored_results.csv

def reset_sim_state():
    with sim_lock:
        sim_state.update({"running":False,"step":0,"score":0.0,"signals":{},"scenario":None,"log":[]})

SCENARIOS = {
    "credential":{"name":"Credential Theft + Brute Force","user":"nouba.raouafi@insomea.com","ip":"185.234.72.19 (Russia) — BLACKLISTED C2","ws":"UNKNOWN-RU-PC","desc":"Login at 3AM from Russia after 12 failed attempts — MFA bypassed","mitre":"T1110 · T1078","steps":[{"signal":"failed_login_ratio","label":"12 failed login attempts detected","score":0.10,"delay":0.7},{"signal":"auth_downgrade","label":"MFA bypassed — plain password used","score":0.22,"delay":0.8},{"signal":"ip_blacklisted","label":"IP 185.234.72.19 is BLACKLISTED — C2 server","score":0.38,"delay":0.9},{"signal":"unknown_ip","label":"IP never seen in user's 60-day history","score":0.48,"delay":0.7},{"signal":"new_country","label":"Login from Russia — never seen before","score":0.58,"delay":0.8},{"signal":"hour_zscore","label":"Login at 3:17 AM — 12.3σ from normal","score":0.68,"delay":0.8},{"signal":"privilege_change","label":"Account added to Domain Admins!","score":0.77,"delay":0.9},{"signal":"new_device","label":"Unknown workstation: UNKNOWN-RU-PC","score":0.82,"delay":0.7},{"signal":"simultaneous_ip","label":"Simultaneous session — impossible normally","score":0.87,"delay":0.8},{"signal":"malicious_process","label":"svc_update.exe detected — known attack tool","score":0.93,"delay":0.9},{"signal":"lateral_movement","label":"23 internal servers accessed in 1 hour","score":0.96,"delay":0.8},{"signal":"new_domain_group","label":"New domain group: Domain Admins added","score":1.00,"delay":1.0}],"actions":["Suspend nouba.raouafi@insomea.com immediately","Block IP 185.234.72.19 on all interfaces","Remove account from Domain Admins","Revoke all active sessions","Kill svc_update.exe on UNKNOWN-RU-PC","Preserve logs for 90-day forensics"]},
    "vm_spike":{"name":"VM Provisioning Attack","user":"sarra.belhaj@insomea.com","ip":"104.218.63.72 — VPN exit node","ws":"UNKNOWN-SCRIPT","desc":"47 VMs deployed in 10 minutes — the Insomea real incident","mitre":"T1578 · T1496","steps":[{"signal":"hour_zscore","label":"Login at 2:05 AM — 8σ from normal","score":0.12,"delay":0.7},{"signal":"weekend_anomaly","label":"Saturday night — first weekend activity","score":0.24,"delay":0.8},{"signal":"unknown_ip","label":"IP 104.218.63.72 never seen before","score":0.35,"delay":0.7},{"signal":"ip_reputation","label":"IP reputation score: 45/100 — VPN exit node","score":0.45,"delay":0.8},{"signal":"new_device","label":"Automated script — no normal workstation","score":0.55,"delay":0.8},{"signal":"login_volume_ratio","label":"API calls 11× above daily average","score":0.66,"delay":0.9},{"signal":"malicious_process","label":"az_deploy_bot.exe — automated deployer","score":0.76,"delay":0.8},{"signal":"lateral_movement","label":"47 VMs deployed — 41× normal rate","score":0.88,"delay":0.9},{"signal":"new_domain_group","label":"Service account behaviour detected","score":1.00,"delay":1.0}],"actions":["Delete all unauthorized VMs immediately","Suspend sarra.belhaj@insomea.com","Block IP 104.218.63.72","Audit Azure cost dashboard","Report to Microsoft Azure support","Review service principal permissions"]},
    "lateral":{"name":"Lateral Movement — Pass-the-Hash","user":"karim.mansour@insomea.com","ip":"10.0.1.301 — internal (compromised)","ws":"WS-DC01 (Domain Controller!)","desc":"40 servers accessed using stolen NTLM hash — Mimikatz detected","mitre":"T1550.002 · T1021","steps":[{"signal":"hour_zscore","label":"Login at 2:45 AM — 6.7σ from normal","score":0.13,"delay":0.7},{"signal":"new_device","label":"Logged into DC01 — never done before","score":0.26,"delay":0.8},{"signal":"malicious_process","label":"mimikatz.exe detected on DC01!","score":0.42,"delay":0.9},{"signal":"privilege_change","label":"Account added to Domain Admins","score":0.55,"delay":0.8},{"signal":"new_domain_group","label":"New group membership: Domain Admins","score":0.64,"delay":0.7},{"signal":"simultaneous_ip","label":"Simultaneous session from two hosts","score":0.73,"delay":0.8},{"signal":"lateral_movement","label":"40 servers accessed in 1 hour","score":0.85,"delay":0.9},{"signal":"login_volume_ratio","label":"Resource access 6× above baseline","score":0.93,"delay":0.8}],"actions":["Isolate karim's workstation from network","Reset all Kerberos tickets (krbtgt)","Remove account from Domain Admins","Audit which 40 servers were accessed","Check for data exfiltration","Run full AD security audit"]}
}

def run_simulation(scenario_key):
    s = SCENARIOS[scenario_key]
    with sim_lock:
        sim_state.update({"running":True,"step":0,"score":0.0,"signals":{},"scenario":scenario_key,"log":[]})
    for i,step in enumerate(s["steps"]):
        time.sleep(step["delay"])
        with sim_lock:
            sim_state["step"]=i+1; sim_state["score"]=step["score"]
            sim_state["signals"][step["signal"]]=step["score"]
            sim_state["log"].append({"time":time.strftime("%H:%M:%S"),"label":step["label"],"score":step["score"]})
    with sim_lock:
        sim_state["running"]=False

# ── Pipeline refresh state ────────────────────────────────────────────────────
refresh_state = {"running":False,"step":0,"total":6,"label":"","error":None,"done":False}
PIPELINE_STEPS = [
    ("step1_generate_data.py",       "Generating synthetic telemetry data..."),
    ("step2_build_personas.py",      "Building user persona baselines..."),
    ("step3_feature_engineering.py", "Computing 15 deviation signals..."),
    ("step4_train_and_score.py",     "Training Isolation Forest & scoring..."),
    ("step5_visualise.py",           "Generating charts..."),
    ("step6_root_cause_analysis.py", "Running Root Cause Analysis..."),
]
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

def run_pipeline():
    global refresh_state
    refresh_state = {"running":True,"step":0,"total":len(PIPELINE_STEPS),"label":"Starting pipeline...","error":None,"done":False}
    try:
        for i,(script,label) in enumerate(PIPELINE_STEPS,1):
            refresh_state["step"]=i; refresh_state["label"]=label
            result=subprocess.run([sys.executable,script],capture_output=True,cwd=BASE_DIR)
            if result.returncode!=0:
                err=result.stderr.decode("utf-8","replace")[:300]
                refresh_state.update({"error":f"Error in {script}: {err}","running":False})
                return
        refresh_state.update({"done":True,"running":False,"label":"Pipeline complete! Data refreshed."})
    except Exception as e:
        refresh_state.update({"error":str(e),"running":False})

# ── Live Event Injection ──────────────────────────────────────────────────────
injected_ids = []  # track injected row timestamps for undo

INJECT_TEMPLATES = {
    "credential_theft": {
        "scenario":"Z_INJECTED_credential_theft","user":"hacker.external@insomea.com",
        "ip_address":"185.234.72.99","workstation":"UNKNOWN-RU-PC",
        "hour_zscore":"11.2","new_country":"1","auth_downgrade":"1","weekend_anomaly":"1",
        "login_volume_ratio":"9.5","lateral_movement":"9.1","failed_login_ratio":"120.0",
        "new_device":"1","unknown_ip":"1","ip_reputation":"0.97","ip_blacklisted":"1",
        "simultaneous_ip":"1","privilege_change":"1","new_domain_group":"1","malicious_process":"1",
        "anomaly_score":"1.0","severity":"CRITICAL","ground_truth":"attack","is_anomaly":"True",
    },
    "lateral_movement": {
        "scenario":"Z_INJECTED_lateral_movement","user":"karim.mansour@insomea.com",
        "ip_address":"10.0.1.888","workstation":"WS-COMPROMISED-01",
        "hour_zscore":"7.3","new_country":"0","auth_downgrade":"0","weekend_anomaly":"1",
        "login_volume_ratio":"6.2","lateral_movement":"18.4","failed_login_ratio":"5.0",
        "new_device":"1","unknown_ip":"1","ip_reputation":"0.3","ip_blacklisted":"0",
        "simultaneous_ip":"1","privilege_change":"1","new_domain_group":"1","malicious_process":"1",
        "anomaly_score":"0.91","severity":"CRITICAL","ground_truth":"attack","is_anomaly":"True",
    },
    "ransomware": {
        "scenario":"Z_INJECTED_ransomware","user":"yassine.tlili@insomea.com",
        "ip_address":"45.77.66.100","workstation":"UNKNOWN-NL-PC",
        "hour_zscore":"9.8","new_country":"1","auth_downgrade":"1","weekend_anomaly":"1",
        "login_volume_ratio":"12.0","lateral_movement":"22.0","failed_login_ratio":"200.0",
        "new_device":"1","unknown_ip":"1","ip_reputation":"0.99","ip_blacklisted":"1",
        "simultaneous_ip":"1","privilege_change":"1","new_domain_group":"1","malicious_process":"1",
        "anomaly_score":"1.0","severity":"CRITICAL","ground_truth":"attack","is_anomaly":"True",
    },
    "insider_threat": {
        "scenario":"Z_INJECTED_insider_threat","user":"ines.hamdi@insomea.com",
        "ip_address":"10.0.2.111","workstation":"WS-FIN-INES",
        "hour_zscore":"4.1","new_country":"0","auth_downgrade":"0","weekend_anomaly":"1",
        "login_volume_ratio":"3.8","lateral_movement":"5.2","failed_login_ratio":"0.0",
        "new_device":"0","unknown_ip":"0","ip_reputation":"0.1","ip_blacklisted":"0",
        "simultaneous_ip":"0","privilege_change":"1","new_domain_group":"1","malicious_process":"0",
        "anomaly_score":"0.74","severity":"HIGH","ground_truth":"attack","is_anomaly":"True",
    },
    "normal": {
        "scenario":"Z_INJECTED_normal","user":"ahmed.ben.ali@insomea.com",
        "ip_address":"10.0.1.202","workstation":"WS-IT-AHMED",
        "hour_zscore":"0.3","new_country":"0","auth_downgrade":"0","weekend_anomaly":"0",
        "login_volume_ratio":"1.1","lateral_movement":"1.0","failed_login_ratio":"0.0",
        "new_device":"0","unknown_ip":"0","ip_reputation":"0.0","ip_blacklisted":"0",
        "simultaneous_ip":"0","privilege_change":"0","new_domain_group":"0","malicious_process":"0",
        "anomaly_score":"0.02","severity":"LOW","ground_truth":"normal","is_anomaly":"False",
    },
}

CSV_PATH = os.path.join(BASE_DIR,"data","scored_results.csv")
CSV_COLS = ["scenario","user","ip_address","workstation","hour_zscore","new_country",
            "auth_downgrade","weekend_anomaly","login_volume_ratio","lateral_movement",
            "failed_login_ratio","new_device","unknown_ip","ip_reputation","ip_blacklisted",
            "simultaneous_ip","privilege_change","new_domain_group","malicious_process",
            "anomaly_score","severity","ground_truth","is_anomaly"]

def inject_event(attack_type):
    tmpl = dict(INJECT_TEMPLATES.get(attack_type, INJECT_TEMPLATES["credential_theft"]))
    inject_id = f"INJ_{int(time.time()*1000)}_{random.randint(1000,9999)}"
    tmpl["scenario"] = tmpl["scenario"] + f"_{inject_id[-6:]}"
    # small score variation to make it feel real
    if tmpl["is_anomaly"] == "True":
        score = round(min(1.0, float(tmpl["anomaly_score"]) + random.uniform(-0.04, 0.03)), 3)
        tmpl["anomaly_score"] = str(score)
    with csv_lock:
        rows = read_csv(CSV_PATH)
        rows.append(tmpl)
        with open(CSV_PATH,"w",newline="",encoding="utf-8") as f:
            w = csv.DictWriter(f,fieldnames=CSV_COLS,extrasaction="ignore")
            w.writeheader(); w.writerows(rows)
        injected_ids.append(tmpl["scenario"])
    return tmpl

def undo_inject():
    with csv_lock:
        if not injected_ids: return False
        last_id = injected_ids[-1]
        rows = read_csv(CSV_PATH)
        rows = [r for r in rows if r.get("scenario") != last_id]
        with open(CSV_PATH,"w",newline="",encoding="utf-8") as f:
            w = csv.DictWriter(f,fieldnames=CSV_COLS,extrasaction="ignore")
            w.writeheader(); w.writerows(rows)
        injected_ids.pop()
    return True

# ── Alert Acknowledgment ─────────────────────────────────────────────────────
ACK_PATH = os.path.join(BASE_DIR,"data","ack_state.json")
_ack_state = {}  # {"user::scenario": {status, analyst, timestamp, note}}

def _load_ack():
    global _ack_state
    if os.path.exists(ACK_PATH):
        with open(ACK_PATH,encoding="utf-8") as f:
            _ack_state = json.load(f)

def _save_ack():
    with open(ACK_PATH,"w",encoding="utf-8") as f:
        json.dump(_ack_state,f,indent=2)

def set_ack(user, scenario, status, analyst="SOC Analyst", note=""):
    key = f"{user}::{scenario}"
    if status == "CLEAR":
        _ack_state.pop(key,None)
    else:
        _ack_state[key] = {
            "status":    status,    # CONFIRMED | INVESTIGATING | FALSE_POSITIVE
            "analyst":   analyst,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "user":      user,
            "scenario":  scenario,
            "note":      note,
        }
    _save_ack()

_load_ack()  # load on startup

def read_csv(path):
    if not os.path.exists(path): return []
    with open(path,newline="",encoding="utf-8") as f: return list(csv.DictReader(f))

def get_heatmap_data(baseline):
    """Aggregate baseline by day-of-week × hour for the heatmap (7×24 grid)."""
    DAYS = ["Mon","Tue","Wed","Thu","Fri","Sat","Sun"]
    # grid[day][hour] = {"normal":n, "attack":n}
    grid = [[{"normal":0,"attack":0} for _ in range(24)] for _ in range(7)]
    for row in baseline:
        ts = row.get("timestamp","")
        try:
            import datetime
            dt = datetime.datetime.fromisoformat(ts)
            dow = dt.weekday()          # 0=Mon … 6=Sun
            hour = dt.hour              # 0-23
        except Exception:
            continue
        cell = grid[dow][hour]
        if row.get("scenario","normal") == "normal":
            cell["normal"] += 1
        else:
            cell["attack"] += 1
    # flatten to list of {day, hour, normal, attack, total}
    out = []
    for d,day in enumerate(DAYS):
        for h in range(24):
            c = grid[d][h]
            out.append({"day":day,"dow":d,"hour":h,
                        "normal":c["normal"],"attack":c["attack"],
                        "total":c["normal"]+c["attack"]})
    return out

def get_chart_data(baseline):
    """Aggregate baseline_60days.csv by date for the temporal chart."""
    daily = defaultdict(lambda:{"normal":0,"attack":0})
    for row in baseline:
        date = (row.get("timestamp","")[:10]) or "unknown"
        if row.get("scenario","normal")=="normal":
            daily[date]["normal"]+=1
        else:
            daily[date]["attack"]+=1
    return [{"date":k,"normal":v["normal"],"attack":v["attack"]} for k,v in sorted(daily.items())]

def get_data():
    scored=read_csv("data/scored_results.csv")
    vm_events=read_csv("vm_logs/vm_attack_results.csv")
    personas=read_csv("data/personas.csv")
    baseline=read_csv("data/baseline_60days.csv")
    alerts=[r for r in scored if float(r.get("anomaly_score",0))>=0.4]
    rca=[]
    if os.path.exists("data/rca_report.json"):
        with open("data/rca_report.json",encoding="utf-8") as f: rca=json.load(f)
    # Detection rate: attacks correctly detected / total real attacks
    total_attacks=sum(1 for r in scored if r.get("ground_truth","attack")!="normal" and r.get("is_anomaly","True")!="False")
    detected=sum(1 for r in scored if float(r.get("anomaly_score",0))>=0.4 and r.get("is_anomaly","True")!="False")
    false_pos=sum(1 for r in scored if float(r.get("anomaly_score",0))>=0.4 and r.get("is_anomaly","False")=="False")
    detection_rate=round((detected/total_attacks*100) if total_attacks>0 else 0)
    chart_data=get_chart_data(baseline)
    heatmap_data=get_heatmap_data(baseline)
    return {"scored":scored,"personas":personas,"alerts":alerts,"rca":rca,"baseline":baseline,"vm_events":vm_events,
            "total":len(scored),"critical":sum(1 for r in scored if float(r.get("anomaly_score",0))>=0.8),
            "high_med":sum(1 for r in scored if 0.4<=float(r.get("anomaly_score",0))<0.8),
            "low":sum(1 for r in scored if float(r.get("anomaly_score",0))<0.4),
            "detection_rate":detection_rate,"false_positives":false_pos,"total_attacks":total_attacks,
            "heatmap_data":heatmap_data,
            "chart_data":chart_data,
            "ack_state":_ack_state}

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def send_json(self,data,code=200):
        body=json.dumps(data,default=str).encode()
        self.send_response(code); self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",len(body)); self.send_header("Access-Control-Allow-Origin","*")
        self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        length=int(self.headers.get("Content-Length",0))
        body=json.loads(self.rfile.read(length)) if length else {}
        if self.path=="/api/simulate":
            if not sim_state["running"]:
                threading.Thread(target=run_simulation,args=(body.get("scenario","credential"),),daemon=True).start()
            self.send_json({"ok":True})
        elif self.path=="/api/reset":
            reset_sim_state(); self.send_json({"ok":True})
        elif self.path=="/api/refresh":
            if not refresh_state["running"]:
                threading.Thread(target=run_pipeline,daemon=True).start()
            self.send_json({"ok":True})
        elif self.path=="/api/inject":
            attack_type=body.get("type","credential_theft")
            event=inject_event(attack_type)
            self.send_json({"ok":True,"event":event,"injected_count":len(injected_ids)})
        elif self.path=="/api/undo":
            ok=undo_inject()
            self.send_json({"ok":ok,"injected_count":len(injected_ids)})
        elif self.path=="/api/ack":
            set_ack(body.get("user",""),body.get("scenario",""),
                    body.get("status","CONFIRMED"),body.get("analyst","SOC Analyst"),
                    body.get("note",""))
            self.send_json({"ok":True,"ack_state":_ack_state})
    def do_GET(self):
        if self.path=="/api/data": self.send_json(get_data())
        elif self.path=="/api/sim_state":
            with sim_lock: self.send_json(dict(sim_state))
        elif self.path=="/api/refresh_status": self.send_json(refresh_state)
        elif self.path in ("/","/index.html"):
            body=HTML.encode(); self.send_response(200)
            self.send_header("Content-Type","text/html; charset=utf-8")
            self.send_header("Cache-Control","no-store, no-cache, must-revalidate")
            self.send_header("Pragma","no-cache")
            self.send_header("Content-Length",len(body)); self.end_headers(); self.wfile.write(body)
        else: self.send_response(404); self.end_headers()

HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>AIOps SOC v5 — Insomea</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
:root{
  /* LogicMonitor-inspired palette */
  --bg:#04091c;--surf:#070f26;--surf2:#0a142f;
  --b1:#111e3a;--b2:#182848;--b3:#1e3260;
  --t1:#f5f8ff;--t2:#c2d0e8;--t3:#6a88b0;--t4:#375070;
  /* Blue CTAs (LM bright blue) */
  --blue:#1e50e2;--blue2:#4a7aff;--blue-d:rgba(30,80,226,.12);--blue-b:rgba(30,80,226,.28);
  /* Yellow accent (LM signature yellow) */
  --gold:#f4c842;--gold2:#fde47a;--gold-d:rgba(244,200,66,.1);--gold-b:rgba(244,200,66,.25);
  /* Semantic */
  --green:#10b981;--green-d:rgba(16,185,129,.1);--green-b:rgba(16,185,129,.22);
  --red:#f43f5e;--red-d:rgba(244,63,94,.1);--red-b:rgba(244,63,94,.22);
  --orange:#f97316;--orange-d:rgba(249,115,22,.1);
  --yellow:#f4c842;--yellow-d:rgba(244,200,66,.1);
  --mono:'JetBrains Mono',monospace;--sans:'Inter',sans-serif;
  --radius:10px;--radius-sm:7px;
  --shadow:0 2px 8px rgba(0,0,0,.5),0 8px 24px rgba(0,0,0,.35);
  --glow:0 0 0 1px rgba(244,200,66,.15),0 4px 20px rgba(244,200,66,.06);
}
*{box-sizing:border-box;margin:0;padding:0;}
body{background:var(--bg);color:var(--t2);font-family:var(--sans);min-height:100vh;font-size:13px;-webkit-font-smoothing:antialiased;}

/* ── Top bar ── */
.topbar{display:flex;align-items:center;justify-content:space-between;padding:0 28px;height:58px;background:var(--surf);border-bottom:1px solid var(--b1);position:sticky;top:0;z-index:100;}
.logo{display:flex;align-items:center;gap:11px;}
.logo-mark{width:32px;height:32px;border-radius:8px;background:linear-gradient(135deg,#0c2d9e,#1e50e2);display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:800;color:#fff;letter-spacing:-.5px;box-shadow:0 2px 10px rgba(30,80,226,.5);}
.logo-text{font-size:15px;font-weight:700;color:var(--t1);letter-spacing:-.3px;}
.logo-text span{color:var(--gold);}
.logo-sub{font-size:9px;color:var(--t4);font-family:var(--mono);margin-left:9px;letter-spacing:.3px;border-left:1px solid var(--b2);padding-left:9px;}
.topbar-right{display:flex;align-items:center;gap:14px;}
.clock{font-size:10px;color:var(--t3);font-family:var(--mono);letter-spacing:.3px;}
.live-pill{display:flex;align-items:center;gap:5px;background:rgba(16,185,129,.08);border:1px solid rgba(16,185,129,.2);border-radius:20px;padding:4px 12px;}
.ldot{width:5px;height:5px;border-radius:50%;background:var(--green);animation:blink 1.5s infinite;}
@keyframes blink{0%,100%{opacity:1;box-shadow:0 0 5px var(--green)}50%{opacity:.3;box-shadow:none}}
.ltxt{font-size:9px;font-weight:600;color:var(--green);letter-spacing:.6px;text-transform:uppercase;}

/* ── Nav ── */
.nav{display:flex;background:var(--bg);border-bottom:1px solid var(--b1);padding:0 28px;gap:0;position:relative;z-index:200;}
.nav-wrap{overflow-x:auto;display:flex;scrollbar-width:none;}
.nav-wrap::-webkit-scrollbar{display:none;}
.tab{padding:13px 16px;font-size:11px;font-weight:500;color:var(--t3);cursor:pointer;border-bottom:2px solid transparent;transition:color .15s,border-color .15s;white-space:nowrap;letter-spacing:.1px;}
.tab:hover{color:var(--t1);}
.tab.active{color:var(--gold);border-bottom-color:var(--gold);font-weight:600;}
.nav-arrow{font-size:9px;margin-left:4px;opacity:.6;transition:transform .2s;display:inline-block;}
.tab.drop-open .nav-arrow{transform:rotate(180deg);opacity:1;}
.tab.drop-open{color:var(--t1);}
/* ── Nav Dropdown ── */
.has-drop{position:relative;}
.nav-drop{display:none;position:absolute;top:calc(100% + 1px);left:0;min-width:260px;background:var(--surf);border:1px solid var(--b2);border-radius:10px;box-shadow:0 8px 32px rgba(0,0,0,.6),0 2px 8px rgba(0,0,0,.4);z-index:500;padding:8px;animation:dropIn .15s ease;}
@keyframes dropIn{from{opacity:0;transform:translateY(-6px)}to{opacity:1;transform:translateY(0)}}
.nav-drop.show{display:block;}
.nd-header{font-size:9px;font-weight:700;color:var(--t4);text-transform:uppercase;letter-spacing:.8px;padding:6px 10px 8px;font-family:var(--mono);border-bottom:1px solid var(--b1);margin-bottom:6px;}
.nd-item{display:flex;align-items:center;gap:10px;padding:9px 10px;border-radius:7px;cursor:pointer;transition:background .12s;border:1px solid transparent;}
.nd-item:hover{background:var(--surf2);border-color:rgba(244,200,66,.15);}
.nd-item:hover .nd-title{color:var(--t1);}
.nd-icon{width:28px;height:28px;border-radius:7px;display:flex;align-items:center;justify-content:center;font-size:13px;flex-shrink:0;}
.nd-i1{background:rgba(244,200,66,.1);}
.nd-i2{background:rgba(244,63,94,.1);}
.nd-i3{background:rgba(16,185,129,.1);}
.nd-i4{background:rgba(30,80,226,.12);}
.nd-i5{background:rgba(16,185,129,.1);}
.nd-i6{background:rgba(249,115,22,.1);}
.nd-title{font-size:12px;font-weight:600;color:var(--t2);transition:color .12s;}
.nd-sub{font-size:10px;color:var(--t4);font-family:var(--mono);margin-top:1px;}
.nd-arrow-r{font-size:11px;color:var(--t4);margin-left:auto;opacity:0;transition:opacity .12s,transform .12s,color .12s;flex-shrink:0;}
.nd-item:hover .nd-arrow-r{opacity:1;color:var(--gold);transform:translateX(2px);}

/* ── Pages ── */
.page{display:none;padding:20px 28px;flex-direction:column;gap:16px;}
.page.active{display:flex;}
.row2{display:grid;grid-template-columns:1.4fr 1fr;gap:16px;}
.row4{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;}
.row3{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;}

/* ── KPI ── */
.kpi{background:var(--surf);border:1px solid var(--b1);border-radius:var(--radius);padding:18px 16px;position:relative;overflow:hidden;transition:border-color .2s,box-shadow .2s;}
.kpi:hover{border-color:var(--b3);box-shadow:var(--glow);}
.kpi::before{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,var(--kc),transparent);}
.kpi-top{display:flex;align-items:flex-start;justify-content:space-between;margin-bottom:10px;}
.kpi-lbl{font-size:10px;font-weight:600;color:var(--t3);text-transform:uppercase;letter-spacing:.8px;font-family:var(--mono);}
.kpi-chip{font-size:9px;font-weight:600;padding:2px 8px;border-radius:5px;background:var(--ki);color:var(--kc);letter-spacing:.2px;}
.kpi-val{font-size:30px;font-weight:700;color:var(--t1);line-height:1;letter-spacing:-.5px;}
.kpi-sub{font-size:10px;color:var(--t4);margin-top:5px;font-family:var(--mono);}

/* ── Card ── */
.card{background:var(--surf);border:1px solid var(--b1);border-radius:var(--radius);padding:16px;transition:border-color .2s;}
.card:hover{border-color:var(--b2);}
.card-hdr{display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;}
.ctitle{font-size:10px;font-weight:600;color:var(--t3);text-transform:uppercase;letter-spacing:.8px;font-family:var(--mono);}
.cbadge{font-size:9px;font-weight:600;padding:3px 9px;border-radius:5px;letter-spacing:.2px;}
.cb-blue{background:rgba(244,200,66,.1);color:var(--gold2);border:1px solid rgba(244,200,66,.2);}
.cb-red{background:rgba(244,63,94,.1);color:#fb7185;border:1px solid rgba(244,63,94,.2);}
.cb-green{background:rgba(16,185,129,.1);color:#34d399;border:1px solid rgba(16,185,129,.2);}
.cb-orange{background:rgba(249,115,22,.1);color:#fb923c;border:1px solid rgba(249,115,22,.2);}
.cb-yellow{background:rgba(244,200,66,.1);color:var(--gold);border:1px solid rgba(244,200,66,.2);}

/* ── Score rows ── */
.srow{display:flex;align-items:center;gap:9px;padding:7px 0;border-bottom:1px solid rgba(255,255,255,.04);}
.srow:last-child{border-bottom:none;}
.savatar{width:26px;height:26px;border-radius:7px;display:flex;align-items:center;justify-content:center;font-size:8px;font-weight:700;flex-shrink:0;}
.sinfo{flex:1;min-width:0;}
.sname{font-size:11px;font-weight:500;color:var(--t1);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}
.sip{font-size:9px;color:var(--t4);font-family:var(--mono);}
.sbar-w{width:64px;background:var(--b1);border-radius:2px;height:3px;flex-shrink:0;}
.sbar{height:100%;border-radius:2px;}
.sval{font-size:11px;font-weight:600;width:38px;text-align:right;font-family:var(--mono);flex-shrink:0;}
.sbadge{font-size:8px;font-weight:700;padding:2px 7px;border-radius:4px;flex-shrink:0;min-width:46px;text-align:center;font-family:var(--mono);letter-spacing:.3px;}
.bc{background:rgba(244,63,94,.12);color:#fb7185;border:1px solid rgba(244,63,94,.2);}
.bh{background:rgba(249,115,22,.12);color:#fb923c;border:1px solid rgba(249,115,22,.2);}
.bm{background:rgba(234,179,8,.1);color:#fbbf24;border:1px solid rgba(234,179,8,.18);}
.bl{background:rgba(16,185,129,.1);color:#34d399;border:1px solid rgba(16,185,129,.18);}

/* ── Alert feed ── */
.aitem{border-left:2px solid var(--b2);padding:9px 12px;margin-bottom:6px;border-radius:0 8px 8px 0;background:rgba(255,255,255,.015);transition:background .15s;}
.aitem:hover{background:rgba(255,255,255,.025);}
.aitem.ac{border-color:var(--red);background:rgba(244,63,94,.05);}
.aitem.ah{border-color:var(--orange);background:rgba(249,115,22,.04);}
.aitem.am{border-color:var(--yellow);background:rgba(234,179,8,.03);}
.a-top{display:flex;align-items:center;justify-content:space-between;}
.a-user{font-size:11px;font-weight:600;color:var(--t1);font-family:var(--mono);}
.a-score{font-size:11px;font-weight:700;font-family:var(--mono);}
.a-ip{font-size:9px;color:var(--gold);margin-top:3px;font-family:var(--mono);}
.a-desc{font-size:9px;color:var(--t4);font-family:var(--mono);}
.blk-tag{font-size:8px;font-weight:700;background:rgba(244,63,94,.12);color:#fb7185;padding:1px 5px;border-radius:3px;margin-left:4px;border:1px solid rgba(244,63,94,.2);}

/* ── MITRE grid ── */
.mitre-grid{display:grid;grid-template-columns:repeat(5,1fr);gap:6px;}
.mc{background:var(--surf2);border:1px solid var(--b1);border-radius:6px;padding:8px 6px;text-align:center;transition:border-color .15s;}
.mc.cov{background:rgba(59,130,246,.07);border-color:rgba(59,130,246,.25);}
.mc.par{background:rgba(234,179,8,.06);border-color:rgba(234,179,8,.2);}
.mc-id{font-size:7px;color:var(--t4);font-family:var(--mono);margin-bottom:3px;}
.mc-name{font-size:8px;font-weight:500;color:var(--t3);line-height:1.3;}
.mc.cov .mc-name{color:var(--blue2);}
.mc.par .mc-name{color:var(--yellow);}
.mitre-legend{display:flex;gap:14px;margin-top:9px;}
.ml-item{display:flex;align-items:center;gap:5px;font-size:9px;color:var(--t4);}
.ml-dot{width:8px;height:8px;border-radius:2px;}

/* ── Collapsible sections ── */
.section{background:var(--surf);border:1px solid var(--b1);border-radius:var(--radius);overflow:hidden;transition:border-color .2s;}
.section:hover{border-color:var(--b2);}
.sec-hdr{display:flex;align-items:center;justify-content:space-between;padding:14px 18px;cursor:pointer;transition:background .15s;user-select:none;}
.sec-hdr:hover{background:rgba(255,255,255,.02);}
.sec-left{display:flex;align-items:center;gap:12px;}
.sec-icon{width:34px;height:34px;border-radius:8px;display:flex;align-items:center;justify-content:center;flex-shrink:0;}
.sec-title{font-size:13px;font-weight:600;color:var(--t1);letter-spacing:-.1px;}
.sec-sub{font-size:9px;color:var(--t4);font-family:var(--mono);margin-top:2px;letter-spacing:.1px;}
.sec-right{display:flex;align-items:center;gap:9px;}
.sec-count{font-size:9px;font-weight:600;padding:3px 10px;border-radius:5px;letter-spacing:.2px;}
.expand-btn{display:flex;align-items:center;gap:5px;font-size:10px;font-weight:600;color:var(--gold);background:rgba(244,200,66,.08);border:1px solid rgba(244,200,66,.22);border-radius:6px;padding:5px 12px;cursor:pointer;transition:all .15s;letter-spacing:.1px;}
.expand-btn:hover{background:rgba(244,200,66,.15);border-color:rgba(244,200,66,.4);}
.arr{font-size:9px;transition:transform .3s;}
.arr.open{transform:rotate(180deg);}
.sec-body{max-height:0;overflow:hidden;transition:max-height .4s ease;border-top:0px solid var(--b1);}
.sec-body.open{max-height:520px;overflow-y:auto;border-top:1px solid var(--b1);}
.sec-body.open::-webkit-scrollbar{width:5px;}
.sec-body.open::-webkit-scrollbar-track{background:transparent;}
.sec-body.open::-webkit-scrollbar-thumb{background:var(--b2);border-radius:3px;}
.sec-body.open::-webkit-scrollbar-thumb:hover{background:var(--b3);}
.sec-inner{padding:16px;max-height:460px;overflow-y:auto;}

/* ── RCA ── */
.rca-card{background:var(--surf2);border:1px solid var(--b1);border-radius:var(--radius-sm);padding:14px;margin-bottom:10px;transition:border-color .15s;}
.rca-card:last-child{margin-bottom:0;}
.rca-card.rc{border-color:rgba(244,63,94,.2);}
.rca-card.rh{border-color:rgba(234,107,44,.22);}
.rca-card.rm{border-color:rgba(212,160,23,.18);}
.rca-hdr{display:flex;align-items:flex-start;justify-content:space-between;margin-bottom:8px;}
.rca-user{font-size:12px;font-weight:600;color:var(--t1);font-family:var(--mono);}
.rca-meta{font-size:9px;color:var(--blue);font-family:var(--mono);margin-top:2px;}
.rca-score{font-size:22px;font-weight:700;font-family:var(--mono);}
.rca-pattern{font-size:11px;color:var(--t3);margin-bottom:4px;}
.rca-mitre{font-size:9px;font-family:var(--mono);color:var(--t4);background:var(--b1);padding:2px 7px;border-radius:4px;display:inline-block;margin-bottom:8px;}
.rca-ctx{font-size:9px;padding:5px 9px;border-radius:0 5px 5px 0;margin-bottom:5px;font-family:var(--mono);}
.rca-ctx.ip{background:rgba(229,62,62,.06);color:var(--red);border-left:2px solid var(--red);}
.rca-ctx.dom{background:rgba(234,107,44,.06);color:var(--orange);border-left:2px solid var(--orange);}
.chain-item{display:flex;gap:7px;margin-bottom:4px;font-size:10px;}
.chain-n{color:var(--t4);font-family:var(--mono);flex-shrink:0;width:16px;}
.chain-l{color:var(--t3);}
.chain-r{color:var(--t4);font-style:italic;}

/* ── Persona table ── */
.ptable{width:100%;border-collapse:collapse;font-size:11px;font-family:var(--mono);}
.ptable th{color:var(--t4);text-align:left;padding:7px 9px;border-bottom:1px solid rgba(255,255,255,.06);font-size:9px;text-transform:uppercase;letter-spacing:.6px;}
.ptable td{padding:8px 9px;border-bottom:1px solid rgba(255,255,255,.04);color:var(--t2);}
.ptable tr:last-child td{border-bottom:none;}
.ptable tr:hover td{background:rgba(255,255,255,.025);}
.dept-tag{font-size:9px;font-weight:600;padding:1px 6px;border-radius:3px;}

/* ── Timeline ── */
.timeline{position:relative;padding-left:26px;}
.timeline::before{content:'';position:absolute;left:7px;top:6px;bottom:6px;width:1px;background:var(--b2);}
.tl-item{position:relative;margin-bottom:16px;}
.tl-dot{position:absolute;left:-20px;top:3px;width:9px;height:9px;border-radius:50%;border:2px solid var(--b2);background:var(--bg);}
.tl-dot.critical{border-color:var(--red);background:var(--red);}
.tl-dot.high{border-color:var(--orange);background:var(--orange);}
.tl-dot.medium{border-color:var(--yellow);background:var(--yellow);}
.tl-dot.normal{border-color:var(--green);background:var(--green);}
.tl-scen{font-size:9px;font-family:var(--mono);color:var(--t4);margin-bottom:2px;}
.tl-title{font-size:13px;font-weight:600;margin-bottom:2px;}
.tl-user{font-size:10px;color:var(--blue);font-family:var(--mono);margin-bottom:4px;}
.tl-signals{display:flex;gap:5px;flex-wrap:wrap;margin-bottom:4px;}
.tl-sig{font-size:9px;font-family:var(--mono);padding:2px 7px;border-radius:4px;background:var(--b1);color:var(--t4);}
.tl-sig.fired{background:var(--red-d);color:var(--red);}
.tl-mttd{font-size:10px;font-family:var(--mono);color:var(--green);}
.mttd-banner{margin-top:14px;padding:11px 14px;background:rgba(244,200,66,.07);border:1px solid rgba(244,200,66,.2);border-radius:8px;font-family:var(--mono);font-size:11px;color:var(--gold);}

/* ── Comparison ── */
.comp-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;}
.comp-card{background:var(--surf2);border:1px solid var(--b1);border-radius:9px;padding:14px;}
.comp-card.normal{border-color:rgba(34,197,94,.25);}
.comp-card.attack{border-color:rgba(229,62,62,.3);}
.comp-hdr{display:flex;align-items:center;justify-content:space-between;margin-bottom:11px;}
.comp-title{font-size:13px;font-weight:700;}
.comp-title.n{color:var(--green);}
.comp-title.a{color:var(--red);}
.comp-row{display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid var(--b1);font-size:10px;}
.comp-row:last-child{border-bottom:none;}
.comp-lbl{color:var(--t4);font-family:var(--mono);}
.comp-vn{color:var(--green);font-family:var(--mono);font-weight:600;}
.comp-va{color:var(--red);font-family:var(--mono);font-weight:600;}
.comp-vok{color:var(--green);font-family:var(--mono);font-weight:600;}
.comp-score-box{text-align:center;padding:11px;margin-top:10px;border-radius:8px;}
.comp-score-box.n{background:var(--green-d);}
.comp-score-box.a{background:var(--red-d);}
.comp-score-num{font-size:26px;font-weight:700;font-family:var(--mono);}
.comp-score-lbl{font-size:10px;font-family:var(--mono);margin-top:2px;}
.user-select{width:100%;padding:8px 12px;margin-bottom:14px;background:var(--surf2);border:1px solid var(--b2);border-radius:7px;color:var(--t2);font-family:var(--mono);font-size:11px;cursor:pointer;outline:none;}
.user-select:focus{border-color:var(--blue);}

/* ── Risk scores ── */
.risk-summary{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;}
.rs-card{background:var(--surf);border:1px solid var(--b1);border-radius:9px;padding:12px;text-align:center;}
.rs-num{font-size:26px;font-weight:700;font-family:var(--mono);}
.rs-lbl{font-size:9px;color:var(--t4);text-transform:uppercase;letter-spacing:.5px;margin-top:3px;font-family:var(--mono);}
.dept-filter{display:flex;gap:7px;flex-wrap:wrap;}
.dept-btn{padding:5px 13px;border-radius:6px;border:1px solid var(--b2);background:transparent;color:var(--t4);font-family:var(--mono);font-size:10px;cursor:pointer;transition:all .15s;}
.dept-btn:hover{border-color:var(--blue);color:var(--blue);}
.dept-btn.active{border-color:var(--blue);background:var(--blue-d);color:var(--blue);}
.risk-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(265px,1fr));gap:11px;}
.risk-card{background:var(--surf2);border:1px solid var(--b1);border-radius:9px;padding:13px;transition:transform .2s,border-color .2s;}
.risk-card:hover{transform:translateY(-2px);border-color:var(--blue);}
.risk-card.rc{border-color:rgba(229,62,62,.25);}
.risk-card.rh{border-color:rgba(234,107,44,.25);}
.risk-card.rm{border-color:rgba(212,160,23,.2);}
.risk-hdr{display:flex;align-items:flex-start;justify-content:space-between;margin-bottom:8px;}
.risk-name{font-size:12px;font-weight:600;color:var(--t1);}
.risk-meta{font-size:9px;color:var(--t4);font-family:var(--mono);margin-top:2px;}
.risk-score-num{font-size:19px;font-weight:700;font-family:var(--mono);}
.risk-bar-w{background:var(--b1);border-radius:2px;height:4px;margin-bottom:8px;overflow:hidden;}
.risk-bar{height:100%;border-radius:2px;}
.risk-tags{display:flex;gap:5px;flex-wrap:wrap;}
.rtag{font-size:9px;font-family:var(--mono);padding:2px 6px;border-radius:3px;background:var(--b1);color:var(--t4);}
.rtag.danger{background:var(--red-d);color:var(--red);}
.rtag.ok{background:var(--green-d);color:var(--green);}

/* ── Simulation ── */
.sim-wrap{background:var(--surf);border:1px solid var(--b1);border-radius:9px;padding:20px;}
.sim-wrap.active{border-color:rgba(229,62,62,.4);box-shadow:0 0 25px rgba(229,62,62,.15);animation:bpulse 1.5s ease-in-out infinite;}
@keyframes bpulse{0%,100%{box-shadow:0 0 15px rgba(229,62,62,.12)}50%{box-shadow:0 0 35px rgba(229,62,62,.28)}}
.sim-hdr{display:flex;align-items:center;justify-content:space-between;margin-bottom:15px;}
.sim-ht{font-size:9px;font-weight:600;letter-spacing:1.2px;color:var(--t4);text-transform:uppercase;font-family:var(--mono);}
.sim-badge{font-size:10px;font-family:var(--mono);font-weight:700;padding:3px 10px;border-radius:5px;background:var(--blue-d);color:var(--blue);}
.sim-badge.run{background:var(--red-d);color:var(--red);animation:blink2 .8s step-end infinite;}
@keyframes blink2{0%,100%{opacity:1}50%{opacity:0}}
.scen-row{display:flex;gap:10px;margin-bottom:15px;flex-wrap:wrap;}
.scen-btn{flex:1;min-width:140px;padding:11px 13px;border-radius:8px;border:1px solid var(--b2);background:rgba(255,255,255,.02);color:var(--t2);font-family:var(--sans);font-size:12px;font-weight:500;cursor:pointer;transition:all .15s;text-align:left;}
.scen-btn:hover{border-color:var(--blue);background:var(--blue-d);}
.scen-btn.sel{border-color:var(--blue);background:var(--blue-d);color:var(--t1);}
.scen-icon{font-size:16px;display:block;margin-bottom:4px;}
.scen-sub{font-size:9px;color:var(--t4);font-family:var(--mono);margin-top:2px;display:block;}
.sim-body{display:grid;grid-template-columns:115px 1fr;gap:16px;margin-bottom:14px;}
.ring{width:108px;height:108px;border-radius:50%;border:3px solid var(--b2);display:flex;align-items:center;justify-content:center;flex-direction:column;transition:all .5s;}
.ring.danger{border-color:var(--red);}
.ring.warn{border-color:var(--orange);}
.ring.caut{border-color:var(--yellow);}
.ring.safe{border-color:var(--green);}
.ring-num{font-size:26px;font-weight:700;font-family:var(--mono);transition:color .5s;}
.ring-lbl{font-size:9px;color:var(--t4);font-family:var(--mono);}
.sim-name{font-size:14px;font-weight:700;color:var(--t1);margin-bottom:3px;}
.sim-user{font-family:var(--mono);font-size:11px;color:var(--blue);margin-bottom:2px;}
.sim-ip{font-family:var(--mono);font-size:10px;color:var(--t4);margin-bottom:3px;}
.sim-desc{font-size:11px;color:var(--t4);margin-bottom:5px;}
.sim-mitre{font-family:var(--mono);font-size:9px;color:var(--t4);background:var(--b1);padding:2px 7px;border-radius:4px;display:inline-block;}
.prog-w{background:var(--b1);border-radius:2px;height:4px;margin-bottom:13px;overflow:hidden;}
.prog-b{height:100%;border-radius:2px;background:var(--blue);transition:width .8s,background .5s;}
.sig-grid{display:grid;grid-template-columns:1fr 1fr 1fr;gap:5px;margin-bottom:13px;}
.sig-item{display:flex;align-items:center;gap:7px;padding:6px 9px;border-radius:6px;border:1px solid var(--b1);background:rgba(255,255,255,.01);transition:all .3s;}
.sig-item.fired{border-color:rgba(229,62,62,.3);background:rgba(229,62,62,.04);}
.sig-dot{width:6px;height:6px;border-radius:50%;background:var(--b2);flex-shrink:0;transition:all .3s;}
.sig-dot.fired{background:var(--red);}
.sig-name{font-family:var(--mono);font-size:9px;color:var(--t4);}
.sig-name.fired{color:var(--t1);}
.elog{background:var(--bg);border:1px solid var(--b1);border-radius:7px;padding:10px;max-height:120px;overflow-y:auto;font-family:var(--mono);font-size:10px;margin-bottom:13px;}
.eline{display:flex;gap:10px;margin-bottom:4px;animation:fi .3s ease;}
@keyframes fi{from{opacity:0;transform:translateY(2px)}to{opacity:1;transform:translateY(0)}}
.et{color:var(--t4);flex-shrink:0;}.el{color:var(--t2);}.es{color:var(--red);flex-shrink:0;}
.act-wrap{display:none;margin-bottom:13px;}
.act-wrap.vis{display:block;}
.act-title{font-size:9px;font-weight:600;letter-spacing:1px;color:var(--red);text-transform:uppercase;font-family:var(--mono);margin-bottom:7px;}
.act-item{display:flex;align-items:flex-start;gap:8px;padding:6px 0;border-bottom:1px solid var(--b1);font-size:11px;color:var(--t2);}
.act-item:last-child{border-bottom:none;}
.act-n{color:var(--red);font-family:var(--mono);font-weight:600;flex-shrink:0;min-width:20px;}
.sim-ctrl{display:flex;gap:10px;}
.launch-btn{flex:1;padding:11px 20px;border-radius:8px;border:none;background:#c0392b;color:#fff;font-family:var(--sans);font-size:13px;font-weight:600;cursor:pointer;transition:all .2s;}
.launch-btn:hover{background:#e53e3e;transform:translateY(-1px);}
.launch-btn:disabled{opacity:.4;cursor:not-allowed;transform:none;}
.reset-btn{padding:11px 16px;border-radius:8px;border:1px solid var(--b2);background:transparent;color:var(--t4);font-family:var(--sans);font-size:12px;cursor:pointer;transition:all .2s;}
.reset-btn:hover{border-color:var(--t3);color:var(--t3);}

/* ── Bottom stats ── */
.stat{background:var(--surf);border:1px solid var(--b1);border-radius:var(--radius);padding:16px;text-align:center;transition:border-color .2s;}
.stat:hover{border-color:var(--b2);}
.stat-num{font-size:26px;font-weight:700;font-family:var(--mono);letter-spacing:-.5px;}
.stat-lbl{font-size:9px;color:var(--t4);text-transform:uppercase;letter-spacing:.7px;margin-top:5px;font-family:var(--mono);}
.stat-sub{font-size:9px;color:var(--t4);margin-top:3px;font-family:var(--mono);}
/* ── Alert Banner ── */
.alert-banner{display:none;position:fixed;top:0;left:0;right:0;z-index:9999;background:linear-gradient(90deg,#4c0519,#7f1d1d,#4c0519);padding:11px 28px;align-items:center;justify-content:space-between;border-bottom:1px solid rgba(244,63,94,.4);animation:banner-pulse 2s ease-in-out infinite;}
@keyframes banner-pulse{0%,100%{background:linear-gradient(90deg,#4c0519,#7f1d1d,#4c0519)}50%{background:linear-gradient(90deg,#7f1d1d,#991b1b,#7f1d1d)}}
.alert-banner.show{display:flex;}
.alert-banner-left{display:flex;align-items:center;gap:14px;}
.alert-blink{font-size:16px;animation:blink 0.7s step-end infinite;}
.alert-banner-title{font-size:13px;font-weight:700;color:#fecdd3;font-family:var(--mono);}
.alert-banner-sub{font-size:10px;color:rgba(254,205,211,.7);font-family:var(--mono);margin-top:2px;}
.alert-banner-score{font-size:22px;font-weight:700;color:#fecdd3;font-family:var(--mono);}
.alert-close{background:rgba(244,63,94,.2);border:1px solid rgba(244,63,94,.3);color:#fecdd3;padding:5px 12px;border-radius:6px;cursor:pointer;font-family:var(--mono);font-size:10px;}
.alert-close:hover{background:rgba(244,63,94,.35);}
/* ── VM Monitor ── */
.vm-panel{background:var(--surf);border:1px solid rgba(244,63,94,.25);border-radius:var(--radius);padding:14px;animation:vm-pulse 2.5s ease-in-out infinite;}
@keyframes vm-pulse{0%,100%{border-color:rgba(244,63,94,.2)}50%{border-color:rgba(244,63,94,.5)}}
.vm-hdr{display:flex;align-items:center;justify-content:space-between;margin-bottom:12px;}
.vm-title{font-size:10px;font-weight:600;color:var(--red);text-transform:uppercase;letter-spacing:.7px;font-family:var(--mono);}
.vm-score-big{font-size:32px;font-weight:700;font-family:var(--mono);text-align:center;padding:10px;border-radius:8px;margin-bottom:10px;}
.vm-features{display:grid;grid-template-columns:1fr 1fr;gap:4px;margin-bottom:10px;}
.vm-feat{display:flex;justify-content:space-between;padding:4px 8px;border-radius:4px;font-size:9px;font-family:var(--mono);}
.vm-feat.fired{background:rgba(244,63,94,.1);color:#fb7185;}
.vm-feat.normal{background:var(--b1);color:var(--t4);}
/* ── VM page grid ── */
.vm-kpi-row{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;}
.vm-table{width:100%;border-collapse:collapse;font-size:11px;font-family:var(--mono);}
.vm-table th{color:var(--t4);text-align:left;padding:8px 10px;border-bottom:1px solid var(--b1);font-size:9px;text-transform:uppercase;letter-spacing:.5px;}
.vm-table td{padding:9px 10px;border-bottom:1px solid rgba(255,255,255,.04);color:var(--t2);}
.vm-table tr:last-child td{border-bottom:none;}
.vm-table tr:hover td{background:rgba(255,255,255,.025);}
/* ── Topbar attack pill ── */
.attack-pill{display:none;align-items:center;gap:7px;background:rgba(244,63,94,.1);border:1px solid rgba(244,63,94,.35);border-radius:20px;padding:4px 13px;cursor:pointer;animation:pill-glow 1.5s ease-in-out infinite;}
@keyframes pill-glow{0%,100%{border-color:rgba(244,63,94,.35);box-shadow:none}50%{border-color:rgba(244,63,94,.8);box-shadow:0 0 12px rgba(244,63,94,.2)}}
.attack-pill.show{display:flex;}
.pill-dot{width:7px;height:7px;border-radius:50%;background:var(--red);animation:blink .7s step-end infinite;}
.pill-txt{font-size:10px;font-weight:700;color:#fb7185;font-family:var(--mono);letter-spacing:.3px;white-space:nowrap;}
.pill-score{font-size:10px;font-weight:700;color:#fecdd3;font-family:var(--mono);background:rgba(244,63,94,.25);border:1px solid rgba(244,63,94,.3);border-radius:4px;padding:1px 7px;}
/* ── Refresh overlay ── */
.refresh-overlay{display:none;position:fixed;inset:0;z-index:9998;background:rgba(10,16,26,.88);align-items:center;justify-content:center;flex-direction:column;gap:18px;}
.refresh-overlay.show{display:flex;}
.refresh-box{background:var(--surf);border:1px solid var(--b2);border-radius:12px;padding:32px 40px;text-align:center;min-width:360px;}
.refresh-title{font-size:15px;font-weight:700;color:var(--t1);margin-bottom:6px;}
.refresh-label{font-size:11px;color:var(--blue);font-family:var(--mono);margin-bottom:18px;min-height:16px;}
.refresh-bar-w{background:var(--b1);border-radius:4px;height:6px;overflow:hidden;margin-bottom:6px;}
.refresh-bar{height:100%;border-radius:4px;background:var(--blue);transition:width .5s;}
.refresh-step{font-size:9px;color:var(--t4);font-family:var(--mono);}
.refresh-error{color:var(--red);font-size:11px;font-family:var(--mono);margin-top:10px;}
/* ── Chart ── */
.chart-wrap{position:relative;width:100%;height:160px;}
.chart-svg{width:100%;height:100%;}
.chart-tooltip{position:absolute;background:var(--surf);border:1px solid var(--b2);border-radius:6px;padding:6px 10px;font-size:10px;font-family:var(--mono);color:var(--t2);pointer-events:none;display:none;white-space:nowrap;z-index:10;}
/* ── Export buttons ── */
.export-bar{display:flex;gap:8px;justify-content:flex-end;margin-bottom:14px;}
.exp-btn{display:flex;align-items:center;gap:6px;padding:7px 14px;border-radius:7px;border:1px solid var(--b2);background:transparent;color:var(--t3);font-family:var(--mono);font-size:10px;font-weight:600;cursor:pointer;transition:all .15s;}
.exp-btn:hover{border-color:var(--blue);color:var(--blue);background:var(--blue-d);}
.exp-btn.pdf:hover{border-color:var(--red);color:var(--red);background:var(--red-d);}
/* ── Refresh btn ── */
.refresh-pill{display:flex;align-items:center;gap:5px;padding:5px 13px;border-radius:20px;border:1px solid var(--b2);background:transparent;color:var(--t3);font-family:var(--mono);font-size:9px;font-weight:600;cursor:pointer;transition:all .2s;letter-spacing:.3px;}
.refresh-pill:hover{border-color:rgba(244,200,66,.3);color:var(--gold);background:rgba(244,200,66,.06);}
.refresh-pill.spinning .r-icon{animation:spin 1s linear infinite;display:inline-block;}
@keyframes spin{to{transform:rotate(360deg)}}
/* ── Alert Acknowledgment ── */
.ack-bar{display:flex;gap:5px;margin-top:6px;flex-wrap:wrap;}
.ack-btn{padding:3px 9px;border-radius:5px;border:1px solid var(--b2);background:transparent;font-family:var(--mono);font-size:9px;font-weight:600;cursor:pointer;transition:all .15s;letter-spacing:.2px;}
.ack-btn:hover{transform:translateY(-1px);}
.ack-btn.confirm{color:#e53e3e;border-color:rgba(229,62,62,.3);}
.ack-btn.confirm:hover{background:var(--red-d);border-color:var(--red);}
.ack-btn.investigate{color:#ea6b2c;border-color:rgba(234,107,44,.3);}
.ack-btn.investigate:hover{background:var(--orange-d);border-color:var(--orange);}
.ack-btn.fp{color:#22c55e;border-color:rgba(34,197,94,.3);}
.ack-btn.fp:hover{background:var(--green-d);border-color:var(--green);}
.ack-btn.clear{color:var(--t4);border-color:var(--b2);}
.ack-btn.clear:hover{background:var(--b1);}
.ack-status{display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:5px;font-family:var(--mono);font-size:9px;font-weight:700;margin-top:6px;}
.ack-status.CONFIRMED{background:var(--red-d);color:var(--red);border:1px solid var(--red-b);}
.ack-status.INVESTIGATING{background:var(--orange-d);color:var(--orange);border:1px solid rgba(234,107,44,.25);}
.ack-status.FALSE_POSITIVE{background:var(--green-d);color:var(--green);border:1px solid rgba(34,197,94,.25);}
.ack-analyst{font-size:8px;color:var(--t4);font-family:var(--mono);margin-top:2px;}
.aitem.acked-fp{opacity:.55;}
.aitem.acked-confirmed{border-left-color:var(--red);}
.aitem.acked-investigating{border-left-color:var(--orange);}
/* SOC workflow page */
.soc-kpis{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-bottom:14px;}
.soc-kpi{background:var(--surf);border:1px solid var(--b1);border-radius:9px;padding:12px;text-align:center;}
.soc-kpi-num{font-size:26px;font-weight:700;font-family:var(--mono);}
.soc-kpi-lbl{font-size:8px;color:var(--t4);text-transform:uppercase;letter-spacing:.6px;margin-top:3px;font-family:var(--mono);}
.soc-queue{display:flex;flex-direction:column;gap:8px;}
.soc-item{background:var(--surf2);border:1px solid var(--b1);border-radius:9px;padding:13px;display:flex;gap:12px;align-items:flex-start;transition:border-color .15s;}
.soc-item:hover{border-color:var(--b2);}
.soc-item.si-confirmed{border-left:3px solid var(--red);}
.soc-item.si-investigating{border-left:3px solid var(--orange);}
.soc-item.si-fp{border-left:3px solid var(--green);opacity:.6;}
.soc-item.si-unacked{border-left:3px solid var(--b2);}
.soc-item-score{font-size:22px;font-weight:800;font-family:var(--mono);flex-shrink:0;width:58px;text-align:center;}
.soc-item-body{flex:1;min-width:0;}
.soc-item-user{font-size:13px;font-weight:600;color:var(--t1);}
.soc-item-scen{font-size:9px;color:var(--t4);font-family:var(--mono);margin-top:1px;}
.soc-item-ip{font-size:9px;color:var(--blue);font-family:var(--mono);margin-top:3px;}
.soc-item-actions{display:flex;gap:5px;margin-top:8px;flex-wrap:wrap;}
.soc-item-ack{flex-shrink:0;display:flex;flex-direction:column;align-items:flex-end;gap:5px;}
.soc-item-ts{font-size:8px;color:var(--t4);font-family:var(--mono);}
/* unacked badge on nav */
.tab-badge{display:inline-flex;align-items:center;justify-content:center;background:var(--red);color:#fff;font-size:8px;font-weight:700;border-radius:10px;padding:1px 5px;margin-left:5px;font-family:var(--mono);}
/* ── Heatmap ── */
.heatmap-wrap{overflow-x:auto;padding-bottom:6px;}
.heatmap-grid{display:grid;grid-template-columns:36px repeat(24,1fr);gap:3px;min-width:640px;}
.hm-hour-lbl{grid-column:2/-1;display:grid;grid-template-columns:repeat(24,1fr);gap:3px;margin-bottom:2px;}
.hm-hlbl{font-size:7px;color:var(--t4);font-family:var(--mono);text-align:center;}
.hm-day-lbl{font-size:8px;color:var(--t4);font-family:var(--mono);display:flex;align-items:center;padding-right:4px;font-weight:600;}
.hm-cell{height:22px;border-radius:3px;cursor:pointer;transition:transform .1s,opacity .1s;position:relative;}
.hm-cell:hover{transform:scale(1.25);z-index:10;opacity:1!important;}
.hm-cell.has-attack{outline:1px solid rgba(229,62,62,.6);}
.heatmap-legend{display:flex;align-items:center;gap:8px;margin-top:10px;font-size:9px;color:var(--t4);font-family:var(--mono);}
.hm-grad{width:80px;height:8px;border-radius:4px;}
.hm-tooltip{position:fixed;background:var(--surf);border:1px solid var(--b2);border-radius:7px;padding:8px 12px;font-size:10px;font-family:var(--mono);color:var(--t2);pointer-events:none;display:none;z-index:9999;box-shadow:0 4px 16px rgba(0,0,0,.4);white-space:nowrap;}
.hm-summary{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:14px;}
.hm-stat{background:var(--surf2);border:1px solid var(--b1);border-radius:7px;padding:10px;text-align:center;}
.hm-stat-num{font-size:20px;font-weight:700;font-family:var(--mono);}
.hm-stat-lbl{font-size:8px;color:var(--t4);text-transform:uppercase;letter-spacing:.5px;margin-top:3px;font-family:var(--mono);}
/* ── Investigate Drawer ── */
.drawer-overlay{display:none;position:fixed;inset:0;z-index:1100;background:rgba(8,13,22,.6);backdrop-filter:blur(2px);}
.drawer-overlay.show{display:block;}
.drawer{position:fixed;top:0;right:-520px;width:500px;height:100vh;z-index:1101;background:var(--surf);border-left:1px solid var(--b2);display:flex;flex-direction:column;transition:right .32s cubic-bezier(.4,0,.2,1);overflow:hidden;box-shadow:-8px 0 40px rgba(0,0,0,.4);}
.drawer.open{right:0;}
.drawer-head{padding:18px 20px 14px;border-bottom:1px solid var(--b1);flex-shrink:0;}
.drawer-user-row{display:flex;align-items:center;gap:13px;margin-bottom:12px;}
.drawer-avatar{width:44px;height:44px;border-radius:10px;display:flex;align-items:center;justify-content:center;font-size:15px;font-weight:800;flex-shrink:0;}
.drawer-uname{font-size:15px;font-weight:700;color:var(--t1);}
.drawer-uemail{font-size:10px;color:var(--gold);font-family:var(--mono);margin-top:2px;}
.drawer-umeta{font-size:9px;color:var(--t4);font-family:var(--mono);margin-top:2px;}
.drawer-score-big{font-size:30px;font-weight:800;font-family:var(--mono);margin-left:auto;text-align:right;}
.drawer-tabs{display:flex;gap:0;border-bottom:1px solid var(--b1);flex-shrink:0;}
.dtab{padding:10px 16px;font-size:10px;font-weight:600;color:var(--t4);cursor:pointer;border-bottom:2px solid transparent;font-family:var(--mono);transition:color .15s;}
.dtab:hover{color:var(--t2);}
.dtab.active{color:var(--gold);border-bottom-color:var(--gold);}
.drawer-body{flex:1;overflow-y:auto;padding:16px 20px;}
.drawer-body::-webkit-scrollbar{width:4px;}
.drawer-body::-webkit-scrollbar-thumb{background:var(--b2);border-radius:2px;}
.drawer-close{position:absolute;top:14px;right:16px;background:var(--b1);border:none;color:var(--t3);width:28px;height:28px;border-radius:7px;cursor:pointer;font-size:14px;display:flex;align-items:center;justify-content:center;}
.drawer-close:hover{background:var(--b2);color:var(--t1);}
/* drawer sections */
.dsec{margin-bottom:16px;}
.dsec-title{font-size:9px;font-weight:700;color:var(--t4);text-transform:uppercase;letter-spacing:.8px;font-family:var(--mono);margin-bottom:8px;}
.drow{display:flex;justify-content:space-between;align-items:center;padding:5px 0;border-bottom:1px solid rgba(255,255,255,.04);font-size:11px;}
.drow:last-child{border-bottom:none;}
.drow-lbl{color:var(--t4);font-family:var(--mono);}
.drow-val{color:var(--t2);font-family:var(--mono);font-weight:500;text-align:right;max-width:60%;}
.drow-val.danger{color:var(--red);font-weight:700;}
.drow-val.ok{color:var(--green);}
/* signal grid */
.sig-inv-grid{display:grid;grid-template-columns:1fr 1fr;gap:6px;}
.sig-inv{display:flex;align-items:center;gap:8px;padding:7px 9px;border-radius:7px;border:1px solid var(--b1);background:rgba(255,255,255,.01);}
.sig-inv.fired{border-color:rgba(229,62,62,.3);background:rgba(229,62,62,.05);}
.sig-inv.ok{border-color:rgba(34,197,94,.2);background:rgba(34,197,94,.04);}
.sig-inv-dot{width:7px;height:7px;border-radius:50%;flex-shrink:0;}
.sig-inv.fired .sig-inv-dot{background:var(--red);}
.sig-inv.ok .sig-inv-dot{background:var(--green);}
.sig-inv-name{font-size:9px;font-family:var(--mono);color:var(--t3);flex:1;}
.sig-inv.fired .sig-inv-name{color:var(--t1);}
.sig-inv-val{font-size:9px;font-family:var(--mono);color:var(--t4);}
.sig-inv.fired .sig-inv-val{color:var(--red);font-weight:700;}
/* causal chain */
.chain-inv{display:flex;gap:10px;padding:8px 0;border-bottom:1px solid rgba(255,255,255,.04);}
.chain-inv:last-child{border-bottom:none;}
.chain-inv-n{width:20px;height:20px;border-radius:50%;background:var(--red-d);border:1px solid var(--red-b);display:flex;align-items:center;justify-content:center;font-size:9px;font-weight:700;color:var(--red);flex-shrink:0;}
.chain-inv-label{font-size:11px;color:var(--t1);font-weight:500;}
.chain-inv-reason{font-size:9px;color:var(--t4);font-family:var(--mono);margin-top:2px;}
.chain-inv-val{font-size:9px;font-family:var(--mono);color:var(--orange);margin-top:1px;}
/* actions checklist */
.action-inv{display:flex;gap:10px;padding:7px 0;border-bottom:1px solid rgba(255,255,255,.04);font-size:11px;color:var(--t2);}
.action-inv:last-child{border-bottom:none;}
.action-inv-n{width:20px;height:20px;border-radius:5px;background:var(--red-d);border:1px solid var(--red-b);display:flex;align-items:center;justify-content:center;font-size:9px;font-weight:700;color:var(--red);flex-shrink:0;}
/* baseline comparison bars */
.bline-row{display:flex;align-items:center;gap:8px;margin-bottom:6px;font-size:10px;}
.bline-lbl{width:110px;color:var(--t4);font-family:var(--mono);flex-shrink:0;}
.bline-bar-wrap{flex:1;background:var(--b1);border-radius:2px;height:5px;position:relative;}
.bline-bar-n{height:100%;border-radius:2px;background:var(--green);opacity:.5;}
.bline-bar-c{position:absolute;top:0;height:100%;border-radius:2px;}
.bline-vals{font-size:9px;font-family:var(--mono);color:var(--t4);width:80px;text-align:right;flex-shrink:0;}
/* click cursor on score rows */
.srow{cursor:pointer;transition:background .15s;}
.srow:hover{background:rgba(79,142,247,.05);border-radius:6px;}
/* ── Inject modal ── */
.inject-btn{position:fixed;bottom:28px;right:28px;z-index:999;display:flex;align-items:center;gap:8px;padding:12px 20px;border-radius:50px;border:none;background:linear-gradient(135deg,#c0392b,#e53e3e);color:#fff;font-family:var(--mono);font-size:12px;font-weight:700;cursor:pointer;box-shadow:0 4px 20px rgba(229,62,62,.5);transition:all .2s;letter-spacing:.5px;}
.inject-btn:hover{transform:translateY(-2px);box-shadow:0 6px 28px rgba(229,62,62,.65);}
.inject-btn .ib-dot{width:8px;height:8px;border-radius:50%;background:#fff;animation:blink .6s step-end infinite;}
.inject-overlay{display:none;position:fixed;inset:0;z-index:1000;background:rgba(10,16,26,.7);align-items:center;justify-content:center;}
.inject-overlay.show{display:flex;}
.inject-modal{background:var(--surf);border:1px solid var(--b2);border-radius:14px;padding:28px;width:480px;max-width:95vw;}
.inject-modal-title{font-size:15px;font-weight:700;color:var(--t1);margin-bottom:4px;}
.inject-modal-sub{font-size:10px;color:var(--t4);font-family:var(--mono);margin-bottom:20px;}
.inject-options{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:18px;}
.inject-opt{padding:11px 14px;border-radius:9px;border:1px solid var(--b2);background:rgba(255,255,255,.02);cursor:pointer;transition:all .15s;text-align:left;}
.inject-opt:hover{border-color:var(--blue);background:var(--blue-d);}
.inject-opt.selected{border-color:var(--red);background:var(--red-d);}
.inject-opt.sel-normal{border-color:var(--green);background:var(--green-d);}
.inject-opt-icon{font-size:18px;margin-bottom:5px;}
.inject-opt-name{font-size:12px;font-weight:600;color:var(--t1);}
.inject-opt-score{font-size:9px;font-family:var(--mono);color:var(--t4);margin-top:2px;}
.inject-actions{display:flex;gap:10px;align-items:center;}
.inject-fire{flex:1;padding:11px;border-radius:8px;border:none;background:#c0392b;color:#fff;font-family:var(--mono);font-size:12px;font-weight:700;cursor:pointer;transition:all .2s;}
.inject-fire:hover{background:#e53e3e;}
.inject-undo{padding:11px 16px;border-radius:8px;border:1px solid var(--b2);background:transparent;color:var(--t4);font-family:var(--mono);font-size:11px;cursor:pointer;transition:all .15s;}
.inject-undo:hover{border-color:var(--orange);color:var(--orange);}
.inject-cancel{padding:11px 16px;border-radius:8px;border:1px solid var(--b2);background:transparent;color:var(--t4);font-family:var(--mono);font-size:11px;cursor:pointer;}
.inject-counter{font-size:9px;color:var(--t4);font-family:var(--mono);}
/* ── Flash animation for new injected row ── */
@keyframes flash-in{0%{background:rgba(229,62,62,.35);transform:translateX(-6px)}60%{background:rgba(229,62,62,.12)}100%{background:transparent;transform:translateX(0)}}
.row-injected{animation:flash-in 1.2s ease forwards;}
.injected-tag{font-size:8px;font-weight:700;background:rgba(229,62,62,.2);color:var(--red);padding:1px 5px;border-radius:3px;margin-left:5px;font-family:var(--mono);}
/* ── Print ── */
@media print{
  .topbar,.nav,.export-bar,.attack-pill,.refresh-pill,.live-pill,.clock,
  .sim-wrap,.dept-filter,.expand-btn,.sim-ctrl,.reset-btn,.launch-btn,
  .refresh-overlay,.alert-banner{display:none!important;}
  .page{display:flex!important;}
  body{background:#fff;color:#000;}
  .card,.kpi,.stat,.section,.risk-card,.rca-card{border:1px solid #ddd;background:#fff;}
  .t1,.t2,.t3,.ctitle,.kpi-val,.kpi-lbl,.kpi-sub{color:#111!important;}
}
</style>
</head>
<body>
<!-- CRITICAL ATTACK BANNER -->
<div class="alert-banner" id="criticalBanner">
  <div class="alert-banner-left">
    <span class="alert-blink">🚨</span>
    <div>
      <div class="alert-banner-title" id="bannerTitle">CRITICAL ATTACK DETECTED — VM 192.168.56.101</div>
      <div class="alert-banner-sub" id="bannerSub">Loading details...</div>
    </div>
  </div>
  <div style="display:flex;align-items:center;gap:16px;">
    <div class="alert-banner-score" id="bannerScore">1.000</div>
    <button class="alert-close" onclick="dismissBanner()">✕ Dismiss</button>
  </div>
</div>

<!-- INVESTIGATE DRAWER -->
<div class="drawer-overlay" id="drawerOverlay" onclick="closeDrawer()"></div>
<div class="drawer" id="drawer">
  <button class="drawer-close" onclick="closeDrawer()">✕</button>
  <div class="drawer-head" id="drawerHead">Loading…</div>
  <div class="drawer-tabs" id="drawerTabs"></div>
  <div class="drawer-body" id="drawerBody"></div>
</div>

<!-- INJECT MODAL -->
<div class="inject-overlay" id="injectOverlay" onclick="if(event.target===this)closeInject()">
  <div class="inject-modal">
    <div class="inject-modal-title">Live Attack Injection</div>
    <div class="inject-modal-sub">Injects a real event into scored_results.csv — appears instantly in the dashboard</div>
    <div class="inject-options" id="injectOptions">
      <div class="inject-opt selected" data-type="credential_theft" onclick="selectInject(this)">
        <div class="inject-opt-icon">🔐</div>
        <div class="inject-opt-name">Credential Theft</div>
        <div class="inject-opt-score">Score: 1.000 · CRITICAL · Blacklisted IP</div>
      </div>
      <div class="inject-opt" data-type="lateral_movement" onclick="selectInject(this)">
        <div class="inject-opt-icon">🕸</div>
        <div class="inject-opt-name">Lateral Movement</div>
        <div class="inject-opt-score">Score: 0.910 · CRITICAL · Pass-the-Hash</div>
      </div>
      <div class="inject-opt" data-type="ransomware" onclick="selectInject(this)">
        <div class="inject-opt-icon">🔒</div>
        <div class="inject-opt-name">Ransomware</div>
        <div class="inject-opt-score">Score: 1.000 · CRITICAL · Encrypted 200 files</div>
      </div>
      <div class="inject-opt" data-type="insider_threat" onclick="selectInject(this)">
        <div class="inject-opt-icon">🕵</div>
        <div class="inject-opt-name">Insider Threat</div>
        <div class="inject-opt-score">Score: 0.740 · HIGH · Priv escalation</div>
      </div>
      <div class="inject-opt sel-normal" data-type="normal" onclick="selectInject(this)" style="grid-column:1/-1">
        <div class="inject-opt-icon">✓</div>
        <div class="inject-opt-name">Normal Login (false positive test)</div>
        <div class="inject-opt-score">Score: 0.020 · LOW — should NOT trigger alert</div>
      </div>
    </div>
    <div class="inject-actions">
      <button class="inject-fire" onclick="fireInject()">⚡ Inject Now</button>
      <button class="inject-undo" onclick="doUndo()" id="undoBtn" disabled>↩ Undo Last</button>
      <button class="inject-cancel" onclick="closeInject()">✕ Close</button>
    </div>
    <div class="inject-counter" id="injectCounter" style="margin-top:10px"></div>
  </div>
</div>

<!-- FLOATING INJECT BUTTON -->
<button class="inject-btn" onclick="openInject()">
  <span class="ib-dot"></span> Inject Attack
</button>

<!-- REFRESH OVERLAY -->
<div class="refresh-overlay" id="refreshOverlay">
  <div class="refresh-box">
    <div class="refresh-title">Refreshing Pipeline Data</div>
    <div class="refresh-label" id="refreshLabel">Starting...</div>
    <div class="refresh-bar-w"><div class="refresh-bar" id="refreshBar" style="width:0%"></div></div>
    <div class="refresh-step" id="refreshStep">Step 0 / 6</div>
    <div class="refresh-error" id="refreshError"></div>
  </div>
</div>

<div class="topbar">
  <div class="logo">
    <div class="logo-mark">AI</div>
    <div class="logo-text">AI<span>Ops</span> · Insomea</div>
    <div class="logo-sub">v5 · 15 signals · 25 users · 6 departments</div>
  </div>
  <div class="topbar-right">
    <div class="attack-pill" id="attackPill" onclick="showTab('vm',document.getElementById('vmTab'))">
      <div class="pill-dot"></div>
      <span class="pill-txt" id="pillTxt">CRITICAL ATTACK — VM</span>
      <span class="pill-score" id="pillScore">1.000</span>
    </div>
    <button class="refresh-pill" id="refreshBtn" onclick="startRefresh()">
      <span class="r-icon">↻</span><span>Refresh Data</span>
    </button>
    <div class="clock" id="clock">—</div>
    <div class="live-pill"><div class="ldot"></div><span class="ltxt">LIVE</span></div>
  </div>
</div>

<div class="nav" id="mainNav">
  <div class="tab active" data-page="overview">Overview</div>

  <div class="tab has-drop" id="ntab-detect" data-drop="detect">
    Threat Detection <span class="nav-arrow" id="narr-detect">▾</span>
    <div class="nav-drop" id="drop-detect">
      <div class="nd-header">Detection &amp; Monitoring</div>
      <div class="nd-item" data-page="timeline" data-parent="ntab-detect">
        <div class="nd-icon nd-i1">⏱</div>
        <div><div class="nd-title">Alert Timeline</div><div class="nd-sub">Chronological event feed</div></div>
        <span class="nd-arrow-r">→</span>
      </div>
      <div class="nd-item" id="vmTab" data-page="vm" data-parent="ntab-detect">
        <div class="nd-icon nd-i2">🖥</div>
        <div><div class="nd-title">VM Monitor</div><div class="nd-sub">Isolation Forest · 15 features</div></div>
        <span class="nd-arrow-r">→</span>
      </div>
      <div class="nd-item" data-page="heatmap" data-parent="ntab-detect">
        <div class="nd-icon nd-i4">📅</div>
        <div><div class="nd-title">Activity Heatmap</div><div class="nd-sub">Login patterns by hour &amp; day</div></div>
        <span class="nd-arrow-r">→</span>
      </div>
    </div>
  </div>

  <div class="tab has-drop" id="ntab-invest" data-drop="invest">
    Investigation <span class="nav-arrow" id="narr-invest">▾</span>
    <div class="nav-drop" id="drop-invest">
      <div class="nd-header">Analysis &amp; Response</div>
      <div class="nd-item" data-page="comparison" data-parent="ntab-invest">
        <div class="nd-icon nd-i4">⚖</div>
        <div><div class="nd-title">Comparison View</div><div class="nd-sub">Normal vs attack profiles</div></div>
        <span class="nd-arrow-r">→</span>
      </div>
      <div class="nd-item" id="socTab" data-page="soc" data-parent="ntab-invest">
        <div class="nd-icon nd-i5">🛡</div>
        <div>
          <div class="nd-title">SOC Workflow <span class="tab-badge" id="unackedBadge" style="display:none;margin-left:4px">0</span></div>
          <div class="nd-sub">Alert acknowledgment &amp; triage</div>
        </div>
        <span class="nd-arrow-r">→</span>
      </div>
    </div>
  </div>

  <div class="tab has-drop" id="ntab-users" data-drop="users">
    User Intelligence <span class="nav-arrow" id="narr-users">▾</span>
    <div class="nav-drop" id="drop-users">
      <div class="nd-header">Identity &amp; Behaviour</div>
      <div class="nd-item" data-page="risk" data-parent="ntab-users">
        <div class="nd-icon nd-i1">👤</div>
        <div><div class="nd-title">User Risk Scores</div><div class="nd-sub">Rolling risk per identity</div></div>
        <span class="nd-arrow-r">→</span>
      </div>
    </div>
  </div>

  <div class="tab" data-page="simulation">Live Simulation</div>
</div>

<!-- ═══ OVERVIEW ═══ -->
<div class="page active" id="page-overview">
  <div class="row4">
    <div class="kpi" style="--kc:var(--blue);--ki:var(--blue-d)">
      <div class="kpi-top"><div class="kpi-lbl">Events Scored</div><div class="kpi-chip">Total</div></div>
      <div class="kpi-val" id="kT">—</div><div class="kpi-sub">60-day baseline · 25 users</div>
    </div>
    <div class="kpi" style="--kc:var(--red);--ki:var(--red-d)">
      <div class="kpi-top"><div class="kpi-lbl">Critical Alerts</div><div class="kpi-chip">Action needed</div></div>
      <div class="kpi-val" id="kC">—</div><div class="kpi-sub">Immediate response required</div>
    </div>
    <div class="kpi" style="--kc:var(--orange);--ki:var(--orange-d)">
      <div class="kpi-top"><div class="kpi-lbl">High / Medium</div><div class="kpi-chip">Review</div></div>
      <div class="kpi-val" id="kH">—</div><div class="kpi-sub">Analyst review needed</div>
    </div>
    <div class="kpi" style="--kc:var(--green);--ki:var(--green-d)">
      <div class="kpi-top"><div class="kpi-lbl">Detection Rate</div><div class="kpi-chip" id="kFP">0 false positives</div></div>
      <div class="kpi-val" id="kDR">—%</div><div class="kpi-sub" id="kDRsub">Attacks correctly detected</div>
    </div>
  </div>

  <!-- Export buttons -->
  <div class="export-bar">
    <button class="exp-btn" onclick="exportCSV()">&#8595; Export CSV</button>
    <button class="exp-btn pdf" onclick="exportPDF()">&#128438; Export PDF</button>
  </div>

  <!-- Temporal chart -->
  <div class="card">
    <div class="card-hdr">
      <div class="ctitle">Activity Timeline — 60-Day Baseline</div>
      <div class="cbadge cb-blue" id="chartBadge">Loading…</div>
    </div>
    <div class="chart-wrap" id="chartWrap">
      <svg class="chart-svg" id="chartSvg"></svg>
      <div class="chart-tooltip" id="chartTooltip"></div>
    </div>
    <div style="display:flex;gap:18px;margin-top:8px;">
      <div style="display:flex;align-items:center;gap:6px;font-size:9px;color:var(--t4);font-family:var(--mono)"><div style="width:10px;height:3px;background:var(--blue);border-radius:2px"></div>Normal logins</div>
      <div style="display:flex;align-items:center;gap:6px;font-size:9px;color:var(--t4);font-family:var(--mono)"><div style="width:10px;height:3px;background:var(--red);border-radius:2px"></div>Attack events</div>
    </div>
  </div>

  <div class="row2">
    <div class="card">
      <div class="card-hdr"><div class="ctitle">Anomaly Scores — All Events</div><div class="cbadge cb-blue" id="alertCountBadge">Live</div></div>
      <div id="scoreBars">Loading…</div>
    </div>
    <div class="card">
      <div class="card-hdr"><div class="ctitle">Active Alert Feed</div><div class="cbadge cb-red" id="alertFeedBadge">—</div></div>
      <div id="alertFeed">Loading…</div>
    </div>
  </div>

  <!-- MITRE ATT&CK — always visible -->
  <div class="card">
    <div class="card-hdr"><div class="ctitle">MITRE ATT&CK Coverage</div><div class="cbadge cb-blue">15 techniques mapped</div></div>
    <div class="mitre-grid">
      <div class="mc cov"><div class="mc-id">TA0001</div><div class="mc-name">Initial Access</div></div>
      <div class="mc par"><div class="mc-id">TA0002</div><div class="mc-name">Execution</div></div>
      <div class="mc cov"><div class="mc-id">TA0003</div><div class="mc-name">Persistence</div></div>
      <div class="mc cov"><div class="mc-id">TA0004</div><div class="mc-name">Priv. Escalation</div></div>
      <div class="mc par"><div class="mc-id">TA0005</div><div class="mc-name">Defense Evasion</div></div>
      <div class="mc cov"><div class="mc-id">TA0006</div><div class="mc-name">Credential Access</div></div>
      <div class="mc par"><div class="mc-id">TA0007</div><div class="mc-name">Discovery</div></div>
      <div class="mc cov"><div class="mc-id">TA0008</div><div class="mc-name">Lateral Movement</div></div>
      <div class="mc par"><div class="mc-id">TA0009</div><div class="mc-name">Collection</div></div>
      <div class="mc cov"><div class="mc-id">TA0010</div><div class="mc-name">Exfiltration</div></div>
      <div class="mc cov"><div class="mc-id">TA0011</div><div class="mc-name">C2</div></div>
      <div class="mc cov"><div class="mc-id">TA0040</div><div class="mc-name">Impact</div></div>
      <div class="mc cov"><div class="mc-id">T1110</div><div class="mc-name">Brute Force</div></div>
      <div class="mc cov"><div class="mc-id">T1078</div><div class="mc-name">Valid Accounts</div></div>
      <div class="mc cov"><div class="mc-id">T1550</div><div class="mc-name">Pass-the-Hash</div></div>
    </div>
    <div class="mitre-legend">
      <div class="ml-item"><div class="ml-dot" style="background:rgba(79,142,247,.3);border:1px solid rgba(79,142,247,.4)"></div>Covered by platform</div>
      <div class="ml-item"><div class="ml-dot" style="background:rgba(212,160,23,.3);border:1px solid rgba(212,160,23,.35)"></div>Partially covered</div>
      <div class="ml-item"><div class="ml-dot" style="background:var(--b1);border:1px solid var(--b2)"></div>Not covered</div>
    </div>
  </div>

  <!-- COLLAPSIBLE: Root Cause Analysis -->
  <div class="section">
    <div class="sec-hdr" onclick="toggle('rca')">
      <div class="sec-left">
        <div class="sec-icon" style="background:var(--red-d);border:1px solid var(--red-b);">
          <svg width="15" height="15" viewBox="0 0 15 15" fill="none"><circle cx="7.5" cy="7.5" r="6" stroke="#e53e3e" stroke-width="1.4"/><path d="M7.5 4.5v3.5l2 1.5" stroke="#e53e3e" stroke-width="1.2" stroke-linecap="round"/></svg>
        </div>
        <div>
          <div class="sec-title">Root Cause Analysis</div>
          <div class="sec-sub">AI-generated · MITRE ATT&CK · IP & domain context</div>
        </div>
      </div>
      <div class="sec-right">
        <span class="sec-count" style="background:var(--red-d);color:var(--red);" id="rcaCount">— alerts</span>
        <div class="expand-btn" id="btn-rca"><span id="lbl-rca">Show RCA</span><span class="arr" id="arr-rca">▼</span></div>
      </div>
    </div>
    <div class="sec-body" id="body-rca">
      <div class="sec-inner"><div id="rcaContent">Loading…</div></div>
    </div>
  </div>

  <!-- COLLAPSIBLE: User Personas -->
  <div class="section">
    <div class="sec-hdr" onclick="toggle('persona')">
      <div class="sec-left">
        <div class="sec-icon" style="background:var(--green-d);border:1px solid rgba(34,197,94,.18);">
          <svg width="15" height="15" viewBox="0 0 15 15" fill="none"><circle cx="7.5" cy="5.5" r="2.5" stroke="#22c55e" stroke-width="1.3"/><path d="M2 13c0-3 2.5-4.5 5.5-4.5S13 10 13 13" stroke="#22c55e" stroke-width="1.3" stroke-linecap="round"/></svg>
        </div>
        <div>
          <div class="sec-title">User Personas — 60-Day Baselines</div>
          <div class="sec-sub">Normal behaviour profiles used for anomaly detection</div>
        </div>
      </div>
      <div class="sec-right">
        <span class="sec-count" style="background:var(--green-d);color:var(--green);" id="personaCount">25 profiles</span>
        <div class="expand-btn" id="btn-persona"><span id="lbl-persona">Show Personas</span><span class="arr" id="arr-persona">▼</span></div>
      </div>
    </div>
    <div class="sec-body" id="body-persona">
      <div class="sec-inner"><div id="personaContent">Loading…</div></div>
    </div>
  </div>
  <!-- VM ATTACK MONITOR -->
<div class="card" id="vmPanel">
  <div class="card-hdr">
    <div class="ctitle">🖥️ VM Attack Monitor — Real-Time</div>
    <div class="cbadge cb-red" id="vmBadge">Loading...</div>
  </div>
  <div id="vmFeed">Loading...</div>
</div>

  <!-- Bottom stats — always visible -->
  <div class="row3">
    <div class="stat">
      <div class="stat-num" style="color:var(--blue);">15</div>
      <div class="stat-lbl">Behavioral Signals</div>
      <div class="stat-sub">8 original · 4 IP · 3 domain</div>
    </div>
    <div class="stat">
      <div class="stat-num" style="color:var(--green);">&lt;60s</div>
      <div class="stat-lbl">Mean Time to Detect</div>
      <div class="stat-sub">vs 197 days manual average</div>
    </div>
    <div class="stat">
      <div class="stat-num" style="color:var(--orange);">200</div>
      <div class="stat-lbl">Isolation Forest Trees</div>
      <div class="stat-sub">Global model · unsupervised ML</div>
    </div>
  </div>
</div>

<!-- ═══ VM MONITOR ═══ -->
<div class="page" id="page-vm">
  <div class="vm-kpi-row" id="vmKpiRow">
    <div class="kpi" style="--kc:var(--red);--ki:var(--red-d)">
      <div class="kpi-top"><div class="kpi-lbl">VM Attacks</div><div class="kpi-chip">Critical</div></div>
      <div class="kpi-val" id="vmKpiCrit">—</div><div class="kpi-sub">Score ≥ 0.85</div>
    </div>
    <div class="kpi" style="--kc:var(--orange);--ki:var(--orange-d)">
      <div class="kpi-top"><div class="kpi-lbl">Suspicious</div><div class="kpi-chip">Review</div></div>
      <div class="kpi-val" id="vmKpiSusp">—</div><div class="kpi-sub">Score 0.50–0.85</div>
    </div>
    <div class="kpi" style="--kc:var(--green);--ki:var(--green-d)">
      <div class="kpi-top"><div class="kpi-lbl">Normal</div><div class="kpi-chip">Clean</div></div>
      <div class="kpi-val" id="vmKpiNorm">—</div><div class="kpi-sub">Score &lt; 0.50</div>
    </div>
    <div class="kpi" style="--kc:var(--blue);--ki:var(--blue-d)">
      <div class="kpi-top"><div class="kpi-lbl">Total Events</div><div class="kpi-chip">All</div></div>
      <div class="kpi-val" id="vmKpiTotal">—</div><div class="kpi-sub">From vm_attack_results.csv</div>
    </div>
  </div>
  <div class="card">
    <div class="card-hdr">
      <div class="ctitle">VM Events — Isolation Forest (15 features)</div>
      <div class="cbadge cb-red" id="vmPageBadge">Loading…</div>
    </div>
    <div id="vmTableWrap">Loading…</div>
  </div>
  <div class="card">
    <div class="card-hdr"><div class="ctitle">Active Alert Feed — VM</div><div class="cbadge cb-red" id="vmAlertBadge">—</div></div>
    <div id="vmAlertFeed">Loading…</div>
  </div>
</div>

<!-- ═══ SOC WORKFLOW ═══ -->
<div class="page" id="page-soc">
  <div class="soc-kpis">
    <div class="soc-kpi"><div class="soc-kpi-num" style="color:var(--red)" id="socKpiUnacked">—</div><div class="soc-kpi-lbl">Unacknowledged</div></div>
    <div class="soc-kpi"><div class="soc-kpi-num" style="color:var(--red)" id="socKpiConf">—</div><div class="soc-kpi-lbl">Confirmed Attacks</div></div>
    <div class="soc-kpi"><div class="soc-kpi-num" style="color:var(--orange)" id="socKpiInv">—</div><div class="soc-kpi-lbl">Investigating</div></div>
    <div class="soc-kpi"><div class="soc-kpi-num" style="color:var(--green)" id="socKpiFP">—</div><div class="soc-kpi-lbl">False Positives</div></div>
    <div class="soc-kpi"><div class="soc-kpi-num" style="color:var(--blue)" id="socKpiTotal">—</div><div class="soc-kpi-lbl">Total Alerts</div></div>
  </div>
  <div class="card">
    <div class="card-hdr">
      <div class="ctitle">Alert Queue — Triage & Response</div>
      <div style="display:flex;gap:8px;align-items:center">
        <select id="socFilter" onchange="renderSOCQueue()" style="background:var(--surf2);border:1px solid var(--b2);color:var(--t2);font-family:var(--mono);font-size:10px;padding:4px 8px;border-radius:6px;cursor:pointer">
          <option value="ALL">All alerts</option>
          <option value="UNACKED">Unacknowledged</option>
          <option value="CONFIRMED">Confirmed</option>
          <option value="INVESTIGATING">Investigating</option>
          <option value="FALSE_POSITIVE">False Positives</option>
        </select>
        <div class="cbadge cb-red" id="socQueueBadge">—</div>
      </div>
    </div>
    <div class="soc-queue" id="socQueue">Loading…</div>
  </div>
</div>

<!-- ═══ HEATMAP ═══ -->
<div class="page" id="page-heatmap">
  <div class="card">
    <div class="card-hdr">
      <div class="ctitle">Activity Heatmap — Hour × Day of Week</div>
      <div class="cbadge cb-blue" id="hmBadge">1722 events · 60 days</div>
    </div>
    <div class="hm-summary">
      <div class="hm-stat"><div class="hm-stat-num" style="color:var(--blue)" id="hmTotalEvents">—</div><div class="hm-stat-lbl">Total Events</div></div>
      <div class="hm-stat"><div class="hm-stat-num" style="color:var(--red)" id="hmPeakHour">—</div><div class="hm-stat-lbl">Peak Attack Hour</div></div>
      <div class="hm-stat"><div class="hm-stat-num" style="color:var(--orange)" id="hmPeakDay">—</div><div class="hm-stat-lbl">Riskiest Day</div></div>
      <div class="hm-stat"><div class="hm-stat-num" style="color:var(--green)" id="hmSafeHour">—</div><div class="hm-stat-lbl">Safest Hour</div></div>
    </div>
    <div class="heatmap-wrap">
      <div class="heatmap-grid" id="heatmapGrid">Loading…</div>
    </div>
    <div class="heatmap-legend">
      <span>Normal activity:</span>
      <canvas class="hm-grad" id="hmGradNormal"></canvas>
      <span style="margin-left:10px">Attack events:</span>
      <canvas class="hm-grad" id="hmGradAttack"></canvas>
      <span style="margin-left:10px;color:var(--t4)">Hover a cell for details</span>
    </div>
  </div>

  <div style="display:grid;grid-template-columns:1fr 1fr;gap:14px">
    <div class="card">
      <div class="card-hdr"><div class="ctitle">Attacks by Hour of Day</div><div class="cbadge cb-red" id="hmHourBadge">—</div></div>
      <div id="hmHourBars">Loading…</div>
    </div>
    <div class="card">
      <div class="card-hdr"><div class="ctitle">Attacks by Day of Week</div><div class="cbadge cb-red" id="hmDayBadge">—</div></div>
      <div id="hmDayBars">Loading…</div>
    </div>
  </div>

  <div class="card">
    <div class="card-hdr"><div class="ctitle">SOC Coverage Recommendation</div><div class="cbadge cb-orange">Based on attack patterns</div></div>
    <div id="hmRecommendation" style="font-size:11px;color:var(--t2);font-family:var(--mono);line-height:1.7">Loading…</div>
  </div>
</div>
<div class="hm-tooltip" id="hmTooltip"></div>

<!-- ═══ TIMELINE ═══ -->
<div class="page" id="page-timeline">
  <div class="card">
    <div class="card-hdr"><div class="ctitle">Attack Detection Timeline</div><div class="cbadge cb-blue">Sorted by severity</div></div>
    <div id="timelineContent">Loading…</div>
  </div>
</div>

<!-- ═══ COMPARISON ═══ -->
<div class="page" id="page-comparison">
  <div class="card">
    <div class="card-hdr"><div class="ctitle">Normal vs Compromised — Behavioural Comparison</div><div class="cbadge cb-blue">Select user below</div></div>
    <select class="user-select" id="compUserSelect" onchange="renderComparison()">
      <option value="">— Select a user to compare —</option>
    </select>
    <div class="comp-grid" id="compGrid">
      <div style="color:var(--t4);font-size:12px;font-family:var(--mono);grid-column:1/-1">Select a user above to see the comparison.</div>
    </div>
  </div>
</div>

<!-- ═══ RISK SCORES ═══ -->
<div class="page" id="page-risk">
  <div class="risk-summary">
    <div class="rs-card"><div class="rs-num" style="color:var(--red)" id="rsCrit">—</div><div class="rs-lbl">Critical Risk</div></div>
    <div class="rs-card"><div class="rs-num" style="color:var(--orange)" id="rsHigh">—</div><div class="rs-lbl">High Risk</div></div>
    <div class="rs-card"><div class="rs-num" style="color:var(--yellow)" id="rsMed">—</div><div class="rs-lbl">Medium Risk</div></div>
    <div class="rs-card"><div class="rs-num" style="color:var(--green)" id="rsLow">—</div><div class="rs-lbl">Low / Normal</div></div>
  </div>
  <div class="card">
    <div class="card-hdr"><div class="ctitle">Filter by Department</div></div>
    <div class="dept-filter" id="deptFilter"></div>
  </div>
  <div class="risk-grid" id="riskGrid">Loading…</div>
</div>

<!-- ═══ SIMULATION ═══ -->
<div class="page" id="page-simulation">
  <div class="sim-wrap" id="simPanel">
    <div class="sim-hdr">
      <div class="sim-ht">Live Attack Simulation — 15 behavioral signals</div>
      <div class="sim-badge" id="simBadge">READY</div>
    </div>
    <div class="scen-row">
      <button class="scen-btn sel" onclick="selScen('credential',this)">
        <span class="scen-icon">🔐</span>Credential Theft
        <span class="scen-sub">Blacklisted IP · MFA bypass · Domain Admins</span>
      </button>
      <button class="scen-btn" onclick="selScen('vm_spike',this)">
        <span class="scen-icon">💻</span>VM Spike Attack
        <span class="scen-sub">The Insomea real incident · VPN IP</span>
      </button>
      <button class="scen-btn" onclick="selScen('lateral',this)">
        <span class="scen-icon">🕸</span>Lateral Movement
        <span class="scen-sub">Pass-the-Hash · Mimikatz · DC01</span>
      </button>
    </div>
    <div class="sim-body">
      <div class="ring safe" id="ring">
        <div class="ring-num" id="ringNum" style="color:var(--green)">0.000</div>
        <div class="ring-lbl">SCORE</div>
      </div>
      <div>
        <div class="sim-name" id="simName">Credential Theft + Brute Force</div>
        <div class="sim-user" id="simUser">nouba.raouafi@insomea.com</div>
        <div class="sim-ip" id="simIP">185.234.72.19 (Russia) — BLACKLISTED C2</div>
        <div class="sim-desc" id="simDesc">Login at 3AM from Russia after 12 failed attempts</div>
        <div class="sim-mitre" id="simMitre">T1110 · T1078</div>
      </div>
    </div>
    <div class="prog-w"><div class="prog-b" id="prog" style="width:0%"></div></div>
    <div class="sig-grid" id="sigGrid"></div>
    <div class="elog" id="elog"><div style="color:var(--t4)">► Waiting for simulation to start…</div></div>
    <div class="act-wrap" id="actList">
      <div class="act-title">Automated Response Actions</div>
      <div id="actItems"></div>
    </div>
    <div class="sim-ctrl">
      <button class="launch-btn" id="launchBtn" onclick="launch()">▶ Launch Attack Simulation</button>
      <button class="reset-btn" onclick="doReset()">↺ Reset</button>
    </div>
  </div>
</div>

<script>
// Clock
setInterval(()=>{document.getElementById("clock").textContent=new Date().toUTCString().slice(0,25);},1000);

// ── Nav ─────────────────────────────────────────────────────────────────────
function navTo(pageId){
  document.querySelectorAll('.page').forEach(function(p){p.classList.remove('active');});
  document.querySelectorAll('#mainNav .tab').forEach(function(t){t.classList.remove('active','drop-open');});
  document.querySelectorAll('.nav-drop').forEach(function(d){d.classList.remove('show');});
  var pg=document.getElementById('page-'+pageId);
  if(pg) pg.classList.add('active');
}
function setTabActive(tabEl){
  document.querySelectorAll('#mainNav .tab').forEach(function(t){t.classList.remove('active');});
  if(tabEl) tabEl.classList.add('active');
}

document.getElementById('mainNav').addEventListener('click', function(e){
  // Check if click is on an nd-item or inside one
  var item=e.target.closest('.nd-item');
  if(item){
    var pageId=item.getAttribute('data-page');
    var parentId=item.getAttribute('data-parent');
    navTo(pageId);
    setTabActive(document.getElementById(parentId));
    return;
  }
  // Check if click is on a direct-page tab
  var tab=e.target.closest('.tab');
  if(!tab) return;
  var directPage=tab.getAttribute('data-page');
  if(directPage){
    navTo(directPage);
    setTabActive(tab);
    return;
  }
  // It's a dropdown tab
  var dropId=tab.getAttribute('data-drop');
  if(dropId){
    var drop=document.getElementById('drop-'+dropId);
    var wasOpen=drop.classList.contains('show');
    // close all first
    document.querySelectorAll('.nav-drop').forEach(function(d){d.classList.remove('show');});
    document.querySelectorAll('.tab').forEach(function(t){t.classList.remove('drop-open');});
    document.querySelectorAll('.nav-arrow').forEach(function(a){a.style.transform='';});
    if(!wasOpen){
      drop.classList.add('show');
      tab.classList.add('drop-open');
      var arr=document.getElementById('narr-'+dropId);
      if(arr) arr.style.transform='rotate(180deg)';
    }
  }
});

document.addEventListener('click', function(e){
  if(!e.target.closest('#mainNav')){
    document.querySelectorAll('.nav-drop').forEach(function(d){d.classList.remove('show');});
    document.querySelectorAll('.tab').forEach(function(t){t.classList.remove('drop-open');});
    document.querySelectorAll('.nav-arrow').forEach(function(a){a.style.transform='';});
  }
});

function showTab(id,el){ navTo(id); }

// Collapsible
function toggle(id){
  const body=document.getElementById('body-'+id);
  const arr=document.getElementById('arr-'+id);
  const lbl=document.getElementById('lbl-'+id);
  const isOpen=body.classList.contains('open');
  body.classList.toggle('open');
  arr.classList.toggle('open');
  const map={rca:['Show RCA','Hide RCA'],persona:['Show Personas','Hide Personas']};
  lbl.textContent=isOpen?map[id][0]:map[id][1];
}

let globalData=null, curDept='All';

const SIG_LABELS={hour_zscore:"Unusual hour",new_country:"New country",auth_downgrade:"Auth downgrade",weekend_anomaly:"Weekend anomaly",login_volume_ratio:"Login volume",lateral_movement:"Lateral movement",failed_login_ratio:"Failed logins",new_device:"Unknown device",unknown_ip:"Unknown IP",ip_reputation:"IP reputation",ip_blacklisted:"IP blacklisted",simultaneous_ip:"Simultaneous session",privilege_change:"Privilege change",new_domain_group:"New domain group",malicious_process:"Malicious process"};
const DEPT_COLORS={IT:"#8b5cf6",Finance:"#4f8ef7",Management:"#e53e3e",HR:"#ea6b2c",Sales:"#22c55e",SOC:"#14b8a6"};

function sColor(s){return s>=.8?"var(--red)":s>=.6?"var(--orange)":s>=.4?"var(--yellow)":"var(--green)";}
function sCls(s){return s>=.8?"danger":s>=.6?"warn":s>=.4?"caut":"safe";}
function sLbl(s){return s>=.8?"CRITICAL":s>=.6?"HIGH":s>=.4?"MEDIUM":"LOW";}
function sBadge(s){const c=s>=.8?"bc":s>=.6?"bh":s>=.4?"bm":"bl";return `<span class="sbadge ${c}">${sLbl(s)}</span>`;}
function getDept(p){const ws=p.top_workstation||"";if(ws.includes("IT")||ws.includes("SOC-SAMI"))return"IT";if(ws.includes("FIN"))return"Finance";if(ws.includes("MGT"))return"Management";if(ws.includes("HR"))return"HR";if(ws.includes("SAL"))return"Sales";if(ws.includes("SOC"))return"SOC";return"Other";}
function buildRiskMap(d){const m={};d.scored.forEach(r=>{m[r.user]=parseFloat(r.anomaly_score||0);});d.personas.forEach(p=>{if(!(p.user in m))m[p.user]=0;});return m;}

// ── VM Events renderer ──────────────────────────────────────────────────────
// CSV columns: timestamp, user, hour_zscore, new_country, auth_downgrade,
// weekend_anomaly, login_volume_ratio, lateral_movement, failed_login_ratio,
// new_device, unknown_ip, ip_reputation, ip_blacklisted, simultaneous_ip,
// privilege_change, new_domain_group, malicious_process, anomaly_score, severity

const VM_SIGNAL_COLS=[
  "hour_zscore","failed_login_ratio","lateral_movement","login_volume_ratio",
  "ip_reputation","new_country","auth_downgrade","weekend_anomaly",
  "new_device","unknown_ip","ip_blacklisted","simultaneous_ip",
  "privilege_change","new_domain_group","malicious_process"
];

function vmSignalsFired(e){
  const fired=[];
  if(parseFloat(e.failed_login_ratio||0)>5)  fired.push("Brute Force ("+parseFloat(e.failed_login_ratio).toFixed(0)+"x)");
  if(parseFloat(e.lateral_movement||0)>3)    fired.push("Lateral Mvt ("+parseFloat(e.lateral_movement).toFixed(1)+"x)");
  if(e.ip_blacklisted==="1"||e.ip_blacklisted===1) fired.push("IP Blacklisted");
  if(e.privilege_change==="1"||e.privilege_change===1) fired.push("Priv Escalation");
  if(e.auth_downgrade==="1"||e.auth_downgrade===1) fired.push("Auth Downgrade");
  if(e.new_country==="1"||e.new_country===1) fired.push("New Country");
  if(e.malicious_process==="1"||e.malicious_process===1) fired.push("Malicious Process");
  if(e.simultaneous_ip==="1"||e.simultaneous_ip===1) fired.push("Simultaneous Session");
  if(e.new_device==="1"||e.new_device===1) fired.push("Unknown Device");
  if(e.unknown_ip==="1"||e.unknown_ip===1) fired.push("Unknown IP");
  return fired;
}

function renderVMEvents(d){
  const vm=d.vm_events||[];
  const sorted=[...vm].sort((a,b)=>parseFloat(b.anomaly_score||0)-parseFloat(a.anomaly_score||0));

  // ── Overview mini-feed (inside Overview tab) ──
  const feedEl=document.getElementById("vmFeed");
  const badgeEl=document.getElementById("vmBadge");
  if(feedEl){
    if(!vm.length){
      if(badgeEl)badgeEl.textContent="No data";
      feedEl.innerHTML='<div style="color:var(--t4);font-size:11px;font-family:var(--mono)">No VM events — run vm_log_collector.py first.</div>';
    } else {
      const attacks=vm.filter(e=>parseFloat(e.anomaly_score||0)>=0.5);
      if(badgeEl)badgeEl.textContent=attacks.length+" attacks";
      feedEl.innerHTML=sorted.slice(0,5).map(e=>{
        const sc=parseFloat(e.anomaly_score||0),col=sColor(sc);
        const fired=vmSignalsFired(e);
        const ts=(e.timestamp||"").slice(11,19)||"—";
        return `<div class="aitem ${sc>=.8?"ac":sc>=.6?"ah":"am"}">
          <div class="a-top">
            <div class="a-user">${e.user||"VM"}</div>
            <div class="a-score" style="color:${col}">${sc.toFixed(3)} ${sLbl(sc)}</div>
          </div>
          <div class="a-ip">${ts} · ${(e.severity||"").replace(/[^\w\s]/g,"").trim()}</div>
          <div class="a-desc">${fired.slice(0,3).join(" · ")||"No signals fired"}</div>
        </div>`;
      }).join("");
    }
  }

  // ── VM Monitor page ──
  renderVMPage(sorted);

  // ── Topbar pill ──
  updateAttackPill(sorted);
}

function renderVMPage(sorted){
  const total=sorted.length;
  const crit=sorted.filter(e=>parseFloat(e.anomaly_score||0)>=0.85).length;
  const susp=sorted.filter(e=>{const s=parseFloat(e.anomaly_score||0);return s>=0.5&&s<0.85;}).length;
  const norm=sorted.filter(e=>parseFloat(e.anomaly_score||0)<0.5).length;
  const setEl=(id,v)=>{const el=document.getElementById(id);if(el)el.textContent=v;};
  setEl("vmKpiCrit",crit); setEl("vmKpiSusp",susp); setEl("vmKpiNorm",norm); setEl("vmKpiTotal",total);
  const badge=document.getElementById("vmPageBadge");
  if(badge)badge.textContent=total+" events · "+crit+" critical";
  const alertBadge=document.getElementById("vmAlertBadge");
  if(alertBadge)alertBadge.textContent=crit+" critical";

  const wrap=document.getElementById("vmTableWrap");
  const alertFeed=document.getElementById("vmAlertFeed");
  if(!wrap)return;

  if(!total){
    wrap.innerHTML='<div style="color:var(--t4);font-size:11px;font-family:var(--mono);padding:10px">No VM events — run vm_log_collector.py first.</div>';
    if(alertFeed)alertFeed.innerHTML='<div style="color:var(--t4);font-size:11px;font-family:var(--mono)">No attacks detected.</div>';
    return;
  }

  // Table: score + user + timestamp + key signals
  const displayCols=["anomaly_score","user","timestamp","hour_zscore","failed_login_ratio","lateral_movement","ip_blacklisted","privilege_change","severity"];
  const hdrs=["Score","User","Timestamp","Hour Z","Brute Force","Lateral Mvt","IP Blacklisted","Priv Esc","Severity"];
  wrap.innerHTML=`<div style="overflow-x:auto"><table class="vm-table">
    <thead><tr>${hdrs.map(h=>`<th>${h}</th>`).join("")}</tr></thead>
    <tbody>${sorted.map(e=>{
      const sc=parseFloat(e.anomaly_score||0),col=sColor(sc);
      return `<tr>
        <td><span style="color:${col};font-weight:700">${sc.toFixed(3)}</span> ${sBadge(sc)}</td>
        <td style="color:var(--t1)">${e.user||"—"}</td>
        <td style="font-size:9px;color:var(--t4)">${(e.timestamp||"").slice(0,19).replace("T"," ")||"—"}</td>
        <td style="color:${parseFloat(e.hour_zscore||0)>3?"var(--red)":"var(--t4)"}">${parseFloat(e.hour_zscore||0).toFixed(1)}</td>
        <td style="color:${parseFloat(e.failed_login_ratio||0)>5?"var(--red)":"var(--t4)"}">${parseFloat(e.failed_login_ratio||0).toFixed(0)}x</td>
        <td style="color:${parseFloat(e.lateral_movement||0)>3?"var(--red)":"var(--t4)"}">${parseFloat(e.lateral_movement||0).toFixed(1)}x</td>
        <td style="color:${(e.ip_blacklisted==="1"||e.ip_blacklisted===1)?"var(--red)":"var(--green)"}">${(e.ip_blacklisted==="1"||e.ip_blacklisted===1)?"YES":"NO"}</td>
        <td style="color:${(e.privilege_change==="1"||e.privilege_change===1)?"var(--red)":"var(--green)"}">${(e.privilege_change==="1"||e.privilege_change===1)?"YES":"NO"}</td>
        <td>${(e.severity||"—").replace(/[^\w\s]/g,"").trim()}</td>
      </tr>`;
    }).join("")}</tbody>
  </table></div>`;

  // Alert feed on VM page
  if(alertFeed){
    const attacks=sorted.filter(e=>parseFloat(e.anomaly_score||0)>=0.5);
    if(!attacks.length){
      alertFeed.innerHTML='<div style="color:var(--green);font-size:11px;font-family:var(--mono)">No VM attacks detected.</div>';
      return;
    }
    alertFeed.innerHTML=attacks.map(e=>{
      const sc=parseFloat(e.anomaly_score||0),col=sColor(sc);
      const fired=vmSignalsFired(e);
      const ts=(e.timestamp||"").slice(0,19).replace("T"," ")||"—";
      return `<div class="aitem ${sc>=.8?"ac":sc>=.6?"ah":"am"}">
        <div class="a-top">
          <div class="a-user">${e.user||"VM"}</div>
          <div class="a-score" style="color:${col}">${sc.toFixed(3)} ${sLbl(sc)}</div>
        </div>
        <div class="a-ip">${ts}</div>
        <div class="a-desc">${fired.join(" · ")||"Anomaly detected"}</div>
      </div>`;
    }).join("");
  }
}

// ── Topbar attack pill ──────────────────────────────────────────────────────
function updateAttackPill(sorted){
  const pill=document.getElementById("attackPill");
  if(!pill)return;
  const criticals=sorted.filter(e=>parseFloat(e.anomaly_score||0)>=0.85);
  if(!criticals.length){pill.classList.remove("show");return;}
  const top=criticals[0];
  const sc=parseFloat(top.anomaly_score||0);
  document.getElementById("pillTxt").textContent="CRITICAL ATTACK — "+(top.user||"VM");
  document.getElementById("pillScore").textContent=sc.toFixed(3);
  pill.classList.add("show");
}

async function loadData(){
  try{
    const r=await fetch("/api/data"); globalData=await r.json();
    const d=globalData;
    document.getElementById("kT").textContent=d.total;
    document.getElementById("kC").textContent=d.critical;
    document.getElementById("kH").textContent=d.high_med;
    // Fixed detection rate: attacks correctly detected / total attacks
    const dr=d.detection_rate||0;
    const fp=d.false_positives||0;
    document.getElementById("kDR").textContent=dr+"%";
    document.getElementById("kDRsub").textContent=`${d.detected||d.total-d.low||0} / ${d.total_attacks||"?"} attacks detected`;
    document.getElementById("kFP").textContent=fp===0?"0 false positives":fp+" false positive"+(fp>1?"s":"");
    document.getElementById("alertFeedBadge").textContent=d.alerts.length+" alerts";
    renderScoreBars(d); renderAlertFeed(d); renderRCA(d);
    renderPersonaTable(d); renderTimeline(d); renderRiskScores(d);
    populateCompareSelect(d);
    renderVMEvents(d);
    renderChart(d.chart_data||[]);
    renderHeatmap(d.heatmap_data||[]);
  }catch(e){console.log(e);}
}

// ── Temporal chart (SVG) ─────────────────────────────────────────────────────
function renderChart(data){
  const svg=document.getElementById("chartSvg");
  const badge=document.getElementById("chartBadge");
  if(!svg||!data.length){if(badge)badge.textContent="No data";return;}
  if(badge)badge.textContent=data.length+" days";
  const W=svg.parentElement.clientWidth||800, H=160;
  const pad={t:10,r:16,b:30,l:40};
  const cw=W-pad.l-pad.r, ch=H-pad.t-pad.b;
  const maxN=Math.max(...data.map(d=>d.normal),1);
  const maxA=Math.max(...data.map(d=>d.attack),1);
  const maxY=Math.max(maxN,maxA,1);
  const xs=data.map((_,i)=>pad.l+i*(cw/(data.length-1||1)));
  const yn=data.map(d=>pad.t+ch-(d.normal/maxY)*ch);
  const ya=data.map(d=>pad.t+ch-(d.attack/maxY)*ch);
  const poly=(pts,color,fill)=>{
    const line=pts.map((y,i)=>`${xs[i]},${y}`).join(" ");
    const area=[`${xs[0]},${pad.t+ch}`,...pts.map((y,i)=>`${xs[i]},${y}`),`${xs[xs.length-1]},${pad.t+ch}`].join(" ");
    return `<polygon points="${area}" fill="${fill}" opacity=".12"/>
            <polyline points="${line}" fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round"/>`;
  };
  // Y-axis ticks
  const ticks=[0,.25,.5,.75,1].map(t=>{
    const y=pad.t+ch-(t*ch);
    const v=Math.round(t*maxY);
    return `<line x1="${pad.l-4}" y1="${y}" x2="${W-pad.r}" y2="${y}" stroke="rgba(255,255,255,.04)"/>
            <text x="${pad.l-7}" y="${y+4}" text-anchor="end" font-size="8" fill="#5a7090" font-family="JetBrains Mono,monospace">${v}</text>`;
  }).join("");
  // X-axis labels (every 7 days)
  const xlbls=data.map((d,i)=>{
    if(i%7!==0&&i!==data.length-1)return "";
    return `<text x="${xs[i]}" y="${H-6}" text-anchor="middle" font-size="7" fill="#5a7090" font-family="JetBrains Mono,monospace">${d.date.slice(5)}</text>`;
  }).join("");
  // Dots for attacks
  const adots=data.map((d,i)=>d.attack>0?
    `<circle cx="${xs[i]}" cy="${ya[i]}" r="3" fill="var(--red)" opacity=".8"/>`:"").join("");
  svg.setAttribute("viewBox",`0 0 ${W} ${H}`);
  svg.setAttribute("preserveAspectRatio","none");
  svg.innerHTML=ticks+poly(yn,"#4f8ef7","#4f8ef7")+poly(ya,"#e53e3e","#e53e3e")+adots+xlbls;
  // Tooltip
  const tooltip=document.getElementById("chartTooltip");
  svg.onmousemove=e=>{
    const rect=svg.getBoundingClientRect();
    const mx=e.clientX-rect.left;
    const idx=Math.min(data.length-1,Math.max(0,Math.round((mx-pad.l)/(cw/(data.length-1||1)))));
    const pt=data[idx];
    if(!pt)return;
    tooltip.style.display="block";
    tooltip.style.left=(xs[idx]/W*100)+"%";
    tooltip.style.top="0px";
    tooltip.innerHTML=`<strong>${pt.date}</strong><br>Normal: <span style="color:var(--blue)">${pt.normal}</span>  Attacks: <span style="color:var(--red)">${pt.attack}</span>`;
  };
  svg.onmouseleave=()=>{tooltip.style.display="none";};
}

// ── Pipeline Refresh ─────────────────────────────────────────────────────────
let refreshInterval=null;
async function startRefresh(){
  if(refreshInterval)return;
  await fetch("/api/refresh",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
  document.getElementById("refreshOverlay").classList.add("show");
  document.getElementById("refreshBtn").classList.add("spinning");
  document.getElementById("refreshError").textContent="";
  refreshInterval=setInterval(pollRefresh,800);
}
async function pollRefresh(){
  const r=await fetch("/api/refresh_status"); const s=await r.json();
  const pct=s.total>0?Math.round((s.step/s.total)*100):0;
  document.getElementById("refreshBar").style.width=pct+"%";
  document.getElementById("refreshLabel").textContent=s.label||"Running...";
  document.getElementById("refreshStep").textContent=`Step ${s.step} / ${s.total}`;
  if(s.error){
    document.getElementById("refreshError").textContent=s.error;
    clearInterval(refreshInterval);refreshInterval=null;
    document.getElementById("refreshBtn").classList.remove("spinning");
    setTimeout(()=>document.getElementById("refreshOverlay").classList.remove("show"),4000);
  }
  if(s.done){
    clearInterval(refreshInterval);refreshInterval=null;
    document.getElementById("refreshBtn").classList.remove("spinning");
    document.getElementById("refreshLabel").textContent="Done! Reloading data...";
    document.getElementById("refreshBar").style.width="100%";
    setTimeout(async()=>{
      await loadData();
      document.getElementById("refreshOverlay").classList.remove("show");
    },1000);
  }
}

// ── Export ───────────────────────────────────────────────────────────────────
function exportCSV(){
  if(!globalData||!globalData.scored.length){alert("No data to export.");return;}
  const rows=globalData.scored;
  const cols=Object.keys(rows[0]);
  const csv=[cols.join(","),...rows.map(r=>cols.map(c=>`"${(r[c]||"").replace(/"/g,'""')}"`).join(","))].join("\n");
  const blob=new Blob([csv],{type:"text/csv"});
  const a=document.createElement("a");
  a.href=URL.createObjectURL(blob);
  a.download=`aiops_alerts_${new Date().toISOString().slice(0,10)}.csv`;
  a.click();
}
function exportPDF(){
  window.print();
}

function renderScoreBars(d){
  const el=document.getElementById("scoreBars");
  if(!d.scored.length){el.innerHTML='<div style="color:var(--t4);font-size:11px;font-family:var(--mono)">Run py RUN_ALL.py first.</div>';return;}
  const lastInj=window._lastInjectedScenario||"";
  el.innerHTML=d.scored.map(r=>{
    const sc=parseFloat(r.anomaly_score||0),col=sColor(sc);
    const isInj=r.scenario&&r.scenario.startsWith("Z_INJECTED");
    const isNew=lastInj&&r.scenario===lastInj;
    const dept=r.department||"—";
    const dc=DEPT_COLORS[dept]||"#8b5cf6";
    const ini=isInj?"💉":(dept.slice(0,3)).toUpperCase();
    const tag=isInj?'<span class="injected-tag">INJECTED</span>':"";
    return `<div class="srow${isNew?" row-injected":""}" onclick="openInvestigate('${(r.user||"").replace(/'/g,"\\'")}')">
      <div class="savatar" style="background:${dc}22;color:${dc};">${ini}</div>
      <div class="sinfo"><div class="sname">${(r.user||"?").split("@")[0]}${tag}</div><div class="sip">${r.ip_address||"—"}</div></div>
      <div class="sbar-w"><div class="sbar" style="width:${sc*100}%;background:${col}"></div></div>
      <div class="sval" style="color:${col}">${sc.toFixed(3)}</div>
      ${sBadge(sc)}
    </div>`;
  }).join("");
  if(lastInj) setTimeout(()=>{window._lastInjectedScenario=null;},2000);
}

function ackKey(r){return `${r.user}::${r.scenario}`;}
function getAck(r){return (globalData&&globalData.ack_state)||{},[ackKey(r)]||(globalData?.ack_state?.[ackKey(r)])||null;}
function ackBadge(ack){
  if(!ack)return "";
  const icons={CONFIRMED:"🔴 CONFIRMED",INVESTIGATING:"🟠 INVESTIGATING",FALSE_POSITIVE:"🟢 FALSE POSITIVE"};
  return `<div class="ack-status ${ack.status}">${icons[ack.status]||ack.status}</div>
          <div class="ack-analyst">${ack.analyst} · ${ack.timestamp?.slice(11,16)||""}</div>`;
}
function ackButtons(r,compact=false){
  const k=encodeURIComponent(JSON.stringify({user:r.user,scenario:r.scenario}));
  return `<div class="ack-bar">
    <button class="ack-btn confirm"    onclick="doAck(${k},'CONFIRMED')">✓ Confirm</button>
    <button class="ack-btn investigate" onclick="doAck(${k},'INVESTIGATING')">🔍 Investigate</button>
    <button class="ack-btn fp"          onclick="doAck(${k},'FALSE_POSITIVE')">✗ False Positive</button>
  </div>`;
}

function renderAlertFeed(d){
  const el=document.getElementById("alertFeed");
  if(!d.alerts.length){el.innerHTML='<div style="color:var(--green);font-size:11px;font-family:var(--mono)">✓ No active alerts</div>';return;}
  const acks=d.ack_state||{};
  const unacked=d.alerts.filter(r=>!acks[ackKey(r)]).length;
  document.getElementById("alertFeedBadge").textContent=`${d.alerts.length} alerts · ${unacked} new`;
  el.innerHTML=d.alerts.map(r=>{
    const sc=parseFloat(r.anomaly_score||0);
    const cls=sc>=.8?"ac":sc>=.6?"ah":"am";
    const blk=(r.ip_blacklisted==="True"||r.ip_blacklisted==="1")?'<span class="blk-tag">BLACKLISTED</span>':"";
    const ack=acks[ackKey(r)]||null;
    const ackedCls=ack?` acked-${ack.status.toLowerCase().replace("_","-")}`:"";
    return `<div class="aitem ${cls}${ackedCls}">
      <div class="a-top">
        <div class="a-user">${(r.user||"?").split("@")[0]}</div>
        <div class="a-score" style="color:${sColor(sc)}">${sc.toFixed(3)} ${sLbl(sc)}</div>
      </div>
      <div class="a-ip">${r.ip_address||"—"}${blk}</div>
      <div class="a-desc">${r.scenario||""} · ${r.workstation||"—"}</div>
      ${ack ? ackBadge(ack)+`<div class="ack-bar"><button class="ack-btn clear" onclick="doAck('${encodeURIComponent(JSON.stringify({user:r.user,scenario:r.scenario}))}','CLEAR')">↩ Clear</button></div>` : ackButtons(r)}
    </div>`;
  }).join("");
  // Update SOC workflow badge
  const badge=document.getElementById("unackedBadge");
  if(badge){
    badge.textContent=unacked;
    badge.style.display=unacked>0?"inline-flex":"none";
  }
  renderSOCQueue();
}

function renderRCA(d){
  const el=document.getElementById("rcaContent");
  const countEl=document.getElementById("rcaCount");
  if(!d.rca||!d.rca.length){
    el.innerHTML='<div style="color:var(--t4);font-size:11px;font-family:var(--mono)">No RCA data — run py RUN_ALL.py</div>';
    countEl.textContent="0 alerts"; return;
  }
  countEl.textContent=d.rca.length+" alerts analysed";
  el.innerHTML=d.rca.map(r=>{
    const sc=parseFloat(r.score||0),col=sColor(sc);
    const cls=sc>=.8?"rc":sc>=.6?"rh":"rm";
    const chain=(r.causal_chain||[]).slice(0,5).map((c,i)=>{
      const [label,reason]=Array.isArray(c)?c:[c.label||c[0],c.reason||c[1]];
      return `<div class="chain-item"><span class="chain-n">${i+1}.</span><div><div class="chain-l">${label}</div><div class="chain-r">${reason}</div></div></div>`;
    }).join("");
    return `<div class="rca-card ${cls}">
      <div class="rca-hdr">
        <div><div class="rca-user">${(r.user||"?").split("@")[0]}</div><div class="rca-meta">IP: ${r.ip_address||"—"} · WS: ${r.workstation||"—"}</div></div>
        <div class="rca-score" style="color:${col}">${sc.toFixed(3)}</div>
      </div>
      <div class="rca-pattern">${r.pattern||"—"}</div>
      <div class="rca-mitre">${r.mitre||"—"}</div>
      ${r.ip_context?`<div class="rca-ctx ip">${r.ip_context}</div>`:""}
      ${r.domain_context?`<div class="rca-ctx dom">${r.domain_context}</div>`:""}
      ${chain}
    </div>`;
  }).join("");
}

function renderPersonaTable(d){
  const el=document.getElementById("personaContent");
  const countEl=document.getElementById("personaCount");
  if(!d.personas.length){el.innerHTML='<div style="color:var(--t4)">No personas yet.</div>';return;}
  countEl.textContent=d.personas.length+" profiles";
  const cols=["user","avg_hour","top_country","top_auth","avg_resources","top_workstation"];
  const hdrs=["User","Avg Hour","Country","Auth","Avg Resources","Workstation"];
  el.innerHTML=`<table class="ptable"><thead><tr>${hdrs.map(h=>`<th>${h}</th>`).join("")}</tr></thead><tbody>
    ${d.personas.map(p=>{
      const dept=getDept(p);
      const dc=DEPT_COLORS[dept]||"#64748b";
      return `<tr>${cols.map((c,i)=>{
        let v=p[c]||"—";
        if(c==="avg_hour"||c==="avg_resources") v=parseFloat(v).toFixed(1);
        if(i===0) v=`<span style="color:${dc};font-weight:500">${v}</span>`;
        return `<td>${v}</td>`;
      }).join("")}</tr>`;
    }).join("")}
  </tbody></table>`;
}

function renderTimeline(d){
  const el=document.getElementById("timelineContent");
  if(!d.scored||!d.scored.length){el.innerHTML='<div style="color:var(--t4);font-size:11px;font-family:var(--mono)">Run py RUN_ALL.py first.</div>';return;}
  const sorted=[...d.scored].sort((a,b)=>parseFloat(b.anomaly_score||0)-parseFloat(a.anomaly_score||0));
  const mttd={C_credential_theft:47,D_vm_spike:62,E_lateral_movement:85,F_insider_threat:120,G_ceo_compromise:38,H_data_exfil:95,I_account_sharing:140,J_ransomware:29};
  el.innerHTML=`<div class="timeline">${sorted.map(r=>{
    const sc=parseFloat(r.anomaly_score||0);
    const sev=sc>=.8?"critical":sc>=.6?"high":sc>=.4?"medium":"normal";
    const col=sColor(sc);
    const det=mttd[r.scenario];
    const signals=[];
    if(parseFloat(r.hour_zscore||0)>3)signals.push("Unusual hour");
    if(r.new_country==="1"||r.new_country==="True")signals.push("New country");
    if(r.ip_blacklisted==="True")signals.push("IP blacklisted");
    if(r.privilege_change==="True")signals.push("Privilege escalation");
    if(r.malicious_process==="1"||r.malicious_process==="True")signals.push("Malicious process");
    if(parseFloat(r.lateral_movement||0)>3)signals.push("Lateral movement");
    return `<div class="tl-item">
      <div class="tl-dot ${sev}"></div>
      <div class="tl-scen">${r.scenario}</div>
      <div class="tl-title" style="color:${col}">${(r.user||"?").split("@")[0]} — ${sc.toFixed(3)} ${sBadge(sc)}</div>
      <div class="tl-user">IP: ${r.ip_address||"—"} · WS: ${r.workstation||"—"}</div>
      ${signals.length?`<div class="tl-signals">${signals.map(s=>`<span class="tl-sig ${sc>=.4?"fired":""}">${s}</span>`).join("")}</div>`:""}
      ${det?`<div class="tl-mttd">⚡ Detected in ${det} seconds automatically</div>`:`<div style="color:var(--green);font-size:10px;font-family:var(--mono)">✓ Normal behaviour — no alert</div>`}
    </div>`;
  }).join("")}</div>
  <div class="mttd-banner">⚡ Average MTTD: <strong>${Math.round([47,62,85,120,38,95,29].reduce((a,b)=>a+b,0)/7)} seconds</strong> — vs industry average of 197 days without AIOps</div>`;
}

function populateCompareSelect(d){
  const sel=document.getElementById("compUserSelect");
  const users=[...new Set(d.scored.map(r=>r.user))].filter(Boolean);
  sel.innerHTML='<option value="">— Select a user to compare —</option>'+users.map(u=>`<option value="${u}">${u}</option>`).join("");
}

function renderComparison(){
  const user=document.getElementById("compUserSelect").value;
  const grid=document.getElementById("compGrid");
  if(!user||!globalData){grid.innerHTML='<div style="color:var(--t4);font-size:12px;font-family:var(--mono);grid-column:1/-1">Select a user above.</div>';return;}
  const d=globalData;
  const persona=d.personas.find(p=>p.user===user);
  const scored=d.scored.find(r=>r.user===user);
  if(!persona){grid.innerHTML='<div style="color:var(--t4);font-size:12px;font-family:var(--mono);grid-column:1/-1">No persona data for this user.</div>';return;}
  const sc=scored?parseFloat(scored.anomaly_score||0):0;
  const isAttack=sc>=0.4;
  const rows=[
    {l:"Login hour",n:`~${parseFloat(persona.avg_hour||0).toFixed(1)}h (±${parseFloat(persona.std_hour||0).toFixed(1)})`,a:scored?`${parseFloat(scored.hour||0).toFixed(1)}h`:"—",f:parseFloat(scored?.hour_zscore||0)>3},
    {l:"Country",n:persona.top_country||"Tunisia",a:scored?.country||"—",f:scored?.new_country==="1"},
    {l:"Auth method",n:persona.top_auth||"—",a:scored?.auth_method||"—",f:scored?.auth_downgrade==="1"},
    {l:"IP address",n:"Known internal IP",a:scored?.ip_address||"—",f:scored?.unknown_ip==="1"||scored?.ip_blacklisted==="True"},
    {l:"Workstation",n:persona.top_workstation||"—",a:scored?.workstation||"—",f:scored?.new_device==="1"},
    {l:"Resources/hr",n:`~${parseFloat(persona.avg_resources||0).toFixed(1)}`,a:scored?.resources_accessed||"—",f:parseFloat(scored?.lateral_movement||0)>3},
    {l:"Failed logins",n:`~${parseFloat(persona.avg_failed_logins||0).toFixed(1)}`,a:scored?.failed_logins||"0",f:parseFloat(scored?.failed_login_ratio||0)>5},
    {l:"Weekend login",n:`${Math.round(parseFloat(persona.weekend_rate||0)*100)}%`,a:scored?.is_weekend==="True"?"Yes":"No",f:scored?.weekend_anomaly==="1"},
    {l:"Domain groups",n:persona.normal_groups?.split("|").slice(0,2).join(", ")||"—",a:scored?.domain_groups||"—",f:scored?.privilege_change==="True"},
  ];
  grid.innerHTML=`
    <div class="comp-card normal">
      <div class="comp-hdr"><div><div class="comp-title n">Normal Behaviour</div><div style="font-size:10px;color:var(--t4);font-family:var(--mono);margin-top:2px">${user} · 60-day baseline</div></div></div>
      ${rows.map(row=>`<div class="comp-row"><span class="comp-lbl">${row.l}</span><span class="comp-vn">${row.n}</span></div>`).join("")}
      <div class="comp-score-box n"><div class="comp-score-num" style="color:var(--green)">0.000</div><div class="comp-score-lbl" style="color:var(--green)">NORMAL — No alert triggered</div></div>
    </div>
    <div class="comp-card ${isAttack?"attack":"normal"}">
      <div class="comp-hdr"><div><div class="comp-title ${isAttack?"a":"n"}">${isAttack?"Anomalous Event":"Normal Event"}</div><div style="font-size:10px;color:var(--t4);font-family:var(--mono);margin-top:2px">${scored?.scenario||"No event"} · live</div></div></div>
      ${rows.map(row=>`<div class="comp-row"><span class="comp-lbl">${row.l}</span><span class="${row.f?"comp-va":"comp-vok"}">${row.a}${row.f?" ⚠":""}</span></div>`).join("")}
      <div class="comp-score-box ${isAttack?"a":"n"}"><div class="comp-score-num" style="color:${sColor(sc)}">${sc.toFixed(3)}</div><div class="comp-score-lbl" style="color:${sColor(sc)}">${sLbl(sc)} ${isAttack?"— ALERT TRIGGERED":"— No alert"}</div></div>
    </div>`;
}

function renderRiskScores(d){
  if(!d.personas||!d.personas.length)return;
  const riskMap=buildRiskMap(d);
  const all=Object.values(riskMap);
  document.getElementById("rsCrit").textContent=all.filter(s=>s>=.8).length;
  document.getElementById("rsHigh").textContent=all.filter(s=>s>=.6&&s<.8).length;
  document.getElementById("rsMed").textContent=all.filter(s=>s>=.4&&s<.6).length;
  document.getElementById("rsLow").textContent=all.filter(s=>s<.4).length;
  const df=document.getElementById("deptFilter");
  if(df.children.length===0){
    ["All","IT","Finance","Management","HR","Sales","SOC"].forEach(dep=>{
      const btn=document.createElement("button");
      btn.className="dept-btn"+(dep==="All"?" active":"");
      btn.textContent=dep;
      btn.onclick=()=>{curDept=dep;document.querySelectorAll(".dept-btn").forEach(b=>b.classList.remove("active"));btn.classList.add("active");if(globalData)renderRiskGrid(globalData,buildRiskMap(globalData),dep);};
      df.appendChild(btn);
    });
  }
  renderRiskGrid(d,riskMap,curDept);
}

function renderRiskGrid(d,riskMap,deptFilter){
  const grid=document.getElementById("riskGrid");
  let personas=[...d.personas].sort((a,b)=>(riskMap[b.user]||0)-(riskMap[a.user]||0));
  if(deptFilter&&deptFilter!=="All")personas=personas.filter(p=>getDept(p)===deptFilter);
  if(!personas.length){grid.innerHTML='<div style="color:var(--t4);font-size:12px;font-family:var(--mono)">No users in this department.</div>';return;}
  grid.innerHTML=personas.map(p=>{
    const sc=riskMap[p.user]||0,col=sColor(sc);
    const cls=sc>=.8?"rc":sc>=.6?"rh":sc>=.4?"rm":"";
    const dept=getDept(p);
    const name=p.user.split("@")[0].split(".").map(w=>w.charAt(0).toUpperCase()+w.slice(1)).join(" ");
    const scored=d.scored.find(r=>r.user===p.user);
    const tags=[];
    if(scored?.ip_blacklisted==="True")tags.push({text:"IP BLACKLISTED",cls:"danger"});
    if(scored?.privilege_change==="True")tags.push({text:"PRIV ESCALATION",cls:"danger"});
    if(scored?.malicious_process==="1"||scored?.malicious_process==="True")tags.push({text:"MALICIOUS PROCESS",cls:"danger"});
    if(sc===0)tags.push({text:"CLEAN",cls:"ok"});
    return `<div class="risk-card ${cls}">
      <div class="risk-hdr">
        <div><div class="risk-name">${name}</div><div class="risk-meta">${dept} · ${p.top_auth||"—"} · ${p.top_workstation||"—"}</div></div>
        <div class="risk-score-num" style="color:${col}">${sc.toFixed(3)}</div>
      </div>
      <div class="risk-bar-w"><div class="risk-bar" style="width:${sc*100}%;background:${col}"></div></div>
      <div class="risk-tags">
        ${tags.map(t=>`<span class="rtag ${t.cls}">${t.text}</span>`).join("")}
        <span class="rtag">hr: ${parseFloat(p.avg_hour||0).toFixed(1)}</span>
        <span class="rtag">res: ${parseFloat(p.avg_resources||0).toFixed(1)}</span>
      </div>
    </div>`;
  }).join("");
}

// Simulation
const SIM_DATA={
  credential:{name:"Credential Theft + Brute Force",user:"nouba.raouafi@insomea.com",ip:"185.234.72.19 (Russia) — BLACKLISTED C2",desc:"Login at 3AM from Russia after 12 failed attempts",mitre:"T1110 · T1078",signals:["failed_login_ratio","auth_downgrade","ip_blacklisted","unknown_ip","new_country","hour_zscore","privilege_change","new_device","simultaneous_ip","malicious_process","lateral_movement","new_domain_group"],actions:["Suspend nouba.raouafi@insomea.com immediately","Block IP 185.234.72.19 on all interfaces","Remove account from Domain Admins","Revoke all active sessions","Kill svc_update.exe on UNKNOWN-RU-PC","Preserve logs for 90-day forensics"]},
  vm_spike:{name:"VM Provisioning Attack",user:"sarra.belhaj@insomea.com",ip:"104.218.63.72 — VPN exit node",desc:"47 VMs deployed in 10 minutes — the Insomea real incident",mitre:"T1578 · T1496",signals:["hour_zscore","weekend_anomaly","unknown_ip","ip_reputation","new_device","login_volume_ratio","malicious_process","lateral_movement","new_domain_group"],actions:["Delete all unauthorized VMs immediately","Suspend sarra.belhaj@insomea.com","Block IP 104.218.63.72","Audit Azure cost dashboard","Report to Microsoft Azure support"]},
  lateral:{name:"Lateral Movement — Pass-the-Hash",user:"karim.mansour@insomea.com",ip:"10.0.1.301 — internal (compromised)",desc:"40 servers accessed using stolen NTLM hash — Mimikatz",mitre:"T1550.002 · T1021",signals:["hour_zscore","new_device","malicious_process","privilege_change","new_domain_group","simultaneous_ip","lateral_movement","login_volume_ratio"],actions:["Isolate karim's workstation from network","Reset all Kerberos tickets (krbtgt)","Remove account from Domain Admins","Audit which 40 servers were accessed","Check for data exfiltration","Run full AD security audit"]}
};
let curScen="credential",simInt=null;

function selScen(k,btn){
  if(document.getElementById("simBadge").classList.contains("run"))return;
  curScen=k;document.querySelectorAll(".scen-btn").forEach(b=>b.classList.remove("sel"));btn.classList.add("sel");
  const s=SIM_DATA[k];
  document.getElementById("simName").textContent=s.name;
  document.getElementById("simUser").textContent=s.user;
  document.getElementById("simIP").textContent=s.ip;
  document.getElementById("simDesc").textContent=s.desc;
  document.getElementById("simMitre").textContent=s.mitre;
  doReset();
}

function buildGrid(k){
  const g=document.getElementById("sigGrid");g.innerHTML="";
  SIM_DATA[k].signals.forEach(sig=>{
    const div=document.createElement("div");div.className="sig-item";div.id="si_"+sig;
    div.innerHTML=`<div class="sig-dot" id="sd_${sig}"></div><div class="sig-name" id="sn_${sig}">${SIG_LABELS[sig]||sig}</div>`;
    g.appendChild(div);
  });
}

async function launch(){
  document.getElementById("launchBtn").disabled=true;
  const badge=document.getElementById("simBadge");
  badge.textContent="● RUNNING";badge.classList.add("run");
  document.getElementById("simPanel").classList.add("active");
  document.getElementById("actList").classList.remove("vis");
  document.getElementById("elog").innerHTML="";
  buildGrid(curScen);
  await fetch("/api/simulate",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({scenario:curScen})});
  simInt=setInterval(pollSim,300);
}

async function pollSim(){
  const r=await fetch("/api/sim_state");const s=await r.json();
  const score=s.score,pct=(s.step/15)*100;
  const ring=document.getElementById("ring"),num=document.getElementById("ringNum");
  ring.className="ring "+sCls(score);num.textContent=score.toFixed(3);num.style.color=sColor(score);
  const pb=document.getElementById("prog");pb.style.width=pct+"%";pb.style.background=sColor(score);
  Object.keys(s.signals).forEach(sig=>{
    const dot=document.getElementById("sd_"+sig),name=document.getElementById("sn_"+sig),item=document.getElementById("si_"+sig);
    if(dot)dot.classList.add("fired");if(name)name.classList.add("fired");if(item)item.classList.add("fired");
  });
  const log=document.getElementById("elog");
  if(s.log.length>log.querySelectorAll(".eline").length){
    const last=s.log[s.log.length-1];
    // Trigger critical banner + topbar pill
    showCriticalBanner({anomaly_score:last.score,timestamp:last.time});
    if(last.score>=0.85){
      const s=SIM_DATA[curScen];
      document.getElementById("pillTxt").textContent="CRITICAL ATTACK — "+s.user.split("@")[0];
      document.getElementById("pillScore").textContent=last.score.toFixed(3);
      document.getElementById("attackPill").classList.add("show");
    }
    const line=document.createElement("div");line.className="eline";
    line.innerHTML=`<span class="et">${last.time}</span><span class="el">${last.label}</span><span class="es">→ ${last.score.toFixed(3)}</span>`;
    log.appendChild(line);log.scrollTop=log.scrollHeight;
  }
  if(!s.running&&s.step>0){
    clearInterval(simInt);
    const badge=document.getElementById("simBadge");
    badge.textContent=score>=.8?"CRITICAL":"ALERT";badge.classList.remove("run");
    document.getElementById("actItems").innerHTML=SIM_DATA[curScen].actions.map((a,i)=>
      `<div class="act-item"><span class="act-n">${String(i+1).padStart(2,"0")}</span>${a}</div>`).join("");
    document.getElementById("actList").classList.add("vis");
    document.getElementById("launchBtn").disabled=false;
  }
}

async function doReset(){
  clearInterval(simInt);
  await fetch("/api/reset",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
  document.getElementById("simBadge").textContent="READY";
  document.getElementById("simBadge").classList.remove("run");
  document.getElementById("simPanel").classList.remove("active");
  document.getElementById("ringNum").textContent="0.000";
  document.getElementById("ringNum").style.color="var(--green)";
  document.getElementById("ring").className="ring safe";
  document.getElementById("prog").style.width="0%";
  document.getElementById("elog").innerHTML='<div style="color:var(--t4)">► Waiting for simulation to start…</div>';
  document.getElementById("actList").classList.remove("vis");
  document.getElementById("launchBtn").disabled=false;
  buildGrid(curScen);
}
// ── CRITICAL BANNER ──────────────────────────────────────────────────────────
let bannerDismissed=false;
let lastBannerTimestamp="";

function showCriticalBanner(event){
  const sc=parseFloat(event.anomaly_score||0);
  const ts=event.timestamp||"";
  if(sc<0.85||bannerDismissed||ts===lastBannerTimestamp)return;
  lastBannerTimestamp=ts;
  const fired=[];
  if(parseFloat(event.failed_login_ratio||0)>10) fired.push(`Brute Force ${parseFloat(event.failed_login_ratio||0).toFixed(0)}x`);
  if(parseFloat(event.lateral_movement||0)>5) fired.push(`Lateral ${parseFloat(event.lateral_movement||0).toFixed(1)}x`);
  if(event.privilege_change==="1") fired.push("Priv Escalation");
  if(event.auth_downgrade==="1") fired.push("Auth Downgrade");
  if(event.new_country==="1") fired.push("New Country");
  if(event.malicious_process==="1") fired.push("Malicious Process");
  document.getElementById("bannerTitle").textContent="🚨 CRITICAL ATTACK DETECTED — VM 192.168.56.101";
  document.getElementById("bannerSub").textContent=`${ts.slice(11,19)||"—"} · ${fired.join(" · ")}`;
  document.getElementById("bannerScore").textContent=sc.toFixed(3);
  document.getElementById("criticalBanner").classList.add("show");
  setTimeout(()=>{ if(!bannerDismissed) dismissBanner(); },30000);
}

function dismissBanner(){
  document.getElementById("criticalBanner").classList.remove("show");
  bannerDismissed=true;
  setTimeout(()=>{ bannerDismissed=false; lastBannerTimestamp=""; },60000);
}
buildGrid("credential");

// ── Heatmap ──────────────────────────────────────────────────────────────────
function renderHeatmap(data){
  if(!data.length)return;
  const DAYS=["Mon","Tue","Wed","Thu","Fri","Sat","Sun"];
  const HOURS=Array.from({length:24},(_,i)=>i);

  // Aggregates
  const byHour=Array(24).fill(0).map(()=>({normal:0,attack:0}));
  const byDay =Array(7).fill(0).map(()=>({normal:0,attack:0}));
  let totalEvents=0, totalAttacks=0;
  data.forEach(c=>{
    byHour[c.hour].normal+=c.normal; byHour[c.hour].attack+=c.attack;
    byDay[c.dow].normal +=c.normal;  byDay[c.dow].attack +=c.attack;
    totalEvents+=c.total; totalAttacks+=c.attack;
  });

  // Max values for color scaling
  const maxNormal=Math.max(...data.map(c=>c.normal),1);
  const maxAttack=Math.max(...data.map(c=>c.attack),1);
  const maxTotal =Math.max(...data.map(c=>c.total),1);

  // Stats
  const peakAttackHour=byHour.reduce((best,h,i)=>h.attack>byHour[best].attack?i:best,0);
  const peakAttackDay =byDay.reduce((best,d,i)=>d.attack>byDay[best].attack?i:best,0);
  const safeHour=byHour.reduce((best,h,i)=>h.total<byHour[best].total&&h.total>0?i:best,0);
  const setEl=(id,v)=>{const el=document.getElementById(id);if(el)el.textContent=v;};
  setEl("hmTotalEvents",totalEvents);
  setEl("hmPeakHour",`${peakAttackHour}:00`);
  setEl("hmPeakDay",DAYS[peakAttackDay]);
  setEl("hmSafeHour",`${safeHour}:00`);
  setEl("hmBadge",`${totalEvents} events · ${totalAttacks} attacks`);

  // Color helpers
  function cellColor(c){
    if(c.attack>0){
      const i=c.attack/maxAttack;
      const r=Math.round(100+i*129),g=Math.round(30*(1-i)),b=Math.round(20*(1-i));
      return `rgb(${r},${g},${b})`;
    }
    if(c.normal>0){
      const i=c.normal/maxNormal;
      return `rgba(79,142,247,${0.08+i*0.55})`;
    }
    return "rgba(255,255,255,0.03)";
  }

  // Build grid HTML
  const tooltip=document.getElementById("hmTooltip");
  let html='';
  // Hour labels row
  html+=`<div></div>`; // top-left corner
  html+=HOURS.map(h=>`<div class="hm-hlbl">${h<10?"0"+h:h}</div>`).join("");
  // Day rows
  DAYS.forEach((day,dow)=>{
    html+=`<div class="hm-day-lbl">${day}</div>`;
    HOURS.forEach(h=>{
      const c=data.find(x=>x.dow===dow&&x.hour===h)||{normal:0,attack:0,total:0};
      const bg=cellColor(c);
      const hasAtk=c.attack>0;
      html+=`<div class="hm-cell${hasAtk?" has-attack":""}"
        style="background:${bg}"
        onmouseenter="showHmTooltip(event,'${day}','${h}:00',${c.normal},${c.attack})"
        onmouseleave="document.getElementById('hmTooltip').style.display='none'">
      </div>`;
    });
  });
  const grid=document.getElementById("heatmapGrid");
  if(grid){
    grid.style.gridTemplateColumns="36px repeat(24,1fr)";
    grid.innerHTML=html;
  }

  // Gradient legends
  function drawGrad(id,colors){
    const c=document.getElementById(id);
    if(!c)return;
    c.width=80;c.height=8;
    const ctx=c.getContext("2d");
    const g=ctx.createLinearGradient(0,0,80,0);
    colors.forEach(([s,col])=>g.addColorStop(s,col));
    ctx.fillStyle=g;ctx.fillRect(0,0,80,8);
  }
  drawGrad("hmGradNormal",[[0,"rgba(79,142,247,0.08)"],[1,"rgba(79,142,247,0.65)"]]);
  drawGrad("hmGradAttack",[[0,"rgba(200,50,30,0.3)"],[1,"rgba(229,62,62,1)"]]);

  // Hour bars
  const hourEl=document.getElementById("hmHourBars");
  const maxHourAtk=Math.max(...byHour.map(h=>h.attack),1);
  if(hourEl) hourEl.innerHTML=`<div style="display:flex;flex-direction:column;gap:4px">`+
    byHour.map((h,i)=>{
      const pct=Math.round(h.attack/maxHourAtk*100);
      const highlight=h.attack>0;
      return `<div style="display:flex;align-items:center;gap:8px;font-size:9px;font-family:var(--mono)">
        <span style="width:26px;color:var(--t4);text-align:right">${i<10?"0"+i:i}h</span>
        <div style="flex:1;background:var(--b1);border-radius:2px;height:6px">
          <div style="width:${pct}%;background:${highlight?"var(--red)":"var(--b2)"};height:100%;border-radius:2px;transition:width .3s"></div>
        </div>
        <span style="width:20px;color:${highlight?"var(--red)":"var(--t4)"};font-weight:${highlight?"700":"400"}">${h.attack||""}</span>
      </div>`;
    }).join("")+"</div>";

  // Day bars
  const dayEl=document.getElementById("hmDayBars");
  const maxDayAtk=Math.max(...byDay.map(d=>d.attack),1);
  if(dayEl) dayEl.innerHTML=`<div style="display:flex;flex-direction:column;gap:6px">`+
    byDay.map((d,i)=>{
      const pctA=Math.round(d.attack/maxDayAtk*100);
      const pctN=Math.round(d.normal/Math.max(...byDay.map(x=>x.normal),1)*100);
      return `<div style="display:flex;align-items:center;gap:8px;font-size:9px;font-family:var(--mono)">
        <span style="width:28px;color:var(--t4)">${DAYS[i]}</span>
        <div style="flex:1;background:var(--b1);border-radius:2px;height:10px;position:relative">
          <div style="width:${pctN}%;background:rgba(79,142,247,.3);height:100%;border-radius:2px"></div>
          <div style="width:${pctA}%;background:var(--red);height:4px;border-radius:2px;position:absolute;top:3px;left:0"></div>
        </div>
        <span style="width:24px;color:${d.attack?"var(--red)":"var(--t4)"};font-weight:${d.attack?"700":"400"}">${d.attack||""}</span>
      </div>`;
    }).join("")+"</div>";

  // SOC Recommendation
  const recEl=document.getElementById("hmRecommendation");
  const peakHours=byHour.map((h,i)=>({i,a:h.attack})).filter(x=>x.a>0).sort((a,b)=>b.a-a.a).slice(0,3);
  const peakDays=byDay.map((d,i)=>({i,a:d.attack})).filter(x=>x.a>0).sort((a,b)=>b.a-a.a);
  if(recEl&&peakHours.length){
    const h1=peakHours[0].i;
    const riskDays=peakDays.map(x=>DAYS[x.i]).join(", ");
    const offHours=byHour.filter(h=>h.attack===0&&h.normal===0).length;
    recEl.innerHTML=`
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px">
        <div style="background:var(--red-d);border:1px solid var(--red-b);border-radius:7px;padding:11px">
          <div style="color:var(--red);font-weight:700;margin-bottom:5px">High Risk Windows</div>
          <div>Peak hour: <strong style="color:var(--t1)">${h1<10?"0"+h1:h1}:00–${(h1+1)%24<10?"0"+(h1+1)%24:(h1+1)%24}:00</strong></div>
          <div>Peak days: <strong style="color:var(--t1)">${riskDays||"N/A"}</strong></div>
          <div style="margin-top:5px;color:var(--t4)">→ Deploy extra analysts during these windows</div>
        </div>
        <div style="background:var(--green-d);border:1px solid rgba(34,197,94,.18);border-radius:7px;padding:11px">
          <div style="color:var(--green);font-weight:700;margin-bottom:5px">Low Risk Windows</div>
          <div>Safest hour: <strong style="color:var(--t1)">${safeHour<10?"0"+safeHour:safeHour}:00</strong></div>
          <div>Off-hours: <strong style="color:var(--t1)">${offHours} / 24h</strong> with no activity</div>
          <div style="margin-top:5px;color:var(--t4)">→ Schedule maintenance & updates here</div>
        </div>
      </div>
      <div style="margin-top:10px;color:var(--t4)">
        Analysis based on <strong style="color:var(--t2)">${totalEvents}</strong> events over 60 days —
        <strong style="color:var(--red)">${totalAttacks}</strong> attack events detected across
        <strong style="color:var(--t2)">${peakDays.length}</strong> high-risk days.
      </div>`;
  }
}

function showHmTooltip(e,day,hour,normal,attack){
  const t=document.getElementById("hmTooltip");
  t.style.display="block";
  t.style.left=(e.clientX+14)+"px";
  t.style.top=(e.clientY-10)+"px";
  t.innerHTML=`<strong style="color:var(--t1)">${day} ${hour}</strong><br>
    Normal logins: <span style="color:var(--blue)">${normal}</span><br>
    ${attack>0?`<span style="color:var(--red);font-weight:700">Attacks: ${attack}</span>`:'<span style="color:var(--green)">No attacks</span>'}`;
}

// ── Alert Acknowledgment ─────────────────────────────────────────────────────
async function doAck(encodedKey, status){
  const {user,scenario}=JSON.parse(decodeURIComponent(encodedKey));
  await fetch("/api/ack",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({user,scenario,status,analyst:"SOC Analyst"})});
  await loadData();
}

function renderSOCQueue(){
  if(!globalData)return;
  const d=globalData;
  const acks=d.ack_state||{};
  const alerts=[...d.alerts].sort((a,b)=>parseFloat(b.anomaly_score||0)-parseFloat(a.anomaly_score||0));
  const filter=(document.getElementById("socFilter")||{}).value||"ALL";

  // KPIs
  const unacked=alerts.filter(r=>!acks[ackKey(r)]).length;
  const confirmed=Object.values(acks).filter(a=>a.status==="CONFIRMED").length;
  const investigating=Object.values(acks).filter(a=>a.status==="INVESTIGATING").length;
  const fp=Object.values(acks).filter(a=>a.status==="FALSE_POSITIVE").length;
  const setEl=(id,v)=>{const el=document.getElementById(id);if(el)el.textContent=v;};
  setEl("socKpiUnacked",unacked); setEl("socKpiConf",confirmed);
  setEl("socKpiInv",investigating); setEl("socKpiFP",fp); setEl("socKpiTotal",alerts.length);
  const badge=document.getElementById("unackedBadge");
  if(badge){badge.textContent=unacked;badge.style.display=unacked>0?"inline-flex":"none";}

  // Filter
  let visible=alerts;
  if(filter==="UNACKED")     visible=alerts.filter(r=>!acks[ackKey(r)]);
  else if(filter==="CONFIRMED")    visible=alerts.filter(r=>acks[ackKey(r)]?.status==="CONFIRMED");
  else if(filter==="INVESTIGATING")visible=alerts.filter(r=>acks[ackKey(r)]?.status==="INVESTIGATING");
  else if(filter==="FALSE_POSITIVE")visible=alerts.filter(r=>acks[ackKey(r)]?.status==="FALSE_POSITIVE");

  const qBadge=document.getElementById("socQueueBadge");
  if(qBadge)qBadge.textContent=`${visible.length} shown`;

  const queue=document.getElementById("socQueue");
  if(!queue)return;
  if(!visible.length){
    queue.innerHTML=`<div style="color:var(--green);font-size:12px;font-family:var(--mono);padding:16px;text-align:center">
      ${filter==="UNACKED"?"✓ All alerts acknowledged":"No alerts match this filter"}</div>`;
    return;
  }
  queue.innerHTML=visible.map(r=>{
    const sc=parseFloat(r.anomaly_score||0), col=sColor(sc);
    const ack=acks[ackKey(r)]||null;
    const siCls=ack?`si-${ack.status.toLowerCase().replace("_","-")}`:"si-unacked";
    const blk=(r.ip_blacklisted==="True"||r.ip_blacklisted==="1");
    const encKey=encodeURIComponent(JSON.stringify({user:r.user,scenario:r.scenario}));
    return `<div class="soc-item ${siCls}">
      <div class="soc-item-score" style="color:${col}">${sc.toFixed(3)}<div style="font-size:8px;font-weight:400;color:var(--t4);margin-top:2px">${sLbl(sc)}</div></div>
      <div class="soc-item-body">
        <div class="soc-item-user">${(r.user||"?").split("@")[0].split(".").map(w=>w[0].toUpperCase()+w.slice(1)).join(" ")}</div>
        <div class="soc-item-scen">${r.scenario||"—"}</div>
        <div class="soc-item-ip">${r.ip_address||"—"}${blk?' ⚠ BLACKLISTED':''} · ${r.workstation||"—"}</div>
        ${ack
          ? `${ackBadge(ack)}
             <div class="ack-bar" style="margin-top:6px">
               <button class="ack-btn clear" onclick="doAck('${encKey}','CLEAR')">↩ Clear</button>
               ${ack.status!=="CONFIRMED"?`<button class="ack-btn confirm" onclick="doAck('${encKey}','CONFIRMED')">✓ Confirm</button>`:""}
               ${ack.status!=="INVESTIGATING"?`<button class="ack-btn investigate" onclick="doAck('${encKey}','INVESTIGATING')">🔍 Investigate</button>`:""}
             </div>`
          : `<div class="soc-item-actions">
               <button class="ack-btn confirm"     onclick="doAck('${encKey}','CONFIRMED')">✓ Confirm Attack</button>
               <button class="ack-btn investigate"  onclick="doAck('${encKey}','INVESTIGATING')">🔍 Investigate</button>
               <button class="ack-btn fp"            onclick="doAck('${encKey}','FALSE_POSITIVE')">✗ False Positive</button>
             </div>`}
      </div>
      <div class="soc-item-ack">
        ${sBadge(sc)}
        <button style="margin-top:8px;padding:4px 9px;border-radius:6px;border:1px solid var(--b2);background:transparent;color:var(--blue);font-family:var(--mono);font-size:9px;cursor:pointer"
          onclick="openInvestigate('${(r.user||"").replace(/'/g,"\\'")}')">🔍 Inspect</button>
      </div>
    </div>`;
  }).join("");
}

// ── Live Injection ────────────────────────────────────────────────────────────
let selectedInjectType="credential_theft";
let injectCount=0;

function openInject(){ document.getElementById("injectOverlay").classList.add("show"); }
function closeInject(){ document.getElementById("injectOverlay").classList.remove("show"); }

function selectInject(el){
  document.querySelectorAll(".inject-opt").forEach(o=>o.classList.remove("selected"));
  el.classList.add("selected");
  selectedInjectType=el.dataset.type;
}

async function fireInject(){
  const btn=document.querySelector(".inject-fire");
  btn.textContent="Injecting..."; btn.disabled=true;
  try{
    const r=await fetch("/api/inject",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({type:selectedInjectType})});
    const data=await r.json();
    if(data.ok){
      injectCount=data.injected_count;
      document.getElementById("undoBtn").disabled=false;
      document.getElementById("injectCounter").textContent=`${injectCount} event(s) injected this session`;
      // Mark scenario for flash
      window._lastInjectedScenario=data.event.scenario;
      closeInject();
      await loadData();
    }
  }finally{
    btn.textContent="⚡ Inject Now"; btn.disabled=false;
  }
}

async function doUndo(){
  const r=await fetch("/api/undo",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
  const data=await r.json();
  injectCount=data.injected_count;
  if(injectCount===0) document.getElementById("undoBtn").disabled=true;
  document.getElementById("injectCounter").textContent=injectCount>0?`${injectCount} event(s) injected this session`:"All injections removed";
  window._lastInjectedScenario=null;
  await loadData();
}

loadData();
setInterval(loadData,15000);

// ── Investigate Drawer ────────────────────────────────────────────────────────
const SIG_META = {
  hour_zscore:     {label:"Unusual Hour",      thresh:3,   fmt:v=>`${parseFloat(v).toFixed(1)}σ`},
  failed_login_ratio:{label:"Brute Force",     thresh:5,   fmt:v=>`${parseFloat(v).toFixed(0)} fail/hr`},
  lateral_movement:{label:"Lateral Movement",  thresh:3,   fmt:v=>`${parseFloat(v).toFixed(1)}x normal`},
  login_volume_ratio:{label:"Login Volume",    thresh:2,   fmt:v=>`${parseFloat(v).toFixed(1)}x normal`},
  ip_reputation:   {label:"IP Reputation",     thresh:0.5, fmt:v=>`${(parseFloat(v)*100).toFixed(0)}% malicious`},
  new_country:     {label:"New Country",       thresh:0.5, fmt:v=>v==="1"?"YES":"NO"},
  auth_downgrade:  {label:"Auth Downgrade",    thresh:0.5, fmt:v=>v==="1"?"YES":"NO"},
  weekend_anomaly: {label:"Weekend Anomaly",   thresh:0.5, fmt:v=>v==="1"?"YES":"NO"},
  new_device:      {label:"Unknown Device",    thresh:0.5, fmt:v=>v==="1"?"YES":"NO"},
  unknown_ip:      {label:"Unknown IP",        thresh:0.5, fmt:v=>v==="1"?"YES":"NO"},
  ip_blacklisted:  {label:"IP Blacklisted",    thresh:0.5, fmt:v=>v==="1"||v==="True"?"YES":"NO"},
  simultaneous_ip: {label:"Simultaneous Session",thresh:0.5,fmt:v=>v==="1"?"YES":"NO"},
  privilege_change:{label:"Priv Escalation",   thresh:0.5, fmt:v=>v==="True"||v==="1"?"YES":"NO"},
  new_domain_group:{label:"New Domain Group",  thresh:0.5, fmt:v=>v==="1"?"YES":"NO"},
  malicious_process:{label:"Malicious Process",thresh:0.5, fmt:v=>v==="1"?"YES":"NO"},
};

function sigFired(key,val){
  const m=SIG_META[key]; if(!m)return false;
  const n=parseFloat(val)||0;
  if(["new_country","auth_downgrade","weekend_anomaly","new_device","unknown_ip",
      "simultaneous_ip","new_domain_group","malicious_process"].includes(key)) return val==="1";
  if(key==="ip_blacklisted") return val==="1"||val==="True";
  if(key==="privilege_change") return val==="True"||val==="1";
  return n>m.thresh;
}

function openInvestigate(userEmail){
  if(!globalData)return;
  const scored=globalData.scored.filter(r=>r.user===userEmail);
  const event=scored.sort((a,b)=>parseFloat(b.anomaly_score||0)-parseFloat(a.anomaly_score||0))[0];
  const persona=globalData.personas.find(p=>p.user===userEmail);
  const rca=(globalData.rca||[]).find(r=>r.user===userEmail);
  if(!event&&!persona)return;
  const sc=parseFloat((event||{}).anomaly_score||0);
  const col=sColor(sc);
  const dept=getDept(persona||{});
  const dc=DEPT_COLORS[dept]||"#8b5cf6";
  const name=(userEmail||"").split("@")[0].split(".").map(w=>w[0].toUpperCase()+w.slice(1)).join(" ");

  // ── Head ──
  document.getElementById("drawerHead").innerHTML=`
    <div class="drawer-user-row">
      <div class="drawer-avatar" style="background:${dc}22;color:${dc}">${name.split(" ").map(w=>w[0]).join("").slice(0,2)}</div>
      <div>
        <div class="drawer-uname">${name}</div>
        <div class="drawer-uemail">${userEmail}</div>
        <div class="drawer-umeta">${dept} · ${(persona||{}).top_auth||"—"} · ${(event||{}).workstation||"—"}</div>
      </div>
      <div style="margin-left:auto;text-align:right">
        <div class="drawer-score-big" style="color:${col}">${sc.toFixed(3)}</div>
        ${sBadge(sc)}
      </div>
    </div>
    ${rca?`<div style="font-size:10px;color:var(--t3);font-family:var(--mono)">${rca.pattern||""}</div>`:""}`;

  // ── Tabs ──
  const tabs=["Overview","Signals","RCA & Actions","Baseline"];
  document.getElementById("drawerTabs").innerHTML=tabs.map((t,i)=>
    `<div class="dtab${i===0?" active":""}" onclick="switchDTab(this,${i})" data-tab="${i}">${t}</div>`).join("");

  // ── Build tab contents ──
  window._drawerTabs=[
    buildDrawerOverview(event,persona,rca,dc,col,sc),
    buildDrawerSignals(event),
    buildDrawerRCA(rca,event),
    buildDrawerBaseline(event,persona,col),
  ];
  document.getElementById("drawerBody").innerHTML=window._drawerTabs[0];

  // show
  document.getElementById("drawerOverlay").classList.add("show");
  document.getElementById("drawer").classList.add("open");
}

function switchDTab(el,idx){
  document.querySelectorAll(".dtab").forEach(t=>t.classList.remove("active"));
  el.classList.add("active");
  document.getElementById("drawerBody").innerHTML=window._drawerTabs[idx];
}

function closeDrawer(){
  document.getElementById("drawer").classList.remove("open");
  document.getElementById("drawerOverlay").classList.remove("show");
}

function buildDrawerOverview(e,p,rca,dc,col,sc){
  if(!e) return '<div style="color:var(--t4);font-family:var(--mono);font-size:11px">No scored event found for this user.</div>';
  const blk=e.ip_blacklisted==="1"||e.ip_blacklisted==="True";
  return `
  <div class="dsec">
    <div class="dsec-title">Event Details</div>
    <div class="drow"><span class="drow-lbl">Scenario</span><span class="drow-val">${e.scenario||"—"}</span></div>
    <div class="drow"><span class="drow-lbl">IP Address</span><span class="drow-val ${blk?"danger":""}">${e.ip_address||"—"}${blk?' ⚠ BLACKLISTED':''}</span></div>
    <div class="drow"><span class="drow-lbl">Workstation</span><span class="drow-val">${e.workstation||"—"}</span></div>
    <div class="drow"><span class="drow-lbl">IP Reputation</span><span class="drow-val ${parseFloat(e.ip_reputation||0)>0.5?"danger":"ok"}">${(parseFloat(e.ip_reputation||0)*100).toFixed(0)}% malicious</span></div>
    <div class="drow"><span class="drow-lbl">MITRE</span><span class="drow-val" style="color:var(--orange)">${rca?rca.mitre:"—"}</span></div>
    <div class="drow"><span class="drow-lbl">Severity</span><span class="drow-val" style="color:${col}">${e.severity||"—"}</span></div>
  </div>
  ${rca&&rca.ip_context?`<div class="dsec"><div class="dsec-title">Threat Intelligence</div>
    <div style="font-size:10px;color:var(--red);font-family:var(--mono);padding:8px;background:var(--red-d);border-radius:6px;border-left:2px solid var(--red)">${rca.ip_context}</div>
    ${rca.domain_context?`<div style="font-size:10px;color:var(--orange);font-family:var(--mono);padding:8px;background:var(--orange-d);border-radius:6px;border-left:2px solid var(--orange);margin-top:6px">${rca.domain_context}</div>`:""}
  </div>`:""}
  ${p?`<div class="dsec">
    <div class="dsec-title">Normal Profile (60-day baseline)</div>
    <div class="drow"><span class="drow-lbl">Avg login hour</span><span class="drow-val ok">${parseFloat(p.avg_hour||0).toFixed(1)}h ± ${parseFloat(p.std_hour||0).toFixed(1)}</span></div>
    <div class="drow"><span class="drow-lbl">Country</span><span class="drow-val ok">${p.top_country||"—"}</span></div>
    <div class="drow"><span class="drow-lbl">Auth method</span><span class="drow-val ok">${p.top_auth||"—"}</span></div>
    <div class="drow"><span class="drow-lbl">Known IPs</span><span class="drow-val" style="font-size:8px">${(()=>{try{return JSON.parse(p.known_ips||"[]");}catch(e){return (p.known_ips||"").split("|").filter(Boolean);}})().slice(0,3).join(", ")||"—"}</span></div>
    <div class="drow"><span class="drow-lbl">Normal processes</span><span class="drow-val" style="font-size:8px">${(p.normal_processes||"").split("|").slice(0,3).join(", ")||"—"}</span></div>
  </div>`:""}`;
}

function buildDrawerSignals(e){
  if(!e) return '<div style="color:var(--t4);font-family:var(--mono);font-size:11px">No event data.</div>';
  const fired=Object.keys(SIG_META).filter(k=>sigFired(k,e[k]));
  const clean=Object.keys(SIG_META).filter(k=>!sigFired(k,e[k]));
  return `
  <div class="dsec">
    <div class="dsec-title">${fired.length} / ${Object.keys(SIG_META).length} Signals Fired</div>
    <div style="display:flex;gap:10px;margin-bottom:10px">
      <div style="font-size:28px;font-weight:800;color:var(--red);font-family:var(--mono)">${fired.length}</div>
      <div>
        <div style="font-size:10px;color:var(--red)">signals triggered</div>
        <div style="font-size:9px;color:var(--t4);font-family:var(--mono)">${clean.length} within normal range</div>
      </div>
    </div>
    <div class="sig-inv-grid">
      ${Object.keys(SIG_META).map(k=>{
        const m=SIG_META[k]; const v=e[k]||"0";
        const fire=sigFired(k,v);
        return `<div class="sig-inv ${fire?"fired":"ok"}">
          <div class="sig-inv-dot"></div>
          <div class="sig-inv-name">${m.label}</div>
          <div class="sig-inv-val">${m.fmt(v)}</div>
        </div>`;
      }).join("")}
    </div>
  </div>`;
}

function buildDrawerRCA(rca,e){
  if(!rca) return `<div style="color:var(--t4);font-family:var(--mono);font-size:11px;padding:10px">No RCA data — run py RUN_ALL.py to generate analysis.</div>`;
  const chain=Array.isArray(rca.causal_chain)?rca.causal_chain:[];
  const actions=Array.isArray(rca.actions)?rca.actions:[];
  return `
  <div class="dsec">
    <div class="dsec-title">Causal Chain — ${chain.length} steps</div>
    ${chain.map((c,i)=>{
      const label=Array.isArray(c)?c[0]:c.label||c[0];
      const reason=Array.isArray(c)?c[1]:c.reason||c[1];
      const val=Array.isArray(c)?c[2]:c[2];
      return `<div class="chain-inv">
        <div class="chain-inv-n">${i+1}</div>
        <div><div class="chain-inv-label">${label}</div>
        <div class="chain-inv-reason">${reason}</div>
        ${val?`<div class="chain-inv-val">Value: ${typeof val==="number"?val.toFixed(2):val}</div>`:""}
        </div>
      </div>`;
    }).join("")}
  </div>
  <div class="dsec">
    <div class="dsec-title">Recommended Actions — ${actions.length} steps</div>
    ${actions.map((a,i)=>`
      <div class="action-inv">
        <div class="action-inv-n">${i+1}</div>
        <div>${a}</div>
      </div>`).join("")}
  </div>`;
}

function buildDrawerBaseline(e,p,col){
  if(!p||!e) return '<div style="color:var(--t4);font-family:var(--mono);font-size:11px">No baseline data.</div>';
  const metrics=[
    {lbl:"Login Hour",  norm:parseFloat(p.avg_hour||0),    curr:parseFloat(e.hour||0)||null,     max:24,  unit:"h"},
    {lbl:"Resources",   norm:parseFloat(p.avg_resources||0),curr:parseFloat(e.resources_accessed||0)||null,max:50,unit:""},
    {lbl:"Failed Logins",norm:parseFloat(p.avg_failed_logins||0),curr:parseFloat(e.failed_logins||0)||null,max:300,unit:""},
    {lbl:"Brute Force", norm:0,                             curr:parseFloat(e.failed_login_ratio||0)||null,max:300,unit:"x"},
    {lbl:"Lateral Mvt", norm:1,                             curr:parseFloat(e.lateral_movement||0)||null,  max:30, unit:"x"},
    {lbl:"IP Reputation",norm:parseFloat(p.avg_ip_reputation||0)*100,curr:parseFloat(e.ip_reputation||0)*100,max:100,unit:"%"},
  ];
  return `
  <div class="dsec">
    <div class="dsec-title">Normal Baseline vs Current Event</div>
    <div style="display:flex;gap:14px;margin-bottom:10px;font-size:9px;color:var(--t4);font-family:var(--mono)">
      <span style="display:flex;align-items:center;gap:5px"><span style="width:10px;height:4px;background:var(--green);opacity:.6;display:inline-block;border-radius:2px"></span>Baseline</span>
      <span style="display:flex;align-items:center;gap:5px"><span style="width:10px;height:4px;background:${col};display:inline-block;border-radius:2px"></span>Current</span>
    </div>
    ${metrics.filter(m=>m.curr!==null&&m.curr!==undefined).map(m=>{
      const pctN=Math.min(100,(m.norm/m.max)*100);
      const pctC=Math.min(100,(m.curr/m.max)*100);
      const diff=m.curr-m.norm;
      const warn=diff>m.norm*0.5&&m.norm>0||m.curr>m.max*0.3&&m.norm<m.max*0.1;
      return `<div class="bline-row">
        <div class="bline-lbl">${m.lbl}</div>
        <div class="bline-bar-wrap">
          <div class="bline-bar-n" style="width:${pctN}%"></div>
          <div class="bline-bar-c" style="width:${pctC}%;background:${warn?col:"var(--green)"};opacity:.8"></div>
        </div>
        <div class="bline-vals" style="color:${warn?col:"var(--t4)"}">
          ${m.norm.toFixed(1)} → <strong>${m.curr.toFixed(1)}</strong>${m.unit}
        </div>
      </div>`;
    }).join("")}
  </div>
  <div class="dsec">
    <div class="dsec-title">Profile Comparison</div>
    <div class="drow"><span class="drow-lbl">Expected auth</span><span class="drow-val ok">${p.top_auth||"—"}</span></div>
    <div class="drow"><span class="drow-lbl">Known country</span><span class="drow-val ok">${p.top_country||"—"}</span></div>
    <div class="drow"><span class="drow-lbl">Known workstation</span><span class="drow-val ok">${p.known_workstations||"—"}</span></div>
    <div class="drow"><span class="drow-lbl">Normal groups</span><span class="drow-val" style="font-size:8px">${(p.normal_groups||"").replace(/\|/g,", ")||"—"}</span></div>
    <div class="drow"><span class="drow-lbl">Weekend rate</span><span class="drow-val ok">${Math.round(parseFloat(p.weekend_rate||0)*100)}%</span></div>
  </div>`;
}
</script>
</body>
</html>"""

if __name__=="__main__":
    port=5000
    print("="*55)
    print("  AIOps SOC Dashboard v5 - LogicMonitor Style")
    print("  Overview | Timeline | Comparison | Risk | Simulation")
    print("="*55)
    print(f"\n  >> Opening: http://localhost:{port}")
    print("  >> Press Ctrl+C to stop\n")
    def wait_and_open(port):
        for _ in range(50):  # up to 5s in 0.1s steps
            try:
                with socket.create_connection(("localhost", port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.1)
        webbrowser.open(f"http://localhost:{port}")
    threading.Thread(target=wait_and_open, args=(port,), daemon=True).start()
    server=ThreadedHTTPServer(("",port),Handler)
    try: server.serve_forever()
    except KeyboardInterrupt: print("\n  Dashboard stopped.")

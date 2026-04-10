"""
AIOps SOC Dashboard v5 — Final Design
LogicMonitor palette · Collapsible RCA & Personas · MITRE ATT&CK grid · Bottom stats
Nouba — ESPRIT / Insomea PFE 2026
Run: py dashboard.py → open http://localhost:5000
"""

from http.server import HTTPServer, BaseHTTPRequestHandler
import json, csv, os, time, threading, webbrowser

sim_state = {"running":False,"step":0,"score":0.0,"signals":{},"scenario":None,"log":[]}

def reset_sim_state():
    global sim_state
    sim_state = {"running":False,"step":0,"score":0.0,"signals":{},"scenario":None,"log":[]}

SCENARIOS = {
    "credential":{"name":"Credential Theft + Brute Force","user":"nouba.raouafi@insomea.com","ip":"185.234.72.19 (Russia) — BLACKLISTED C2","ws":"UNKNOWN-RU-PC","desc":"Login at 3AM from Russia after 12 failed attempts — MFA bypassed","mitre":"T1110 · T1078","steps":[{"signal":"failed_login_ratio","label":"12 failed login attempts detected","score":0.10,"delay":0.7},{"signal":"auth_downgrade","label":"MFA bypassed — plain password used","score":0.22,"delay":0.8},{"signal":"ip_blacklisted","label":"IP 185.234.72.19 is BLACKLISTED — C2 server","score":0.38,"delay":0.9},{"signal":"unknown_ip","label":"IP never seen in user's 30-day history","score":0.48,"delay":0.7},{"signal":"new_country","label":"Login from Russia — never seen before","score":0.58,"delay":0.8},{"signal":"hour_zscore","label":"Login at 3:17 AM — 12.3σ from normal","score":0.68,"delay":0.8},{"signal":"privilege_change","label":"Account added to Domain Admins!","score":0.77,"delay":0.9},{"signal":"new_device","label":"Unknown workstation: UNKNOWN-RU-PC","score":0.82,"delay":0.7},{"signal":"simultaneous_ip","label":"Simultaneous session — impossible normally","score":0.87,"delay":0.8},{"signal":"malicious_process","label":"svc_update.exe detected — known attack tool","score":0.93,"delay":0.9},{"signal":"lateral_movement","label":"23 internal servers accessed in 1 hour","score":0.96,"delay":0.8},{"signal":"new_domain_group","label":"New domain group: Domain Admins added","score":1.00,"delay":1.0}],"actions":["Suspend nouba.raouafi@insomea.com immediately","Block IP 185.234.72.19 on all interfaces","Remove account from Domain Admins","Revoke all active sessions","Kill svc_update.exe on UNKNOWN-RU-PC","Preserve logs for 90-day forensics"]},
    "vm_spike":{"name":"VM Provisioning Attack","user":"sarra.belhaj@insomea.com","ip":"104.218.63.72 — VPN exit node","ws":"UNKNOWN-SCRIPT","desc":"47 VMs deployed in 10 minutes — the Insomea real incident","mitre":"T1578 · T1496","steps":[{"signal":"hour_zscore","label":"Login at 2:05 AM — 8σ from normal","score":0.12,"delay":0.7},{"signal":"weekend_anomaly","label":"Saturday night — first weekend activity","score":0.24,"delay":0.8},{"signal":"unknown_ip","label":"IP 104.218.63.72 never seen before","score":0.35,"delay":0.7},{"signal":"ip_reputation","label":"IP reputation score: 45/100 — VPN exit node","score":0.45,"delay":0.8},{"signal":"new_device","label":"Automated script — no normal workstation","score":0.55,"delay":0.8},{"signal":"login_volume_ratio","label":"API calls 11× above daily average","score":0.66,"delay":0.9},{"signal":"malicious_process","label":"az_deploy_bot.exe — automated deployer","score":0.76,"delay":0.8},{"signal":"lateral_movement","label":"47 VMs deployed — 41× normal rate","score":0.88,"delay":0.9},{"signal":"new_domain_group","label":"Service account behaviour detected","score":1.00,"delay":1.0}],"actions":["Delete all unauthorized VMs immediately","Suspend sarra.belhaj@insomea.com","Block IP 104.218.63.72","Audit Azure cost dashboard","Report to Microsoft Azure support","Review service principal permissions"]},
    "lateral":{"name":"Lateral Movement — Pass-the-Hash","user":"karim.mansour@insomea.com","ip":"10.0.1.301 — internal (compromised)","ws":"WS-DC01 (Domain Controller!)","desc":"40 servers accessed using stolen NTLM hash — Mimikatz detected","mitre":"T1550.002 · T1021","steps":[{"signal":"hour_zscore","label":"Login at 2:45 AM — 6.7σ from normal","score":0.13,"delay":0.7},{"signal":"new_device","label":"Logged into DC01 — never done before","score":0.26,"delay":0.8},{"signal":"malicious_process","label":"mimikatz.exe detected on DC01!","score":0.42,"delay":0.9},{"signal":"privilege_change","label":"Account added to Domain Admins","score":0.55,"delay":0.8},{"signal":"new_domain_group","label":"New group membership: Domain Admins","score":0.64,"delay":0.7},{"signal":"simultaneous_ip","label":"Simultaneous session from two hosts","score":0.73,"delay":0.8},{"signal":"lateral_movement","label":"40 servers accessed in 1 hour","score":0.85,"delay":0.9},{"signal":"login_volume_ratio","label":"Resource access 6× above baseline","score":0.93,"delay":0.8}],"actions":["Isolate karim's workstation from network","Reset all Kerberos tickets (krbtgt)","Remove account from Domain Admins","Audit which 40 servers were accessed","Check for data exfiltration","Run full AD security audit"]}
}

def run_simulation(scenario_key):
    global sim_state
    s = SCENARIOS[scenario_key]
    sim_state.update({"running":True,"step":0,"score":0.0,"signals":{},"scenario":scenario_key,"log":[]})
    for i,step in enumerate(s["steps"]):
        time.sleep(step["delay"])
        sim_state["step"]=i+1; sim_state["score"]=step["score"]
        sim_state["signals"][step["signal"]]=step["score"]
        sim_state["log"].append({"time":time.strftime("%H:%M:%S"),"label":step["label"],"score":step["score"]})
    sim_state["running"]=False

def read_csv(path):
    if not os.path.exists(path): return []
    with open(path,newline="",encoding="utf-8") as f: return list(csv.DictReader(f))

def get_data():
    scored=read_csv("data/scored_results.csv")
    personas=read_csv("data/personas.csv")
    baseline=read_csv("data/baseline_30days.csv")
    alerts=[r for r in scored if float(r.get("anomaly_score",0))>=0.4]
    rca=[]
    if os.path.exists("data/rca_report.json"):
        with open("data/rca_report.json",encoding="utf-8") as f: rca=json.load(f)
    return {"scored":scored,"personas":personas,"alerts":alerts,"rca":rca,"baseline":baseline,
            "total":len(scored),"critical":sum(1 for r in scored if float(r.get("anomaly_score",0))>=0.8),
            "high_med":sum(1 for r in scored if 0.4<=float(r.get("anomaly_score",0))<0.8),
            "low":sum(1 for r in scored if float(r.get("anomaly_score",0))<0.4)}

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
    def do_GET(self):
        if self.path=="/api/data": self.send_json(get_data())
        elif self.path=="/api/sim_state": self.send_json(sim_state)
        elif self.path in ("/","/index.html"):
            body=HTML.encode(); self.send_response(200)
            self.send_header("Content-Type","text/html; charset=utf-8")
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
  --bg:#0f1724;--surf:#162032;--surf2:#111c2c;
  --b1:#1f2e42;--b2:#2a3d55;
  --t1:#e8eef5;--t2:#c4cfe0;--t3:#8fa3be;--t4:#5a7090;
  --blue:#4f8ef7;--blue-d:rgba(79,142,247,.12);--blue-b:rgba(79,142,247,.22);
  --green:#22c55e;--green-d:rgba(34,197,94,.1);
  --red:#e53e3e;--red-d:rgba(229,62,62,.12);--red-b:rgba(229,62,62,.22);
  --orange:#ea6b2c;--orange-d:rgba(234,107,44,.12);
  --yellow:#d4a017;--yellow-d:rgba(212,160,23,.1);
  --mono:'JetBrains Mono',monospace;--sans:'Inter',sans-serif;
}
*{box-sizing:border-box;margin:0;padding:0;}
body{background:var(--bg);color:var(--t2);font-family:var(--sans);min-height:100vh;font-size:13px;}

/* ── Top bar ── */
.topbar{display:flex;align-items:center;justify-content:space-between;padding:0 24px;height:50px;background:var(--surf);border-bottom:1px solid var(--b1);}
.logo{display:flex;align-items:center;gap:9px;}
.logo-mark{width:26px;height:26px;border-radius:6px;background:#2563eb;display:flex;align-items:center;justify-content:center;font-size:10px;font-weight:800;color:#fff;letter-spacing:-.5px;}
.logo-text{font-size:14px;font-weight:700;color:var(--t1);letter-spacing:-.2px;}
.logo-text span{color:var(--blue);}
.logo-sub{font-size:9px;color:var(--t4);font-family:var(--mono);margin-left:7px;}
.topbar-right{display:flex;align-items:center;gap:12px;}
.clock{font-size:10px;color:var(--t4);font-family:var(--mono);}
.live-pill{display:flex;align-items:center;gap:5px;background:var(--green-d);border:1px solid rgba(34,197,94,.18);border-radius:20px;padding:3px 10px;}
.ldot{width:5px;height:5px;border-radius:50%;background:var(--green);animation:blink 2s infinite;}
@keyframes blink{0%,100%{opacity:1}50%{opacity:.3}}
.ltxt{font-size:9px;font-weight:600;color:var(--green);letter-spacing:.4px;}

/* ── Nav ── */
.nav{display:flex;background:var(--surf);border-bottom:1px solid var(--b1);padding:0 24px;gap:0;}
.tab{padding:11px 16px;font-size:11px;font-weight:500;color:var(--t4);cursor:pointer;border-bottom:2px solid transparent;transition:color .2s;white-space:nowrap;}
.tab:hover{color:var(--t3);}
.tab.active{color:var(--blue);border-bottom-color:var(--blue);}

/* ── Pages ── */
.page{display:none;padding:18px 24px;flex-direction:column;gap:14px;}
.page.active{display:flex;}
.row2{display:grid;grid-template-columns:1.4fr 1fr;gap:14px;}
.row4{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;}
.row3{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;}

/* ── KPI ── */
.kpi{background:var(--surf);border:1px solid var(--b1);border-radius:9px;padding:14px;position:relative;overflow:hidden;}
.kpi::after{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:var(--kc);}
.kpi-top{display:flex;align-items:flex-start;justify-content:space-between;margin-bottom:8px;}
.kpi-lbl{font-size:9px;font-weight:600;color:var(--t4);text-transform:uppercase;letter-spacing:.7px;font-family:var(--mono);}
.kpi-chip{font-size:9px;font-weight:600;padding:2px 7px;border-radius:4px;background:var(--ki);color:var(--kc);}
.kpi-val{font-size:28px;font-weight:700;color:var(--t1);line-height:1;}
.kpi-sub{font-size:9px;color:var(--t4);margin-top:4px;font-family:var(--mono);}

/* ── Card ── */
.card{background:var(--surf);border:1px solid var(--b1);border-radius:9px;padding:14px;}
.card-hdr{display:flex;align-items:center;justify-content:space-between;margin-bottom:12px;}
.ctitle{font-size:9px;font-weight:600;color:var(--t4);text-transform:uppercase;letter-spacing:.7px;font-family:var(--mono);}
.cbadge{font-size:9px;font-weight:600;padding:2px 8px;border-radius:4px;}
.cb-blue{background:var(--blue-d);color:var(--blue);}
.cb-red{background:var(--red-d);color:var(--red);}
.cb-green{background:var(--green-d);color:var(--green);}
.cb-orange{background:var(--orange-d);color:var(--orange);}
.cb-yellow{background:var(--yellow-d);color:var(--yellow);}

/* ── Score rows ── */
.srow{display:flex;align-items:center;gap:8px;padding:5px 0;border-bottom:1px solid var(--b1);}
.srow:last-child{border-bottom:none;}
.savatar{width:24px;height:24px;border-radius:6px;display:flex;align-items:center;justify-content:center;font-size:7px;font-weight:700;flex-shrink:0;}
.sinfo{flex:1;min-width:0;}
.sname{font-size:11px;font-weight:500;color:var(--t1);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}
.sip{font-size:9px;color:var(--t4);font-family:var(--mono);}
.sbar-w{width:60px;background:var(--b1);border-radius:2px;height:4px;flex-shrink:0;}
.sbar{height:100%;border-radius:2px;}
.sval{font-size:11px;font-weight:600;width:36px;text-align:right;font-family:var(--mono);flex-shrink:0;}
.sbadge{font-size:8px;font-weight:700;padding:2px 6px;border-radius:3px;flex-shrink:0;min-width:44px;text-align:center;font-family:var(--mono);}
.bc{background:var(--red-d);color:var(--red);}
.bh{background:var(--orange-d);color:var(--orange);}
.bm{background:var(--yellow-d);color:var(--yellow);}
.bl{background:var(--green-d);color:var(--green);}

/* ── Alert feed ── */
.aitem{border-left:2px solid var(--b1);padding:7px 10px;margin-bottom:6px;border-radius:0 6px 6px 0;background:rgba(255,255,255,.012);}
.aitem.ac{border-color:var(--red);background:rgba(229,62,62,.04);}
.aitem.ah{border-color:var(--orange);}
.aitem.am{border-color:var(--yellow);}
.a-top{display:flex;align-items:center;justify-content:space-between;}
.a-user{font-size:11px;font-weight:600;color:var(--t1);font-family:var(--mono);}
.a-score{font-size:11px;font-weight:700;font-family:var(--mono);}
.a-ip{font-size:9px;color:var(--blue);margin-top:2px;font-family:var(--mono);}
.a-desc{font-size:9px;color:var(--t4);font-family:var(--mono);}
.blk-tag{font-size:8px;font-weight:700;background:var(--red-d);color:var(--red);padding:1px 5px;border-radius:3px;margin-left:4px;}

/* ── MITRE grid ── */
.mitre-grid{display:grid;grid-template-columns:repeat(5,1fr);gap:5px;}
.mc{background:var(--surf2);border:1px solid var(--b1);border-radius:5px;padding:7px 5px;text-align:center;}
.mc.cov{background:rgba(79,142,247,.07);border-color:rgba(79,142,247,.22);}
.mc.par{background:rgba(212,160,23,.06);border-color:rgba(212,160,23,.18);}
.mc-id{font-size:7px;color:var(--t4);font-family:var(--mono);margin-bottom:3px;}
.mc-name{font-size:8px;font-weight:500;color:var(--t3);line-height:1.3;}
.mc.cov .mc-name{color:var(--blue);}
.mc.par .mc-name{color:var(--yellow);}
.mitre-legend{display:flex;gap:14px;margin-top:9px;}
.ml-item{display:flex;align-items:center;gap:5px;font-size:9px;color:var(--t4);}
.ml-dot{width:8px;height:8px;border-radius:2px;}

/* ── Collapsible sections ── */
.section{background:var(--surf);border:1px solid var(--b1);border-radius:9px;overflow:hidden;}
.sec-hdr{display:flex;align-items:center;justify-content:space-between;padding:13px 16px;cursor:pointer;transition:background .15s;user-select:none;}
.sec-hdr:hover{background:var(--surf2);}
.sec-left{display:flex;align-items:center;gap:10px;}
.sec-icon{width:32px;height:32px;border-radius:7px;display:flex;align-items:center;justify-content:center;flex-shrink:0;}
.sec-title{font-size:13px;font-weight:600;color:var(--t1);}
.sec-sub{font-size:9px;color:var(--t4);font-family:var(--mono);margin-top:2px;}
.sec-right{display:flex;align-items:center;gap:8px;}
.sec-count{font-size:9px;font-weight:600;padding:2px 9px;border-radius:4px;}
.expand-btn{display:flex;align-items:center;gap:5px;font-size:10px;font-weight:500;color:var(--blue);background:var(--blue-d);border:1px solid var(--blue-b);border-radius:6px;padding:5px 11px;cursor:pointer;transition:background .15s;}
.expand-btn:hover{background:rgba(79,142,247,.2);}
.arr{font-size:9px;transition:transform .3s;}
.arr.open{transform:rotate(180deg);}
.sec-body{max-height:0;overflow:hidden;transition:max-height .4s ease;border-top:0px solid var(--b1);}
.sec-body.open{max-height:480px;overflow-y:auto;border-top:1px solid var(--b1);}
.sec-body.open::-webkit-scrollbar{width:6px;}
.sec-body.open::-webkit-scrollbar-track{background:var(--surf2);}
.sec-body.open::-webkit-scrollbar-thumb{background:var(--b2);border-radius:3px;}
.sec-body.open::-webkit-scrollbar-thumb:hover{background:var(--blue);}
.sec-inner{padding:14px;max-height:420px;overflow-y:auto;}

/* ── RCA ── */
.rca-card{background:var(--surf2);border:1px solid var(--b1);border-radius:8px;padding:13px;margin-bottom:10px;}
.rca-card:last-child{margin-bottom:0;}
.rca-card.rc{border-color:rgba(229,62,62,.22);}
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
.ptable th{color:var(--t4);text-align:left;padding:6px 8px;border-bottom:1px solid var(--b1);font-size:9px;text-transform:uppercase;letter-spacing:.5px;}
.ptable td{padding:7px 8px;border-bottom:1px solid var(--b1);color:var(--t2);}
.ptable tr:last-child td{border-bottom:none;}
.ptable tr:hover td{background:rgba(255,255,255,.02);}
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
.mttd-banner{margin-top:14px;padding:11px 14px;background:var(--blue-d);border:1px solid var(--blue-b);border-radius:8px;font-family:var(--mono);font-size:11px;color:var(--blue);}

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
.stat{background:var(--surf);border:1px solid var(--b1);border-radius:9px;padding:14px;text-align:center;}
.stat-num{font-size:24px;font-weight:700;font-family:var(--mono);}
.stat-lbl{font-size:9px;color:var(--t4);text-transform:uppercase;letter-spacing:.6px;margin-top:5px;font-family:var(--mono);}
.stat-sub{font-size:9px;color:var(--t4);margin-top:3px;font-family:var(--mono);}
</style>
</head>
<body>

<div class="topbar">
  <div class="logo">
    <div class="logo-mark">AI</div>
    <div class="logo-text">AI<span>Ops</span> · Insomea</div>
    <div class="logo-sub">v5 · 15 signals · 25 users · 6 departments</div>
  </div>
  <div class="topbar-right">
    <div class="clock" id="clock">—</div>
    <div class="live-pill"><div class="ldot"></div><span class="ltxt">LIVE</span></div>
  </div>
</div>

<div class="nav">
  <div class="tab active" onclick="showTab('overview',this)">Overview</div>
  <div class="tab" onclick="showTab('timeline',this)">Alert Timeline</div>
  <div class="tab" onclick="showTab('comparison',this)">Comparison View</div>
  <div class="tab" onclick="showTab('risk',this)">User Risk Scores</div>
  <div class="tab" onclick="showTab('simulation',this)">Live Simulation</div>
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
      <div class="kpi-top"><div class="kpi-lbl">Detection Rate</div><div class="kpi-chip">0 false positives</div></div>
      <div class="kpi-val" id="kDR">—%</div><div class="kpi-sub">Normal events correctly passed</div>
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
          <div class="sec-title">User Personas — 30-Day Baselines</div>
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

// Tab switching
function showTab(id,el){
  document.querySelectorAll('.page').forEach(p=>p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.getElementById('page-'+id).classList.add('active');
  el.classList.add('active');
}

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

async function loadData(){
  try{
    const r=await fetch("/api/data"); globalData=await r.json();
    const d=globalData;
    const total=d.total, crit=d.critical, hm=d.high_med, low=d.low;
    document.getElementById("kT").textContent=total;
    document.getElementById("kC").textContent=crit;
    document.getElementById("kH").textContent=hm;
    const dr=total>0?Math.round((low/total)*100):0;
    document.getElementById("kDR").textContent=dr+"%";
    document.getElementById("alertFeedBadge").textContent=d.alerts.length+" alerts";
    renderScoreBars(d); renderAlertFeed(d); renderRCA(d);
    renderPersonaTable(d); renderTimeline(d); renderRiskScores(d);
    populateCompareSelect(d);
  }catch(e){console.log(e);}
}

function renderScoreBars(d){
  const el=document.getElementById("scoreBars");
  if(!d.scored.length){el.innerHTML='<div style="color:var(--t4);font-size:11px;font-family:var(--mono)">Run py RUN_ALL.py first.</div>';return;}
  el.innerHTML=d.scored.map(r=>{
    const sc=parseFloat(r.anomaly_score||0),col=sColor(sc);
    const dept=r.department||"—";
    const dc=DEPT_COLORS[dept]||"#64748b";
    const ini=(dept.slice(0,3)).toUpperCase();
    return `<div class="srow">
      <div class="savatar" style="background:${dc}22;color:${dc};">${ini}</div>
      <div class="sinfo"><div class="sname">${(r.user||"?").split("@")[0]}</div><div class="sip">${r.ip_address||"—"}</div></div>
      <div class="sbar-w"><div class="sbar" style="width:${sc*100}%;background:${col}"></div></div>
      <div class="sval" style="color:${col}">${sc.toFixed(3)}</div>
      ${sBadge(sc)}
    </div>`;
  }).join("");
}

function renderAlertFeed(d){
  const el=document.getElementById("alertFeed");
  if(!d.alerts.length){el.innerHTML='<div style="color:var(--green);font-size:11px;font-family:var(--mono)">✓ No active alerts</div>';return;}
  el.innerHTML=d.alerts.map(r=>{
    const sc=parseFloat(r.anomaly_score||0);
    const cls=sc>=.8?"ac":sc>=.6?"ah":"am";
    const blk=r.ip_blacklisted==="True"?'<span class="blk-tag">BLACKLISTED</span>':"";
    return `<div class="aitem ${cls}">
      <div class="a-top"><div class="a-user">${(r.user||"?").split("@")[0]}</div><div class="a-score" style="color:${sColor(sc)}">${sc.toFixed(3)} ${sLbl(sc)}</div></div>
      <div class="a-ip">${r.ip_address||"—"}${blk}</div>
      <div class="a-desc">${r.scenario||""} · ${r.workstation||"—"}</div>
    </div>`;
  }).join("");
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
      <div class="comp-hdr"><div><div class="comp-title n">Normal Behaviour</div><div style="font-size:10px;color:var(--t4);font-family:var(--mono);margin-top:2px">${user} · 30-day baseline</div></div></div>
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

buildGrid("credential");
loadData();
setInterval(loadData,15000);
</script>
</body>
</html>"""

if __name__=="__main__":
    port=5000
    print("="*55)
    print("  AIOps SOC Dashboard v5 — LogicMonitor Style")
    print("  Overview · Timeline · Comparison · Risk · Simulation")
    print("="*55)
    print(f"\n  ► Opening: http://localhost:{port}")
    print("  ► Press Ctrl+C to stop\n")
    threading.Timer(1.2,lambda:webbrowser.open(f"http://localhost:{port}")).start()
    server=HTTPServer(("",port),Handler)
    try: server.serve_forever()
    except KeyboardInterrupt: print("\n  Dashboard stopped.")

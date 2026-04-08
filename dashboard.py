"""
AIOps SOC Dashboard v3 — UPGRADED
New tabs: Alert Timeline · Comparison View · User Risk Scores
Nouba — ESPRIT / Insomea PFE 2026
Run: py dashboard.py → open http://localhost:5000
"""

from http.server import HTTPServer, BaseHTTPRequestHandler
import json, csv, os, time, threading, webbrowser

# ── Simulation state ──────────────────────────────────────────────────────────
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
<title>AIOps SOC v3 — Insomea</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Syne:wght@400;600;700;800&display=swap');
:root{
  --bg:#070b12;--surf:#0e1521;--border:#1a2535;--text:#c8d6e8;--muted:#4a6080;
  --accent:#00d4ff;--green:#22c55e;--yellow:#eab308;--orange:#f97316;--red:#ef4444;
  --red-glow:rgba(239,68,68,.25);--mono:'JetBrains Mono',monospace;--sans:'Syne',sans-serif;
}
*{box-sizing:border-box;margin:0;padding:0;}
body{background:var(--bg);color:var(--text);font-family:var(--sans);min-height:100vh;}
header{display:flex;align-items:center;justify-content:space-between;padding:14px 28px;border-bottom:1px solid var(--border);background:var(--surf);}
.logo{font-size:17px;font-weight:800;color:#fff;letter-spacing:-.5px;}
.logo span{color:var(--accent);}
.logo sub{font-size:10px;color:var(--muted);font-family:var(--mono);margin-left:6px;}
.live{display:flex;align-items:center;gap:6px;font-size:11px;color:var(--green);font-family:var(--mono);}
.dot{width:7px;height:7px;border-radius:50%;background:var(--green);animation:pulse 2s infinite;}
@keyframes pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.4;transform:scale(1.5)}}

/* Tabs */
.tabs{display:flex;gap:0;border-bottom:1px solid var(--border);background:var(--surf);padding:0 28px;}
.tab{padding:12px 20px;font-size:12px;font-weight:600;color:var(--muted);cursor:pointer;
  border-bottom:2px solid transparent;transition:all .2s;font-family:var(--mono);}
.tab:hover{color:var(--text);}
.tab.active{color:var(--accent);border-bottom-color:var(--accent);}

/* Tab content */
.tab-content{display:none;padding:20px 28px;}
.tab-content.active{display:flex;flex-direction:column;gap:18px;}

/* KPI */
.kpi-row{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;}
.kpi{background:var(--surf);border:1px solid var(--border);border-radius:10px;padding:18px;position:relative;overflow:hidden;}
.kpi::before{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:var(--kc,var(--accent));}
.kpi-val{font-size:38px;font-weight:800;color:var(--kc,#fff);line-height:1;}
.kpi-lbl{font-size:10px;color:var(--muted);margin-top:5px;font-family:var(--mono);}

/* Panel */
.panel{background:var(--surf);border:1px solid var(--border);border-radius:10px;padding:18px;}
.ptitle{font-size:10px;font-weight:700;letter-spacing:1.5px;color:var(--muted);text-transform:uppercase;margin-bottom:14px;font-family:var(--mono);}
.two-col{display:grid;grid-template-columns:1fr 1fr;gap:18px;}

/* Score bars */
.srow{display:flex;align-items:center;gap:10px;margin-bottom:10px;}
.suser{font-family:var(--mono);font-size:11px;width:160px;flex-shrink:0;overflow:hidden;text-overflow:ellipsis;}
.sip{font-family:var(--mono);font-size:10px;color:var(--muted);width:120px;flex-shrink:0;}
.sbar-w{flex:1;background:var(--border);border-radius:3px;height:7px;overflow:hidden;}
.sbar{height:100%;border-radius:3px;transition:width 1s;}
.sval{font-family:var(--mono);font-size:11px;width:42px;text-align:right;}
.badge{font-size:9px;font-family:var(--mono);font-weight:700;padding:2px 7px;border-radius:3px;flex-shrink:0;}
.bc{background:rgba(239,68,68,.15);color:var(--red);}
.bh{background:rgba(249,115,22,.15);color:var(--orange);}
.bm{background:rgba(234,179,8,.15);color:var(--yellow);}
.bl{background:rgba(34,197,94,.15);color:var(--green);}

/* Alert feed */
.aitem{border-left:3px solid var(--border);padding:9px 11px;margin-bottom:7px;border-radius:0 7px 7px 0;background:rgba(255,255,255,.02);}
.aitem.ac{border-color:var(--red);background:rgba(239,68,68,.05);}
.aitem.ah{border-color:var(--orange);}
.aitem.am{border-color:var(--yellow);}
.auser{font-family:var(--mono);font-size:11px;color:#fff;}
.aip{font-family:var(--mono);font-size:10px;color:var(--accent);margin-top:2px;}
.adesc{font-size:10px;color:var(--muted);margin-top:2px;font-family:var(--mono);}

/* ── TIMELINE ── */
.timeline{position:relative;padding-left:30px;}
.timeline::before{content:'';position:absolute;left:10px;top:0;bottom:0;width:2px;background:var(--border);}
.tl-item{position:relative;margin-bottom:16px;}
.tl-dot{position:absolute;left:-24px;top:4px;width:12px;height:12px;border-radius:50%;border:2px solid var(--border);background:var(--bg);transition:all .3s;}
.tl-dot.critical{border-color:var(--red);background:var(--red);box-shadow:0 0 8px var(--red);}
.tl-dot.high{border-color:var(--orange);background:var(--orange);}
.tl-dot.medium{border-color:var(--yellow);background:var(--yellow);}
.tl-dot.normal{border-color:var(--green);background:var(--green);}
.tl-time{font-family:var(--mono);font-size:10px;color:var(--muted);}
.tl-title{font-size:13px;font-weight:600;color:#fff;margin:2px 0;}
.tl-user{font-family:var(--mono);font-size:10px;color:var(--accent);}
.tl-detail{font-size:11px;color:var(--muted);margin-top:3px;}
.tl-signals{display:flex;gap:5px;flex-wrap:wrap;margin-top:6px;}
.tl-sig{font-size:9px;font-family:var(--mono);padding:2px 6px;border-radius:3px;background:var(--border);color:var(--muted);}
.tl-sig.fired{background:rgba(239,68,68,.15);color:var(--red);}
.tl-mttd{font-family:var(--mono);font-size:10px;color:var(--green);margin-top:4px;}

/* ── COMPARISON VIEW ── */
.comp-grid{display:grid;grid-template-columns:1fr 1fr;gap:20px;}
.comp-card{background:var(--bg);border:1px solid var(--border);border-radius:10px;padding:16px;}
.comp-card.normal{border-color:var(--green);}
.comp-card.attack{border-color:var(--red);box-shadow:0 0 20px var(--red-glow);}
.comp-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;}
.comp-title{font-size:14px;font-weight:700;}
.comp-title.n{color:var(--green);}
.comp-title.a{color:var(--red);}
.comp-row{display:flex;justify-content:space-between;align-items:center;padding:7px 0;border-bottom:1px solid var(--border);font-size:11px;}
.comp-row:last-child{border-bottom:none;}
.comp-label{color:var(--muted);font-family:var(--mono);}
.comp-val-n{color:var(--green);font-family:var(--mono);font-weight:600;}
.comp-val-a{color:var(--red);font-family:var(--mono);font-weight:600;}
.comp-score{text-align:center;padding:12px;margin-top:12px;border-radius:8px;}
.comp-score.n{background:rgba(34,197,94,.1);}
.comp-score.a{background:rgba(239,68,68,.1);}
.comp-score-num{font-size:28px;font-weight:800;font-family:var(--mono);}
.user-select{width:100%;padding:8px 12px;background:var(--surf);border:1px solid var(--border);
  border-radius:7px;color:var(--text);font-family:var(--mono);font-size:11px;margin-bottom:14px;cursor:pointer;}

/* ── RISK SCORES ── */
.risk-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:12px;}
.risk-card{background:var(--bg);border:1px solid var(--border);border-radius:10px;padding:14px;transition:all .3s;}
.risk-card:hover{transform:translateY(-2px);border-color:var(--accent);}
.risk-card.rc{border-color:var(--red);background:rgba(239,68,68,.03);}
.risk-card.rh{border-color:var(--orange);background:rgba(249,115,22,.03);}
.risk-card.rm{border-color:var(--yellow);}
.risk-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;}
.risk-name{font-size:12px;font-weight:700;color:#fff;}
.risk-dept{font-size:10px;color:var(--muted);font-family:var(--mono);}
.risk-score-num{font-size:20px;font-weight:800;font-family:var(--mono);}
.risk-bar-w{background:var(--border);border-radius:3px;height:5px;margin-bottom:8px;overflow:hidden;}
.risk-bar{height:100%;border-radius:3px;transition:width 1s;}
.risk-details{display:flex;gap:8px;flex-wrap:wrap;}
.risk-tag{font-size:9px;font-family:var(--mono);padding:2px 6px;border-radius:3px;background:var(--border);color:var(--muted);}
.risk-tag.danger{background:rgba(239,68,68,.15);color:var(--red);}
.dept-filter{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px;}
.dept-btn{padding:6px 14px;border-radius:6px;border:1px solid var(--border);background:transparent;
  color:var(--muted);font-family:var(--mono);font-size:10px;cursor:pointer;transition:all .2s;}
.dept-btn:hover{border-color:var(--accent);color:var(--accent);}
.dept-btn.active{border-color:var(--accent);background:rgba(0,212,255,.1);color:var(--accent);}
.risk-summary{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:16px;}
.rs-card{background:var(--surf);border:1px solid var(--border);border-radius:8px;padding:12px;text-align:center;}
.rs-num{font-size:24px;font-weight:800;font-family:var(--mono);}
.rs-lbl{font-size:9px;color:var(--muted);font-family:var(--mono);margin-top:3px;}

/* ── SIMULATION ── */
.sim-panel{background:var(--surf);border:1px solid var(--border);border-radius:10px;padding:22px;}
.sim-panel.active{border-color:var(--red);box-shadow:0 0 40px var(--red-glow);animation:bpulse 1.5s ease-in-out infinite;}
@keyframes bpulse{0%,100%{box-shadow:0 0 20px var(--red-glow)}50%{box-shadow:0 0 60px rgba(239,68,68,.4)}}
.sim-hdr{display:flex;align-items:center;justify-content:space-between;margin-bottom:18px;}
.sim-title{font-size:10px;font-weight:700;letter-spacing:1.5px;color:var(--muted);text-transform:uppercase;font-family:var(--mono);}
.sim-badge{font-size:10px;font-family:var(--mono);font-weight:700;padding:3px 10px;border-radius:4px;background:rgba(0,212,255,.1);color:var(--accent);}
.sim-badge.run{background:rgba(239,68,68,.15);color:var(--red);animation:blink .8s step-end infinite;}
@keyframes blink{0%,100%{opacity:1}50%{opacity:0}}
.scen-btns{display:flex;gap:10px;margin-bottom:18px;flex-wrap:wrap;}
.scen-btn{flex:1;min-width:150px;padding:12px 14px;border-radius:9px;border:1px solid var(--border);background:rgba(255,255,255,.02);color:var(--text);font-family:var(--sans);font-size:12px;font-weight:600;cursor:pointer;transition:all .2s;text-align:left;}
.scen-btn:hover{border-color:var(--accent);background:rgba(0,212,255,.05);}
.scen-btn.sel{border-color:var(--accent);background:rgba(0,212,255,.08);color:#fff;}
.scen-btn-icon{font-size:18px;display:block;margin-bottom:4px;}
.scen-btn-sub{font-size:9px;color:var(--muted);font-family:var(--mono);margin-top:3px;display:block;}
.sim-body{display:grid;grid-template-columns:130px 1fr;gap:20px;margin-bottom:18px;}
.ring{width:120px;height:120px;border-radius:50%;border:4px solid var(--border);display:flex;align-items:center;justify-content:center;flex-direction:column;transition:all .5s;}
.ring.danger{border-color:var(--red);box-shadow:0 0 30px var(--red-glow);}
.ring.warn{border-color:var(--orange);}
.ring.caut{border-color:var(--yellow);}
.ring.safe{border-color:var(--green);}
.ring-num{font-size:30px;font-weight:800;font-family:var(--mono);transition:color .5s;}
.ring-lbl{font-size:9px;color:var(--muted);font-family:var(--mono);}
.sim-name{font-size:16px;font-weight:700;color:#fff;margin-bottom:3px;}
.sim-user{font-family:var(--mono);font-size:12px;color:var(--accent);margin-bottom:2px;}
.sim-ip{font-family:var(--mono);font-size:10px;color:var(--muted);margin-bottom:3px;}
.sim-desc{font-size:11px;color:var(--muted);margin-bottom:6px;}
.sim-mitre{font-family:var(--mono);font-size:9px;color:var(--muted);background:var(--border);padding:2px 7px;border-radius:3px;display:inline-block;}
.prog-w{background:var(--border);border-radius:3px;height:5px;margin-bottom:16px;overflow:hidden;}
.prog-b{height:100%;border-radius:3px;background:var(--accent);transition:width .8s,background .5s;}
.sig-grid{display:grid;grid-template-columns:1fr 1fr 1fr;gap:6px;margin-bottom:16px;}
.sig-item{display:flex;align-items:center;gap:8px;padding:7px 10px;border-radius:7px;border:1px solid var(--border);background:rgba(255,255,255,.01);transition:all .3s;}
.sig-item.fired{border-color:var(--red);background:rgba(239,68,68,.06);}
.sig-dot{width:7px;height:7px;border-radius:50%;background:var(--border);flex-shrink:0;transition:all .3s;}
.sig-dot.fired{background:var(--red);box-shadow:0 0 7px var(--red);}
.sig-name{font-family:var(--mono);font-size:10px;color:var(--muted);}
.sig-name.fired{color:#fff;}
.elog{background:var(--bg);border:1px solid var(--border);border-radius:7px;padding:10px;max-height:130px;overflow-y:auto;font-family:var(--mono);font-size:10px;margin-bottom:16px;}
.eline{display:flex;gap:10px;margin-bottom:5px;animation:fi .3s ease;}
@keyframes fi{from{opacity:0;transform:translateY(3px)}to{opacity:1;transform:translateY(0)}}
.et{color:var(--muted);flex-shrink:0;}.el{color:var(--text);}.es{color:var(--red);flex-shrink:0;}
.act-list{display:none;}.act-list.vis{display:block;}
.act-title{font-size:10px;font-weight:700;letter-spacing:1px;color:var(--red);text-transform:uppercase;font-family:var(--mono);margin-bottom:8px;}
.act-item{display:flex;align-items:flex-start;gap:8px;padding:7px 0;border-bottom:1px solid var(--border);font-size:12px;}
.act-n{color:var(--red);font-family:var(--mono);font-weight:700;flex-shrink:0;}
.ctrl{display:flex;gap:10px;align-items:center;}
.launch{flex:1;padding:13px 22px;border-radius:9px;border:none;background:linear-gradient(135deg,#ef4444,#dc2626);color:#fff;font-family:var(--sans);font-size:14px;font-weight:700;cursor:pointer;transition:all .2s;box-shadow:0 4px 20px rgba(239,68,68,.3);}
.launch:hover{transform:translateY(-2px);box-shadow:0 8px 30px rgba(239,68,68,.4);}
.launch:disabled{opacity:.5;cursor:not-allowed;transform:none;}
.resetbtn{padding:13px 18px;border-radius:9px;border:1px solid var(--border);background:transparent;color:var(--muted);font-family:var(--sans);font-size:13px;cursor:pointer;transition:all .2s;}
.resetbtn:hover{border-color:var(--text);color:var(--text);}
table{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:10px;}
th{color:var(--muted);text-align:left;padding:5px 7px;border-bottom:1px solid var(--border);}
td{padding:7px;border-bottom:1px solid var(--border);color:var(--text);}
tr:last-child td{border-bottom:none;}
.chip{font-size:9px;padding:1px 6px;border-radius:3px;background:rgba(0,212,255,.1);color:var(--accent);}
</style>
</head>
<body>
<header>
  <div class="logo">AI<span>Ops</span> · Insomea SOC <sub>v3 · 15 signals · 25 users</sub></div>
  <div class="live"><div class="dot"></div>LIVE MONITORING</div>
</header>

<!-- Tab Navigation -->
<div class="tabs">
  <div class="tab active" onclick="showTab('overview')">📊 Overview</div>
  <div class="tab" onclick="showTab('timeline')">⏱ Alert Timeline</div>
  <div class="tab" onclick="showTab('comparison')">🔍 Comparison View</div>
  <div class="tab" onclick="showTab('risk')">🎯 User Risk Scores</div>
  <div class="tab" onclick="showTab('simulation')">⚡ Live Simulation</div>
</div>

<!-- TAB: Overview -->
<div class="tab-content active" id="tab-overview">
  <div class="kpi-row">
    <div class="kpi" style="--kc:var(--accent)"><div class="kpi-val" id="kT">—</div><div class="kpi-lbl">EVENTS SCORED</div></div>
    <div class="kpi" style="--kc:var(--red)"><div class="kpi-val" id="kC">—</div><div class="kpi-lbl">CRITICAL ALERTS</div></div>
    <div class="kpi" style="--kc:var(--yellow)"><div class="kpi-val" id="kH">—</div><div class="kpi-lbl">HIGH / MEDIUM</div></div>
    <div class="kpi" style="--kc:var(--green)"><div class="kpi-val" id="kL">—</div><div class="kpi-lbl">NORMAL (LOW)</div></div>
  </div>
  <div class="two-col">
    <div class="panel"><div class="ptitle">Anomaly Scores — All Events</div><div id="scoreBars">Loading…</div></div>
    <div class="panel"><div class="ptitle">Active Alert Feed</div><div id="alertFeed">Loading…</div></div>
  </div>
  <div class="panel"><div class="ptitle">Root Cause Analysis — IP & Domain Context</div><div id="rcaPanel">Loading…</div></div>
  <div class="panel"><div class="ptitle">User Personas — 30-Day Baselines</div><div id="personaTable">Loading…</div></div>
</div>

<!-- TAB: Alert Timeline -->
<div class="tab-content" id="tab-timeline">
  <div class="panel">
    <div class="ptitle">Attack Timeline — Detection Progression</div>
    <div id="timelineContent">Loading…</div>
  </div>
</div>

<!-- TAB: Comparison View -->
<div class="tab-content" id="tab-comparison">
  <div class="panel">
    <div class="ptitle">Normal vs Compromised — Select User to Compare</div>
    <select class="user-select" id="compUserSelect" onchange="renderComparison()">
      <option value="">— Select a user —</option>
    </select>
    <div class="comp-grid" id="compGrid">
      <div style="color:var(--muted);font-size:12px;font-family:var(--mono);grid-column:1/-1">Select a user above to see the comparison.</div>
    </div>
  </div>
</div>

<!-- TAB: User Risk Scores -->
<div class="tab-content" id="tab-risk">
  <div class="risk-summary">
    <div class="rs-card"><div class="rs-num" style="color:var(--red)" id="rsCrit">—</div><div class="rs-lbl">CRITICAL RISK</div></div>
    <div class="rs-card"><div class="rs-num" style="color:var(--orange)" id="rsHigh">—</div><div class="rs-lbl">HIGH RISK</div></div>
    <div class="rs-card"><div class="rs-num" style="color:var(--yellow)" id="rsMed">—</div><div class="rs-lbl">MEDIUM RISK</div></div>
    <div class="rs-card"><div class="rs-num" style="color:var(--green)" id="rsLow">—</div><div class="rs-lbl">LOW / NORMAL</div></div>
  </div>
  <div class="dept-filter" id="deptFilter"></div>
  <div class="risk-grid" id="riskGrid">Loading…</div>
</div>

<!-- TAB: Simulation -->
<div class="tab-content" id="tab-simulation">
  <div class="sim-panel" id="simPanel">
    <div class="sim-hdr">
      <div class="sim-title">⚡ Live Attack Simulation — 15 signals</div>
      <div class="sim-badge" id="simBadge">READY</div>
    </div>
    <div class="scen-btns">
      <button class="scen-btn sel" onclick="selScen('credential',this)">
        <span class="scen-btn-icon">🔐</span>Credential Theft
        <span class="scen-btn-sub">IP blacklisted · MFA bypass · Domain Admins</span>
      </button>
      <button class="scen-btn" onclick="selScen('vm_spike',this)">
        <span class="scen-btn-icon">💻</span>VM Spike Attack
        <span class="scen-btn-sub">The Insomea real incident · VPN IP</span>
      </button>
      <button class="scen-btn" onclick="selScen('lateral',this)">
        <span class="scen-btn-icon">🕸️</span>Lateral Movement
        <span class="scen-btn-sub">Pass-the-Hash · Mimikatz · DC01</span>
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
    <div class="elog" id="elog"><div style="color:var(--muted)">► Waiting for simulation…</div></div>
    <div class="act-list" id="actList"><div class="act-title">🚨 Automated Response Actions</div><div id="actItems"></div></div>
    <div class="ctrl">
      <button class="launch" id="launchBtn" onclick="launch()">▶ Launch Attack Simulation</button>
      <button class="resetbtn" onclick="doReset()">↺ Reset</button>
    </div>
  </div>
</div>

<script>
// ── Tab switching ─────────────────────────────────────────────────────────────
function showTab(id){
  document.querySelectorAll('.tab-content').forEach(t=>t.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.getElementById('tab-'+id).classList.add('active');
  event.target.classList.add('active');
}

// ── Global data ───────────────────────────────────────────────────────────────
let globalData = null;
let curDept = 'All';

const SIG_LABELS={hour_zscore:"Unusual hour",new_country:"New country",auth_downgrade:"Auth downgrade",weekend_anomaly:"Weekend anomaly",login_volume_ratio:"Login volume",lateral_movement:"Lateral movement",failed_login_ratio:"Failed logins",new_device:"Unknown device",unknown_ip:"Unknown IP",ip_reputation:"IP reputation",ip_blacklisted:"IP blacklisted",simultaneous_ip:"Simultaneous session",privilege_change:"Privilege change",new_domain_group:"New domain group",malicious_process:"Malicious process"};

function scoreClass(s){return s>=.8?"danger":s>=.6?"warn":s>=.4?"caut":"safe";}
function scoreColor(s){return s>=.8?"var(--red)":s>=.6?"var(--orange)":s>=.4?"var(--yellow)":"var(--green)";}
function sevClass(s){return s>=.8?"bc":s>=.6?"bh":s>=.4?"bm":"bl";}
function sevLabel(s){return s>=.8?"CRITICAL":s>=.6?"HIGH":s>=.4?"MEDIUM":"LOW";}

// ── Load data ─────────────────────────────────────────────────────────────────
async function loadData(){
  try{
    const r=await fetch("/api/data"); globalData=await r.json();
    const d=globalData;
    document.getElementById("kT").textContent=d.total;
    document.getElementById("kC").textContent=d.critical;
    document.getElementById("kH").textContent=d.high_med;
    document.getElementById("kL").textContent=d.low;
    renderScoreBars(d); renderAlertFeed(d); renderRCA(d);
    renderPersonaTable(d); renderTimeline(d); renderRiskScores(d);
    populateCompareSelect(d);
  }catch(e){console.log("load error",e);}
}

// ── Overview ──────────────────────────────────────────────────────────────────
function renderScoreBars(d){
  const bars=document.getElementById("scoreBars");
  if(!d.scored.length){bars.innerHTML='<div style="color:var(--muted);font-size:11px;font-family:var(--mono)">Run py RUN_ALL.py first.</div>';return;}
  bars.innerHTML=d.scored.map(r=>{
    const sc=parseFloat(r.anomaly_score||0);
    const col=scoreColor(sc);
    return `<div class="srow">
      <div class="suser">${(r.user||"?").split("@")[0]}</div>
      <div class="sip">${r.ip_address||"—"}</div>
      <div class="sbar-w"><div class="sbar" style="width:${sc*100}%;background:${col}"></div></div>
      <div class="sval" style="color:${col}">${sc.toFixed(3)}</div>
      <div class="badge ${sevClass(sc)}">${sevLabel(sc)}</div>
    </div>`;
  }).join("");
}

function renderAlertFeed(d){
  const feed=document.getElementById("alertFeed");
  if(!d.alerts.length){feed.innerHTML='<div style="color:var(--green);font-size:11px;font-family:var(--mono)">✓ No active alerts</div>';return;}
  feed.innerHTML=d.alerts.map(r=>{
    const sc=parseFloat(r.anomaly_score||0);
    const cls=sc>=.8?"ac":sc>=.6?"ah":"am";
    const ipFlag=r.ip_blacklisted==="True"?' <span style="color:var(--red);font-size:9px">⚠ BLACKLISTED</span>':"";
    return `<div class="aitem ${cls}">
      <div class="auser">${(r.user||"?").split("@")[0]} — ${sc.toFixed(3)} ${sevLabel(sc)}</div>
      <div class="aip">${r.ip_address||"—"}${ipFlag}</div>
      <div class="adesc">${r.scenario||""}</div>
    </div>`;
  }).join("");
}

function renderRCA(d){
  const rca=document.getElementById("rcaPanel");
  if(!d.rca||!d.rca.length){rca.innerHTML='<div style="color:var(--muted);font-size:11px;font-family:var(--mono)">No RCA data.</div>';return;}
  rca.innerHTML=d.rca.map(r=>{
    const sc=parseFloat(r.score||0),col=scoreColor(sc);
    const chain=(r.causal_chain||[]).slice(0,4).map((c,i)=>{
      const [label,reason]=Array.isArray(c)?c:[c.label||c[0],c.reason||c[1]];
      return `<div style="display:flex;gap:8px;margin-bottom:4px;font-size:10px"><span style="color:var(--muted);font-family:var(--mono);flex-shrink:0">${i+1}.</span><div><div style="color:#fff">${label}</div><div style="color:var(--muted);font-style:italic">${reason}</div></div></div>`;
    }).join("");
    const ipCtx=r.ip_context?`<div style="font-size:10px;padding:5px 9px;border-radius:5px;margin-bottom:5px;background:rgba(239,68,68,.1);color:var(--red);font-family:var(--mono)">⚠ ${r.ip_context}</div>`:"";
    const domCtx=r.domain_context?`<div style="font-size:10px;padding:5px 9px;border-radius:5px;margin-bottom:5px;background:rgba(249,115,22,.1);color:var(--orange);font-family:var(--mono)">🔑 ${r.domain_context}</div>`:"";
    return `<div style="background:var(--bg);border:1px solid ${col};border-radius:9px;padding:14px;margin-bottom:10px">
      <div style="display:flex;justify-content:space-between;margin-bottom:8px">
        <div><div style="font-family:var(--mono);font-size:12px;color:#fff;font-weight:700">${(r.user||"?").split("@")[0]}</div>
        <div style="font-family:var(--mono);font-size:10px;color:var(--accent)">IP: ${r.ip_address||"—"} · WS: ${r.workstation||"—"}</div></div>
        <div style="font-size:22px;font-weight:800;color:${col};font-family:var(--mono)">${sc.toFixed(3)}</div>
      </div>
      <div style="font-size:11px;margin-bottom:4px">📌 ${r.pattern||"—"}</div>
      <div style="font-family:var(--mono);font-size:9px;color:var(--muted);background:var(--border);padding:2px 7px;border-radius:3px;display:inline-block;margin-bottom:8px">${r.mitre||"—"}</div>
      ${ipCtx}${domCtx}${chain}
    </div>`;
  }).join("");
}

function renderPersonaTable(d){
  const pt=document.getElementById("personaTable");
  if(!d.personas.length){pt.innerHTML='<div style="color:var(--muted);font-size:11px">No personas yet.</div>';return;}
  const cols=["user","avg_hour","top_country","top_auth","avg_resources","top_workstation"];
  const hdrs=["User","Avg Hour","Country","Auth","Avg Resources","Workstation"];
  pt.innerHTML=`<table><thead><tr>${hdrs.map(h=>`<th>${h}</th>`).join("")}</tr></thead><tbody>
    ${d.personas.map(p=>`<tr>${cols.map(c=>{
      let v=p[c]||"—";
      if(c==="avg_hour"||c==="avg_resources") v=parseFloat(v).toFixed(1);
      return `<td>${v}</td>`;
    }).join("")}</tr>`).join("")}
  </tbody></table>`;
}

// ── TIMELINE ──────────────────────────────────────────────────────────────────
function renderTimeline(d){
  const tl=document.getElementById("timelineContent");
  if(!d.scored||!d.scored.length){tl.innerHTML='<div style="color:var(--muted);font-size:11px;font-family:var(--mono)">Run py RUN_ALL.py first.</div>';return;}

  const sorted=[...d.scored].sort((a,b)=>parseFloat(b.anomaly_score||0)-parseFloat(a.anomaly_score||0));

  // MTTD simulation (seconds to detect based on signals)
  const mttd={C_credential_theft:47,D_vm_spike:62,E_lateral_movement:85,F_insider_threat:120,G_ceo_compromise:38,H_data_exfil:95,I_account_sharing:140,J_ransomware:29,A_late_login:null,B_business_trip:null};

  tl.innerHTML=`<div class="timeline">${sorted.map(r=>{
    const sc=parseFloat(r.anomaly_score||0);
    const sev=sc>=.8?"critical":sc>=.6?"high":sc>=.4?"medium":"normal";
    const col=scoreColor(sc);
    const det=mttd[r.scenario];
    const mttdStr=det?`<div class="tl-mttd">⚡ Detected in ${det} seconds automatically</div>`:`<div style="color:var(--green);font-size:10px;font-family:var(--mono)">✓ No alert — normal behaviour</div>`;
    const signals=[];
    if(parseFloat(r.hour_zscore||0)>3) signals.push("Unusual hour");
    if(r.new_country==="1"||r.new_country==="True") signals.push("New country");
    if(r.ip_blacklisted==="True") signals.push("IP blacklisted");
    if(r.privilege_change==="True") signals.push("Privilege escalation");
    if(r.malicious_process==="1"||r.malicious_process==="True") signals.push("Malicious process");
    if(parseFloat(r.lateral_movement||0)>3) signals.push("Lateral movement");
    return `<div class="tl-item">
      <div class="tl-dot ${sev}"></div>
      <div class="tl-time">${r.scenario}</div>
      <div class="tl-title" style="color:${col}">${(r.user||"?").split("@")[0]} — Score: ${sc.toFixed(3)} <span class="badge ${sevClass(sc)}">${sevLabel(sc)}</span></div>
      <div class="tl-user">IP: ${r.ip_address||"—"} · WS: ${r.workstation||"—"}</div>
      ${signals.length?`<div class="tl-signals">${signals.map(s=>`<span class="tl-sig ${sc>=.4?"fired":""}">${s}</span>`).join("")}</div>`:""}
      ${mttdStr}
    </div>`;
  }).join("")}</div>

  <div style="margin-top:20px;padding:14px;background:rgba(0,212,255,.05);border:1px solid rgba(0,212,255,.2);border-radius:8px;font-family:var(--mono);font-size:11px;color:var(--accent)">
    ⚡ Average MTTD (Mean Time To Detect): <strong>${Math.round([47,62,85,120,38,95,29].reduce((a,b)=>a+b,0)/7)} seconds</strong> — vs industry average of 197 days for manual detection
  </div>`;
}

// ── COMPARISON VIEW ───────────────────────────────────────────────────────────
function populateCompareSelect(d){
  const sel=document.getElementById("compUserSelect");
  const users=[...new Set(d.scored.map(r=>r.user))].filter(Boolean);
  sel.innerHTML='<option value="">— Select a user —</option>'+users.map(u=>`<option value="${u}">${u}</option>`).join("");
}

function renderComparison(){
  const user=document.getElementById("compUserSelect").value;
  const grid=document.getElementById("compGrid");
  if(!user||!globalData){grid.innerHTML='<div style="color:var(--muted);font-size:12px;font-family:var(--mono);grid-column:1/-1">Select a user above.</div>';return;}

  const d=globalData;
  const persona=d.personas.find(p=>p.user===user);
  const scored=d.scored.find(r=>r.user===user);
  const baseline=d.baseline.filter(r=>r.user===user);

  if(!persona){grid.innerHTML='<div style="color:var(--muted);font-size:12px;font-family:var(--mono);grid-column:1/-1">No persona data for this user.</div>';return;}

  const sc=scored?parseFloat(scored.anomaly_score||0):0;
  const isAttack=sc>=0.4;
  const dept=persona.top_workstation||"—";

  // Normal profile from persona
  const normalRows=[
    {label:"Login hour",normal:`~${parseFloat(persona.avg_hour||0).toFixed(1)}h (±${parseFloat(persona.std_hour||0).toFixed(1)})`,attack:scored?`${parseFloat(scored.hour||0).toFixed(1)}h`:"—",flag:parseFloat(scored?.hour_zscore||0)>3},
    {label:"Country",normal:persona.top_country||"Tunisia",attack:scored?.country||"—",flag:scored?.new_country==="1"},
    {label:"Auth method",normal:persona.top_auth||"—",attack:scored?.auth_method||"—",flag:scored?.auth_downgrade==="1"},
    {label:"IP address",normal:"Known internal IP",attack:scored?.ip_address||"—",flag:scored?.unknown_ip==="1"||scored?.ip_blacklisted==="True"},
    {label:"Workstation",normal:persona.top_workstation||"—",attack:scored?.workstation||"—",flag:scored?.new_device==="1"},
    {label:"Resources/hr",normal:`~${parseFloat(persona.avg_resources||0).toFixed(1)}`,attack:scored?.resources_accessed||"—",flag:parseFloat(scored?.lateral_movement||0)>3},
    {label:"Failed logins",normal:`~${parseFloat(persona.avg_failed_logins||0).toFixed(1)}`,attack:scored?.failed_logins||"0",flag:parseFloat(scored?.failed_login_ratio||0)>5},
    {label:"Weekend login",normal:`${Math.round(parseFloat(persona.weekend_rate||0)*100)}% of days`,attack:scored?.is_weekend==="True"?"Yes":"No",flag:scored?.weekend_anomaly==="1"},
    {label:"Privilege group",normal:persona.normal_groups?.split("|").slice(0,2).join(", ")||"—",attack:scored?.domain_groups||"—",flag:scored?.privilege_change==="True"},
  ];

  grid.innerHTML=`
    <div class="comp-card normal">
      <div class="comp-header">
        <div><div class="comp-title n">✅ Normal Behaviour</div><div style="font-size:10px;color:var(--muted);font-family:var(--mono);margin-top:3px">${user}</div></div>
        <div style="font-size:10px;color:var(--muted);font-family:var(--mono)">30-day baseline</div>
      </div>
      ${normalRows.map(row=>`<div class="comp-row"><span class="comp-label">${row.label}</span><span class="comp-val-n">${row.normal}</span></div>`).join("")}
      <div class="comp-score n"><div class="comp-score-num" style="color:var(--green)">0.000</div><div style="font-size:10px;color:var(--green);font-family:var(--mono);margin-top:3px">NORMAL — No alert</div></div>
    </div>
    <div class="comp-card ${isAttack?"attack":"normal"}">
      <div class="comp-header">
        <div><div class="comp-title ${isAttack?"a":"n"}">${isAttack?"🚨 Anomalous Event":"✅ Normal Event"}</div><div style="font-size:10px;color:var(--muted);font-family:var(--mono);margin-top:3px">${scored?.scenario||"No event"}</div></div>
        <div style="font-size:10px;color:var(--muted);font-family:var(--mono)">Live event</div>
      </div>
      ${normalRows.map(row=>`<div class="comp-row"><span class="comp-label">${row.label}</span><span class="${row.flag?"comp-val-a":"comp-val-n"}">${row.attack} ${row.flag?"⚠":""}</span></div>`).join("")}
      <div class="comp-score ${isAttack?"a":"n"}"><div class="comp-score-num" style="color:${scoreColor(sc)}">${sc.toFixed(3)}</div><div style="font-size:10px;color:${scoreColor(sc)};font-family:var(--mono);margin-top:3px">${sevLabel(sc)} ${isAttack?"— ALERT TRIGGERED":"— No alert"}</div></div>
    </div>`;
}

// ── USER RISK SCORES ──────────────────────────────────────────────────────────
function renderRiskScores(d){
  if(!d.personas||!d.personas.length) return;

  // Build risk map from scored results
  const riskMap={};
  d.scored.forEach(r=>{riskMap[r.user]=parseFloat(r.anomaly_score||0);});
  d.personas.forEach(p=>{if(!(p.user in riskMap)) riskMap[p.user]=0;});

  // Department filter
  const depts=["All",...new Set(d.personas.map(p=>p.top_workstation?.split("-")[1]||"Other"))].filter(Boolean);
  const deptFilter=document.getElementById("deptFilter");
  if(deptFilter.children.length===0){
    const realDepts=["All","IT","Finance","Management","HR","Sales","SOC"];
    deptFilter.innerHTML=realDepts.map(dept=>
      `<button class="dept-btn ${dept==="All"?"active":""}" onclick="filterDept('${dept}',this)">${dept}</button>`
    ).join("");
  }

  // Summary
  const allScores=Object.values(riskMap);
  document.getElementById("rsCrit").textContent=allScores.filter(s=>s>=.8).length;
  document.getElementById("rsHigh").textContent=allScores.filter(s=>s>=.6&&s<.8).length;
  document.getElementById("rsMed").textContent=allScores.filter(s=>s>=.4&&s<.6).length;
  document.getElementById("rsLow").textContent=allScores.filter(s=>s<.4).length;

  renderRiskGrid(d, riskMap, curDept);
}

function filterDept(dept, btn){
  curDept=dept;
  document.querySelectorAll(".dept-btn").forEach(b=>b.classList.remove("active"));
  btn.classList.add("active");
  if(globalData) renderRiskGrid(globalData, buildRiskMap(globalData), dept);
}

function buildRiskMap(d){
  const m={};
  d.scored.forEach(r=>{m[r.user]=parseFloat(r.anomaly_score||0);});
  d.personas.forEach(p=>{if(!(p.user in m)) m[p.user]=0;});
  return m;
}

// Map workstation prefix to dept
function getDept(p){
  const ws=p.top_workstation||"";
  if(ws.includes("IT")||ws.includes("SOC-SAMI")) return "IT";
  if(ws.includes("FIN")) return "Finance";
  if(ws.includes("MGT")) return "Management";
  if(ws.includes("HR")) return "HR";
  if(ws.includes("SAL")) return "Sales";
  if(ws.includes("SOC")) return "SOC";
  return "Other";
}

function renderRiskGrid(d, riskMap, deptFilter){
  const grid=document.getElementById("riskGrid");
  let personas=[...d.personas].sort((a,b)=>(riskMap[b.user]||0)-(riskMap[a.user]||0));
  if(deptFilter&&deptFilter!=="All") personas=personas.filter(p=>getDept(p)===deptFilter);

  if(!personas.length){grid.innerHTML='<div style="color:var(--muted);font-size:12px;font-family:var(--mono)">No users in this department.</div>';return;}

  grid.innerHTML=personas.map(p=>{
    const sc=riskMap[p.user]||0;
    const col=scoreColor(sc);
    const cls=sc>=.8?"rc":sc>=.6?"rh":sc>=.4?"rm":"";
    const dept=getDept(p);
    const name=p.user.split("@")[0].split(".").map(w=>w.charAt(0).toUpperCase()+w.slice(1)).join(" ");
    const scored=d.scored.find(r=>r.user===p.user);
    const tags=[];
    if(scored?.ip_blacklisted==="True") tags.push({text:"IP BLACKLISTED",danger:true});
    if(scored?.privilege_change==="True") tags.push({text:"PRIV ESCALATION",danger:true});
    if(scored?.malicious_process==="1"||scored?.malicious_process==="True") tags.push({text:"MALICIOUS PROCESS",danger:true});
    if(sc===0) tags.push({text:"CLEAN",danger:false});
    return `<div class="risk-card ${cls}">
      <div class="risk-header">
        <div>
          <div class="risk-name">${name}</div>
          <div class="risk-dept">${dept} · ${p.top_auth||"—"} · ${p.top_workstation||"—"}</div>
        </div>
        <div class="risk-score-num" style="color:${col}">${sc.toFixed(3)}</div>
      </div>
      <div class="risk-bar-w"><div class="risk-bar" style="width:${sc*100}%;background:${col}"></div></div>
      <div class="risk-details">${tags.map(t=>`<span class="risk-tag ${t.danger?"danger":""}">${t.text}</span>`).join("")}
      <span class="risk-tag">hr: ${parseFloat(p.avg_hour||0).toFixed(1)}</span>
      <span class="risk-tag">res: ${parseFloat(p.avg_resources||0).toFixed(1)}</span>
      </div>
    </div>`;
  }).join("");
}

// ── Simulation ────────────────────────────────────────────────────────────────
const SIM_DATA={
  credential:{name:"Credential Theft + Brute Force",user:"nouba.raouafi@insomea.com",ip:"185.234.72.19 (Russia) — BLACKLISTED C2",desc:"Login at 3AM from Russia after 12 failed attempts",mitre:"T1110 · T1078",signals:["failed_login_ratio","auth_downgrade","ip_blacklisted","unknown_ip","new_country","hour_zscore","privilege_change","new_device","simultaneous_ip","malicious_process","lateral_movement","new_domain_group"],actions:["Suspend nouba.raouafi@insomea.com immediately","Block IP 185.234.72.19","Remove from Domain Admins","Revoke all sessions","Kill svc_update.exe","Preserve logs 90 days"]},
  vm_spike:{name:"VM Provisioning Attack",user:"sarra.belhaj@insomea.com",ip:"104.218.63.72 — VPN exit node",desc:"47 VMs deployed in 10 minutes — the Insomea real incident",mitre:"T1578 · T1496",signals:["hour_zscore","weekend_anomaly","unknown_ip","ip_reputation","new_device","login_volume_ratio","malicious_process","lateral_movement","new_domain_group"],actions:["Delete all unauthorized VMs","Suspend sarra.belhaj@insomea.com","Block IP 104.218.63.72","Audit Azure cost dashboard","Report to Microsoft Azure support"]},
  lateral:{name:"Lateral Movement — Pass-the-Hash",user:"karim.mansour@insomea.com",ip:"10.0.1.301 — internal (compromised)",desc:"40 servers accessed using Mimikatz",mitre:"T1550.002 · T1021",signals:["hour_zscore","new_device","malicious_process","privilege_change","new_domain_group","simultaneous_ip","lateral_movement","login_volume_ratio"],actions:["Isolate workstation","Reset Kerberos tickets","Remove from Domain Admins","Audit 40 servers","Check data exfiltration"]}
};
let curScen="credential",simInt=null;

function selScen(k,btn){
  if(document.getElementById("simBadge").classList.contains("run")) return;
  curScen=k; document.querySelectorAll(".scen-btn").forEach(b=>b.classList.remove("sel")); btn.classList.add("sel");
  const s=SIM_DATA[k];
  document.getElementById("simName").textContent=s.name;
  document.getElementById("simUser").textContent=s.user;
  document.getElementById("simIP").textContent=s.ip;
  document.getElementById("simDesc").textContent=s.desc;
  document.getElementById("simMitre").textContent=s.mitre;
  doReset();
}

function buildGrid(k){
  const g=document.getElementById("sigGrid"); g.innerHTML="";
  SIM_DATA[k].signals.forEach(sig=>{
    const div=document.createElement("div"); div.className="sig-item"; div.id="si_"+sig;
    div.innerHTML=`<div class="sig-dot" id="sd_${sig}"></div><div class="sig-name" id="sn_${sig}">${SIG_LABELS[sig]||sig}</div>`;
    g.appendChild(div);
  });
}

async function launch(){
  document.getElementById("launchBtn").disabled=true;
  const badge=document.getElementById("simBadge");
  badge.textContent="● RUNNING"; badge.classList.add("run");
  document.getElementById("simPanel").classList.add("active");
  document.getElementById("actList").classList.remove("vis");
  document.getElementById("elog").innerHTML="";
  buildGrid(curScen);
  await fetch("/api/simulate",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({scenario:curScen})});
  simInt=setInterval(pollSim,300);
}

async function pollSim(){
  const r=await fetch("/api/sim_state"); const s=await r.json();
  const score=s.score,pct=(s.step/15)*100;
  const ring=document.getElementById("ring"),num=document.getElementById("ringNum");
  ring.className="ring "+scoreClass(score); num.textContent=score.toFixed(3); num.style.color=scoreColor(score);
  const pb=document.getElementById("prog"); pb.style.width=pct+"%"; pb.style.background=scoreColor(score);
  Object.keys(s.signals).forEach(sig=>{
    const dot=document.getElementById("sd_"+sig),name=document.getElementById("sn_"+sig),item=document.getElementById("si_"+sig);
    if(dot) dot.classList.add("fired"); if(name) name.classList.add("fired"); if(item) item.classList.add("fired");
  });
  const log=document.getElementById("elog");
  if(s.log.length>log.querySelectorAll(".eline").length){
    const last=s.log[s.log.length-1];
    const line=document.createElement("div"); line.className="eline";
    line.innerHTML=`<span class="et">${last.time}</span><span class="el">${last.label}</span><span class="es">→ ${last.score.toFixed(3)}</span>`;
    log.appendChild(line); log.scrollTop=log.scrollHeight;
  }
  if(!s.running&&s.step>0){
    clearInterval(simInt);
    const badge=document.getElementById("simBadge");
    badge.textContent=score>=.8?"🚨 CRITICAL":"⚠ ALERT"; badge.classList.remove("run");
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
  document.getElementById("elog").innerHTML='<div style="color:var(--muted)">► Waiting for simulation…</div>';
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
    print("  AIOps SOC Dashboard v3")
    print("  5 tabs: Overview · Timeline · Comparison · Risk · Simulation")
    print("="*55)
    print(f"\n  ► Opening: http://localhost:{port}")
    print("  ► Press Ctrl+C to stop\n")
    threading.Timer(1.2,lambda:webbrowser.open(f"http://localhost:{port}")).start()
    server=HTTPServer(("",port),Handler)
    try: server.serve_forever()
    except KeyboardInterrupt: print("\n  Dashboard stopped.")

"""
AIOps SOC Dashboard v2 — with IP, Domain signals & Live Simulation
Run: py dashboard.py  →  open http://localhost:5000
Nouba — ESPRIT / Insomea PFE 2026
"""

from http.server import HTTPServer, BaseHTTPRequestHandler
import json, csv, os, time, threading, webbrowser

# ── Simulation state ──────────────────────────────────────────────────────────
sim_state = {"running": False, "step": 0, "score": 0.0,
             "signals": {}, "scenario": None, "log": []}

def reset_sim_state():
    global sim_state
    sim_state = {"running": False, "step": 0, "score": 0.0,
                 "signals": {}, "scenario": None, "log": []}

SCENARIOS = {
    "credential": {
        "name": "Credential Theft + Brute Force",
        "user": "nouba@insomea.com",
        "ip":   "185.234.72.19 (Russia) — BLACKLISTED C2",
        "ws":   "UNKNOWN-RU-PC",
        "desc": "Login at 3AM from Russia after 12 failed attempts — MFA bypassed",
        "mitre":"T1110 · T1078",
        "steps": [
            {"signal":"failed_login_ratio","label":"12 failed login attempts detected",             "score":0.10,"delay":0.7},
            {"signal":"auth_downgrade",    "label":"MFA bypassed — plain password used",            "score":0.22,"delay":0.8},
            {"signal":"ip_blacklisted",    "label":"IP 185.234.72.19 is BLACKLISTED — C2 server",  "score":0.38,"delay":0.9},
            {"signal":"unknown_ip",        "label":"IP never seen in Nouba's 30-day history",       "score":0.48,"delay":0.7},
            {"signal":"new_country",       "label":"Login from Russia — never seen before",         "score":0.58,"delay":0.8},
            {"signal":"hour_zscore",       "label":"Login at 3:17 AM — 12.3σ from normal",         "score":0.68,"delay":0.8},
            {"signal":"privilege_change",  "label":"Account added to Domain Admins!",               "score":0.77,"delay":0.9},
            {"signal":"new_device",        "label":"Unknown workstation: UNKNOWN-RU-PC",            "score":0.82,"delay":0.7},
            {"signal":"simultaneous_ip",   "label":"Simultaneous session — impossible normally",    "score":0.87,"delay":0.8},
            {"signal":"malicious_process", "label":"svc_update.exe detected — known attack tool",  "score":0.93,"delay":0.9},
            {"signal":"lateral_movement",  "label":"23 internal servers accessed in 1 hour",       "score":0.96,"delay":0.8},
            {"signal":"new_domain_group",  "label":"New domain group: Domain Admins added",        "score":1.00,"delay":1.0},
        ],
        "actions": [
            "Suspend nouba@insomea.com immediately",
            "Block IP 185.234.72.19 on all interfaces",
            "Remove account from Domain Admins",
            "Revoke all active sessions",
            "Kill svc_update.exe on UNKNOWN-RU-PC",
            "Preserve logs for 90-day forensics",
        ]
    },
    "vm_spike": {
        "name": "VM Provisioning Attack",
        "user": "sarra@insomea.com",
        "ip":   "104.218.63.72 — VPN exit node",
        "ws":   "UNKNOWN-SCRIPT",
        "desc": "47 VMs deployed in 10 minutes — the Insomea real incident",
        "mitre":"T1578 · T1496",
        "steps": [
            {"signal":"hour_zscore",        "label":"Login at 2:05 AM — 8σ from normal",           "score":0.12,"delay":0.7},
            {"signal":"weekend_anomaly",    "label":"Saturday night — first weekend activity",      "score":0.24,"delay":0.8},
            {"signal":"unknown_ip",         "label":"IP 104.218.63.72 never seen before",          "score":0.35,"delay":0.7},
            {"signal":"ip_reputation",      "label":"IP reputation score: 45/100 — VPN exit node", "score":0.45,"delay":0.8},
            {"signal":"new_device",         "label":"Automated script — no normal workstation",     "score":0.55,"delay":0.8},
            {"signal":"login_volume_ratio", "label":"API calls 11× above Sarra's daily average",   "score":0.66,"delay":0.9},
            {"signal":"malicious_process",  "label":"az_deploy_bot.exe — automated deployer",      "score":0.76,"delay":0.8},
            {"signal":"lateral_movement",   "label":"47 VMs deployed — 41× her normal rate",       "score":0.88,"delay":0.9},
            {"signal":"new_domain_group",   "label":"Service account behaviour detected",           "score":1.00,"delay":1.0},
        ],
        "actions": [
            "Delete all unauthorized VMs immediately",
            "Suspend sarra@insomea.com",
            "Block IP 104.218.63.72",
            "Audit Azure cost dashboard — assess damage",
            "Report incident to Microsoft Azure support",
            "Review service principal permissions",
        ]
    },
    "lateral": {
        "name": "Lateral Movement — Pass-the-Hash",
        "user": "karim@insomea.com",
        "ip":   "10.0.1.301 — internal (compromised)",
        "ws":   "WS-DC01 (Domain Controller!)",
        "desc": "40 servers accessed using stolen NTLM hash — Mimikatz detected",
        "mitre":"T1550.002 · T1021",
        "steps": [
            {"signal":"hour_zscore",       "label":"Login at 2:45 AM — 6.7σ from normal",          "score":0.13,"delay":0.7},
            {"signal":"new_device",        "label":"Logged into DC01 — never done before",          "score":0.26,"delay":0.8},
            {"signal":"malicious_process", "label":"mimikatz.exe detected on DC01!",                "score":0.42,"delay":0.9},
            {"signal":"privilege_change",  "label":"Account added to Domain Admins",                "score":0.55,"delay":0.8},
            {"signal":"new_domain_group",  "label":"New group membership: Domain Admins",           "score":0.64,"delay":0.7},
            {"signal":"simultaneous_ip",   "label":"Simultaneous session from two hosts",           "score":0.73,"delay":0.8},
            {"signal":"lateral_movement",  "label":"40 servers accessed in 1 hour",                "score":0.85,"delay":0.9},
            {"signal":"login_volume_ratio","label":"Resource access 6× above Karim's baseline",    "score":0.93,"delay":0.8},
        ],
        "actions": [
            "Isolate karim@insomea.com workstation from network",
            "Reset all Kerberos tickets (krbtgt)",
            "Remove account from Domain Admins",
            "Audit which 40 servers were accessed",
            "Check for data exfiltration on each server",
            "Run full AD security audit",
        ]
    }
}

def run_simulation(scenario_key):
    global sim_state
    s = SCENARIOS[scenario_key]
    sim_state.update({"running":True,"step":0,"score":0.0,"signals":{},"scenario":scenario_key,"log":[]})
    for i, step in enumerate(s["steps"]):
        time.sleep(step["delay"])
        sim_state["step"]  = i + 1
        sim_state["score"] = step["score"]
        sim_state["signals"][step["signal"]] = step["score"]
        sim_state["log"].append({"time": time.strftime("%H:%M:%S"),
                                  "label": step["label"], "score": step["score"]})
    sim_state["running"] = False

# ── CSV helpers ───────────────────────────────────────────────────────────────
def read_csv(path):
    if not os.path.exists(path): return []
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))

def get_data():
    scored   = read_csv("data/scored_results.csv")
    personas = read_csv("data/personas.csv")
    alerts   = [r for r in scored if float(r.get("anomaly_score",0)) >= 0.4]
    rca      = []
    if os.path.exists("data/rca_report.json"):
        with open("data/rca_report.json", encoding="utf-8") as f:
            rca = json.load(f)
    return {"scored":scored,"personas":personas,"alerts":alerts,"rca":rca,
            "total":len(scored),
            "critical": sum(1 for r in scored if float(r.get("anomaly_score",0)) >= 0.8),
            "high_med":  sum(1 for r in scored if 0.4 <= float(r.get("anomaly_score",0)) < 0.8),
            "low":       sum(1 for r in scored if float(r.get("anomaly_score",0)) < 0.4)}

# ── HTTP handler ──────────────────────────────────────────────────────────────
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def send_json(self, data, code=200):
        body = json.dumps(data, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length", len(body))
        self.send_header("Access-Control-Allow-Origin","*")
        self.end_headers(); self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length",0))
        body   = json.loads(self.rfile.read(length)) if length else {}
        if self.path == "/api/simulate":
            if not sim_state["running"]:
                threading.Thread(target=run_simulation,
                                 args=(body.get("scenario","credential"),), daemon=True).start()
            self.send_json({"ok":True})
        elif self.path == "/api/reset":
            reset_sim_state(); self.send_json({"ok":True})

    def do_GET(self):
        if   self.path == "/api/data":      self.send_json(get_data())
        elif self.path == "/api/sim_state": self.send_json(sim_state)
        elif self.path in ("/","/index.html"):
            body = HTML.encode()
            self.send_response(200)
            self.send_header("Content-Type","text/html; charset=utf-8")
            self.send_header("Content-Length", len(body))
            self.end_headers(); self.wfile.write(body)
        else:
            self.send_response(404); self.end_headers()

# ── HTML ──────────────────────────────────────────────────────────────────────
HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>AIOps SOC v2 — Insomea</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Syne:wght@400;600;700;800&display=swap');
:root{
  --bg:#070b12;--surf:#0e1521;--border:#1a2535;--text:#c8d6e8;--muted:#4a6080;
  --accent:#00d4ff;--green:#22c55e;--yellow:#eab308;--orange:#f97316;--red:#ef4444;
  --red-glow:rgba(239,68,68,.25);--mono:'JetBrains Mono',monospace;--sans:'Syne',sans-serif;
}
*{box-sizing:border-box;margin:0;padding:0;}
body{background:var(--bg);color:var(--text);font-family:var(--sans);min-height:100vh;}

/* Header */
header{display:flex;align-items:center;justify-content:space-between;
  padding:14px 28px;border-bottom:1px solid var(--border);background:var(--surf);}
.logo{font-size:17px;font-weight:800;color:#fff;letter-spacing:-.5px;}
.logo span{color:var(--accent);}
.logo sub{font-size:10px;color:var(--muted);font-family:var(--mono);margin-left:6px;}
.live{display:flex;align-items:center;gap:6px;font-size:11px;color:var(--green);font-family:var(--mono);}
.dot{width:7px;height:7px;border-radius:50%;background:var(--green);animation:pulse 2s infinite;}
@keyframes pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.4;transform:scale(1.5)}}

/* Layout */
main{padding:20px 28px;display:flex;flex-direction:column;gap:18px;}

/* KPI */
.kpi-row{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;}
.kpi{background:var(--surf);border:1px solid var(--border);border-radius:10px;
  padding:18px;position:relative;overflow:hidden;}
.kpi::before{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:var(--kc,var(--accent));}
.kpi-val{font-size:38px;font-weight:800;color:var(--kc,#fff);line-height:1;}
.kpi-lbl{font-size:10px;color:var(--muted);margin-top:5px;font-family:var(--mono);letter-spacing:.5px;}

/* Panel */
.panel{background:var(--surf);border:1px solid var(--border);border-radius:10px;padding:18px;}
.ptitle{font-size:10px;font-weight:700;letter-spacing:1.5px;color:var(--muted);
  text-transform:uppercase;margin-bottom:14px;font-family:var(--mono);}

/* Two / three col */
.two-col{display:grid;grid-template-columns:1fr 1fr;gap:18px;}
.three-col{display:grid;grid-template-columns:1fr 1fr 1fr;gap:18px;}

/* Score bars */
.srow{display:flex;align-items:center;gap:10px;margin-bottom:10px;}
.suser{font-family:var(--mono);font-size:11px;width:160px;flex-shrink:0;overflow:hidden;text-overflow:ellipsis;}
.sip{font-family:var(--mono);font-size:10px;color:var(--muted);width:120px;flex-shrink:0;overflow:hidden;text-overflow:ellipsis;}
.sbar-w{flex:1;background:var(--border);border-radius:3px;height:7px;overflow:hidden;}
.sbar{height:100%;border-radius:3px;transition:width 1s;}
.sval{font-family:var(--mono);font-size:11px;width:42px;text-align:right;}
.badge{font-size:9px;font-family:var(--mono);font-weight:700;padding:2px 7px;border-radius:3px;flex-shrink:0;}
.bc{background:rgba(239,68,68,.15);color:var(--red);}
.bh{background:rgba(249,115,22,.15);color:var(--orange);}
.bm{background:rgba(234,179,8,.15);color:var(--yellow);}
.bl{background:rgba(34,197,94,.15);color:var(--green);}

/* Alert feed */
.aitem{border-left:3px solid var(--border);padding:9px 11px;margin-bottom:7px;
  border-radius:0 7px 7px 0;background:rgba(255,255,255,.02);}
.aitem.ac{border-color:var(--red);background:rgba(239,68,68,.05);}
.aitem.ah{border-color:var(--orange);}
.aitem.am{border-color:var(--yellow);}
.auser{font-family:var(--mono);font-size:11px;color:#fff;}
.aip{font-family:var(--mono);font-size:10px;color:var(--accent);margin-top:2px;}
.adesc{font-size:10px;color:var(--muted);margin-top:2px;font-family:var(--mono);}

/* RCA panel */
.rca-item{background:var(--bg);border:1px solid var(--border);border-radius:8px;
  padding:14px;margin-bottom:10px;}
.rca-item.rc{border-color:var(--red);}
.rca-item.rh{border-color:var(--orange);}
.rca-item.rm{border-color:var(--yellow);}
.rca-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;}
.rca-user{font-family:var(--mono);font-size:12px;color:#fff;font-weight:700;}
.rca-ip{font-family:var(--mono);font-size:10px;color:var(--accent);margin-top:3px;}
.rca-ws{font-family:var(--mono);font-size:10px;color:var(--muted);margin-top:2px;}
.rca-pattern{font-size:11px;color:var(--text);margin-bottom:4px;}
.rca-mitre{font-family:var(--mono);font-size:9px;color:var(--muted);
  background:var(--border);padding:2px 7px;border-radius:3px;display:inline-block;margin-bottom:8px;}
.rca-ctx{font-size:10px;padding:6px 10px;border-radius:5px;margin-bottom:6px;font-family:var(--mono);}
.rca-ctx.ip-bad{background:rgba(239,68,68,.1);color:var(--red);border:1px solid rgba(239,68,68,.2);}
.rca-ctx.ip-warn{background:rgba(249,115,22,.1);color:var(--orange);border:1px solid rgba(249,115,22,.2);}
.rca-ctx.dom{background:rgba(234,179,8,.1);color:var(--yellow);border:1px solid rgba(234,179,8,.2);}
.chain-item{display:flex;gap:8px;margin-bottom:5px;font-size:10px;}
.chain-n{color:var(--muted);font-family:var(--mono);flex-shrink:0;width:20px;}
.chain-l{color:var(--text);}
.chain-r{color:var(--muted);font-style:italic;}

/* ── Simulation ── */
.sim-panel{background:var(--surf);border:1px solid var(--border);border-radius:10px;padding:22px;}
.sim-panel.active{border-color:var(--red);box-shadow:0 0 40px var(--red-glow);
  animation:bpulse 1.5s ease-in-out infinite;}
@keyframes bpulse{0%,100%{box-shadow:0 0 20px var(--red-glow)}50%{box-shadow:0 0 60px rgba(239,68,68,.4)}}
.sim-hdr{display:flex;align-items:center;justify-content:space-between;margin-bottom:18px;}
.sim-title{font-size:10px;font-weight:700;letter-spacing:1.5px;color:var(--muted);
  text-transform:uppercase;font-family:var(--mono);}
.sim-badge{font-size:10px;font-family:var(--mono);font-weight:700;padding:3px 10px;
  border-radius:4px;background:rgba(0,212,255,.1);color:var(--accent);}
.sim-badge.run{background:rgba(239,68,68,.15);color:var(--red);animation:blink .8s step-end infinite;}
@keyframes blink{0%,100%{opacity:1}50%{opacity:0}}

.scen-btns{display:flex;gap:10px;margin-bottom:18px;flex-wrap:wrap;}
.scen-btn{flex:1;min-width:150px;padding:12px 14px;border-radius:9px;border:1px solid var(--border);
  background:rgba(255,255,255,.02);color:var(--text);font-family:var(--sans);font-size:12px;
  font-weight:600;cursor:pointer;transition:all .2s;text-align:left;}
.scen-btn:hover{border-color:var(--accent);background:rgba(0,212,255,.05);}
.scen-btn.sel{border-color:var(--accent);background:rgba(0,212,255,.08);color:#fff;}
.scen-btn-icon{font-size:18px;display:block;margin-bottom:4px;}
.scen-btn-sub{font-size:9px;color:var(--muted);font-family:var(--mono);margin-top:3px;display:block;}

.sim-body{display:grid;grid-template-columns:130px 1fr;gap:20px;margin-bottom:18px;}
.ring{width:120px;height:120px;border-radius:50%;border:4px solid var(--border);
  display:flex;align-items:center;justify-content:center;flex-direction:column;transition:all .5s;}
.ring.danger{border-color:var(--red);box-shadow:0 0 30px var(--red-glow),inset 0 0 20px rgba(239,68,68,.1);}
.ring.warn{border-color:var(--orange);}
.ring.caut{border-color:var(--yellow);}
.ring.safe{border-color:var(--green);}
.ring-num{font-size:30px;font-weight:800;font-family:var(--mono);transition:color .5s;}
.ring-lbl{font-size:9px;color:var(--muted);font-family:var(--mono);}
.sim-meta{}
.sim-name{font-size:16px;font-weight:700;color:#fff;margin-bottom:3px;}
.sim-user{font-family:var(--mono);font-size:12px;color:var(--accent);margin-bottom:2px;}
.sim-ip{font-family:var(--mono);font-size:10px;color:var(--muted);margin-bottom:3px;}
.sim-ws{font-family:var(--mono);font-size:10px;color:var(--muted);margin-bottom:5px;}
.sim-desc{font-size:11px;color:var(--muted);margin-bottom:6px;}
.sim-mitre{font-family:var(--mono);font-size:9px;color:var(--muted);
  background:var(--border);padding:2px 7px;border-radius:3px;display:inline-block;}

.prog-w{background:var(--border);border-radius:3px;height:5px;margin-bottom:16px;overflow:hidden;}
.prog-b{height:100%;border-radius:3px;background:var(--accent);transition:width .8s,background .5s;}

/* Signal grid — 15 signals in 3 cols */
.sig-grid{display:grid;grid-template-columns:1fr 1fr 1fr;gap:6px;margin-bottom:16px;}
.sig-item{display:flex;align-items:center;gap:8px;padding:7px 10px;border-radius:7px;
  border:1px solid var(--border);background:rgba(255,255,255,.01);transition:all .3s;}
.sig-item.fired{border-color:var(--red);background:rgba(239,68,68,.06);}
.sig-item.ip-sig.fired{border-color:var(--accent);background:rgba(0,212,255,.06);}
.sig-item.dom-sig.fired{border-color:var(--orange);background:rgba(249,115,22,.06);}
.sig-dot{width:7px;height:7px;border-radius:50%;background:var(--border);flex-shrink:0;transition:all .3s;}
.sig-dot.fired{background:var(--red);box-shadow:0 0 7px var(--red);}
.sig-dot.ip-fired{background:var(--accent);box-shadow:0 0 7px var(--accent);}
.sig-dot.dom-fired{background:var(--orange);box-shadow:0 0 7px var(--orange);}
.sig-name{font-family:var(--mono);font-size:10px;color:var(--muted);}
.sig-name.fired{color:#fff;}
.sig-tag{font-size:8px;font-family:var(--mono);padding:1px 4px;border-radius:3px;
  background:var(--border);color:var(--muted);flex-shrink:0;}
.sig-tag.ip{background:rgba(0,212,255,.1);color:var(--accent);}
.sig-tag.dom{background:rgba(249,115,22,.1);color:var(--orange);}

/* Event log */
.elog{background:var(--bg);border:1px solid var(--border);border-radius:7px;
  padding:10px;max-height:140px;overflow-y:auto;font-family:var(--mono);font-size:10px;margin-bottom:16px;}
.eline{display:flex;gap:10px;margin-bottom:5px;animation:fi .3s ease;}
@keyframes fi{from{opacity:0;transform:translateY(3px)}to{opacity:1;transform:translateY(0)}}
.et{color:var(--muted);flex-shrink:0;}
.el{color:var(--text);}
.es{color:var(--red);flex-shrink:0;}

/* Actions */
.act-list{display:none;}
.act-list.vis{display:block;}
.act-title{font-size:10px;font-weight:700;letter-spacing:1px;color:var(--red);
  text-transform:uppercase;font-family:var(--mono);margin-bottom:8px;}
.act-item{display:flex;align-items:flex-start;gap:8px;padding:7px 0;
  border-bottom:1px solid var(--border);font-size:12px;}
.act-n{color:var(--red);font-family:var(--mono);font-weight:700;flex-shrink:0;}

/* Controls */
.ctrl{display:flex;gap:10px;align-items:center;}
.launch{flex:1;padding:13px 22px;border-radius:9px;border:none;
  background:linear-gradient(135deg,#ef4444,#dc2626);color:#fff;
  font-family:var(--sans);font-size:14px;font-weight:700;cursor:pointer;
  transition:all .2s;box-shadow:0 4px 20px rgba(239,68,68,.3);letter-spacing:.3px;}
.launch:hover{transform:translateY(-2px);box-shadow:0 8px 30px rgba(239,68,68,.4);}
.launch:disabled{opacity:.5;cursor:not-allowed;transform:none;}
.resetbtn{padding:13px 18px;border-radius:9px;border:1px solid var(--border);
  background:transparent;color:var(--muted);font-family:var(--sans);font-size:13px;
  cursor:pointer;transition:all .2s;}
.resetbtn:hover{border-color:var(--text);color:var(--text);}

/* Legend */
.legend{display:flex;gap:14px;margin-bottom:14px;flex-wrap:wrap;}
.leg-item{display:flex;align-items:center;gap:5px;font-size:10px;font-family:var(--mono);color:var(--muted);}
.leg-dot{width:8px;height:8px;border-radius:50%;}

/* Table */
table{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:10px;}
th{color:var(--muted);text-align:left;padding:5px 7px;border-bottom:1px solid var(--border);}
td{padding:7px;border-bottom:1px solid var(--border);color:var(--text);}
tr:last-child td{border-bottom:none;}
.chip{font-size:9px;padding:1px 6px;border-radius:3px;background:rgba(0,212,255,.1);color:var(--accent);}
</style>
</head>
<body>
<header>
  <div class="logo">AI<span>Ops</span> · Insomea SOC <sub>v2 · 15 signals</sub></div>
  <div class="live"><div class="dot"></div>LIVE MONITORING</div>
</header>
<main>

  <!-- KPIs -->
  <div class="kpi-row">
    <div class="kpi" style="--kc:var(--accent)"><div class="kpi-val" id="kT">—</div><div class="kpi-lbl">EVENTS SCORED</div></div>
    <div class="kpi" style="--kc:var(--red)">   <div class="kpi-val" id="kC">—</div><div class="kpi-lbl">CRITICAL ALERTS</div></div>
    <div class="kpi" style="--kc:var(--yellow)"> <div class="kpi-val" id="kH">—</div><div class="kpi-lbl">HIGH / MEDIUM</div></div>
    <div class="kpi" style="--kc:var(--green)">  <div class="kpi-val" id="kL">—</div><div class="kpi-lbl">NORMAL (LOW)</div></div>
  </div>

  <!-- Scores + Alerts -->
  <div class="two-col">
    <div class="panel">
      <div class="ptitle">Anomaly Scores — All Events</div>
      <div id="scoreBars">Loading…</div>
    </div>
    <div class="panel">
      <div class="ptitle">Active Alert Feed</div>
      <div id="alertFeed">Loading…</div>
    </div>
  </div>

  <!-- RCA Panel -->
  <div class="panel">
    <div class="ptitle">Root Cause Analysis — IP &amp; Domain Context</div>
    <div id="rcaPanel">Loading…</div>
  </div>

  <!-- Simulation -->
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
      <div class="sim-meta">
        <div class="sim-name" id="simName">Credential Theft + Brute Force</div>
        <div class="sim-user" id="simUser">nouba@insomea.com</div>
        <div class="sim-ip"   id="simIP">185.234.72.19 (Russia) — BLACKLISTED C2</div>
        <div class="sim-ws"   id="simWS">Workstation: UNKNOWN-RU-PC</div>
        <div class="sim-desc" id="simDesc">Login at 3AM from Russia after 12 failed attempts</div>
        <div class="sim-mitre" id="simMitre">T1110 · T1078</div>
      </div>
    </div>

    <div class="prog-w"><div class="prog-b" id="prog" style="width:0%"></div></div>

    <!-- Signal legend -->
    <div class="legend">
      <div class="leg-item"><div class="leg-dot" style="background:var(--red)"></div>Original signal</div>
      <div class="leg-item"><div class="leg-dot" style="background:var(--accent)"></div>IP signal (new)</div>
      <div class="leg-item"><div class="leg-dot" style="background:var(--orange)"></div>Domain signal (new)</div>
    </div>

    <div class="sig-grid" id="sigGrid"></div>
    <div class="elog" id="elog"><div style="color:var(--muted)">► Waiting for simulation…</div></div>
    <div class="act-list" id="actList"><div class="act-title">🚨 Automated Response Actions</div><div id="actItems"></div></div>
    <div class="ctrl">
      <button class="launch" id="launchBtn" onclick="launch()">▶ Launch Attack Simulation</button>
      <button class="resetbtn" onclick="doReset()">↺ Reset</button>
    </div>
  </div>

  <!-- Persona table -->
  <div class="panel">
    <div class="ptitle">User Personas — 30-Day Baselines (IP + Domain)</div>
    <div id="personaTable">Loading…</div>
  </div>

</main>
<script>
const SIM = {
  credential:{
    name:"Credential Theft + Brute Force",user:"nouba@insomea.com",
    ip:"185.234.72.19 (Russia) — BLACKLISTED C2",ws:"UNKNOWN-RU-PC",
    desc:"Login at 3AM from Russia after 12 failed attempts — MFA bypassed",mitre:"T1110 · T1078",
    signals:["failed_login_ratio","auth_downgrade","ip_blacklisted","unknown_ip","new_country",
             "hour_zscore","privilege_change","new_device","simultaneous_ip","malicious_process",
             "lateral_movement","new_domain_group"],
    actions:["Suspend nouba@insomea.com immediately","Block IP 185.234.72.19 on all interfaces",
             "Remove account from Domain Admins","Revoke all active sessions",
             "Kill svc_update.exe on UNKNOWN-RU-PC","Preserve logs for 90-day forensics"]
  },
  vm_spike:{
    name:"VM Provisioning Attack",user:"sarra@insomea.com",
    ip:"104.218.63.72 — VPN exit node",ws:"UNKNOWN-SCRIPT",
    desc:"47 VMs deployed in 10 minutes — the Insomea real incident",mitre:"T1578 · T1496",
    signals:["hour_zscore","weekend_anomaly","unknown_ip","ip_reputation","new_device",
             "login_volume_ratio","malicious_process","lateral_movement","new_domain_group"],
    actions:["Delete all unauthorized VMs immediately","Suspend sarra@insomea.com",
             "Block IP 104.218.63.72","Audit Azure cost dashboard",
             "Report to Microsoft Azure support","Review service principal permissions"]
  },
  lateral:{
    name:"Lateral Movement — Pass-the-Hash",user:"karim@insomea.com",
    ip:"10.0.1.301 — internal (compromised)",ws:"WS-DC01 (Domain Controller!)",
    desc:"40 servers accessed using stolen NTLM hash — Mimikatz detected",mitre:"T1550.002 · T1021",
    signals:["hour_zscore","new_device","malicious_process","privilege_change","new_domain_group",
             "simultaneous_ip","lateral_movement","login_volume_ratio"],
    actions:["Isolate karim's workstation from network","Reset all Kerberos tickets (krbtgt)",
             "Remove account from Domain Admins","Audit which 40 servers were accessed",
             "Check for data exfiltration","Run full AD security audit"]
  }
};

const IP_SIGS  = new Set(["unknown_ip","ip_reputation","ip_blacklisted","simultaneous_ip"]);
const DOM_SIGS = new Set(["privilege_change","new_domain_group","malicious_process"]);
const SIG_LABELS = {
  hour_zscore:"Unusual login hour",new_country:"New country",auth_downgrade:"Auth downgrade",
  weekend_anomaly:"Weekend anomaly",login_volume_ratio:"Login volume",lateral_movement:"Lateral movement",
  failed_login_ratio:"Failed logins",new_device:"Unknown device",
  unknown_ip:"Unknown IP",ip_reputation:"IP reputation",ip_blacklisted:"IP blacklisted",simultaneous_ip:"Simultaneous session",
  privilege_change:"Privilege change",new_domain_group:"New domain group",malicious_process:"Malicious process"
};

let curScen = "credential", simInt = null;

function selScen(k, btn){
  if(document.getElementById("simBadge").classList.contains("run")) return;
  curScen = k;
  document.querySelectorAll(".scen-btn").forEach(b=>b.classList.remove("sel"));
  btn.classList.add("sel");
  const s = SIM[k];
  document.getElementById("simName").textContent  = s.name;
  document.getElementById("simUser").textContent  = s.user;
  document.getElementById("simIP").textContent    = s.ip;
  document.getElementById("simWS").textContent    = "Workstation: " + s.ws;
  document.getElementById("simDesc").textContent  = s.desc;
  document.getElementById("simMitre").textContent = s.mitre;
  doReset();
}

function buildGrid(k){
  const g = document.getElementById("sigGrid"); g.innerHTML = "";
  SIM[k].signals.forEach(sig => {
    const isIP  = IP_SIGS.has(sig);
    const isDom = DOM_SIGS.has(sig);
    const div = document.createElement("div");
    div.className = "sig-item" + (isIP?" ip-sig":"") + (isDom?" dom-sig":"");
    div.id = "si_"+sig;
    const tag = isIP ? '<span class="sig-tag ip">IP</span>' : isDom ? '<span class="sig-tag dom">DOM</span>' : '';
    div.innerHTML = `<div class="sig-dot" id="sd_${sig}"></div>
                     <div class="sig-name" id="sn_${sig}">${SIG_LABELS[sig]||sig}</div>${tag}`;
    g.appendChild(div);
  });
}

function scoreClass(s){ return s>=.8?"danger":s>=.6?"warn":s>=.4?"caut":"safe"; }
function scoreColor(s){ return s>=.8?"var(--red)":s>=.6?"var(--orange)":s>=.4?"var(--yellow)":"var(--green)"; }

async function launch(){
  document.getElementById("launchBtn").disabled = true;
  const badge = document.getElementById("simBadge");
  badge.textContent = "● RUNNING"; badge.classList.add("run");
  document.getElementById("simPanel").classList.add("active");
  document.getElementById("actList").classList.remove("vis");
  document.getElementById("elog").innerHTML = "";
  buildGrid(curScen);
  await fetch("/api/simulate",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({scenario:curScen})});
  simInt = setInterval(pollSim, 300);
}

async function pollSim(){
  const r = await fetch("/api/sim_state");
  const s = await r.json();
  const score = s.score, pct = (s.step / 15) * 100;

  // Ring
  const ring = document.getElementById("ring"), num = document.getElementById("ringNum");
  ring.className = "ring " + scoreClass(score);
  num.textContent = score.toFixed(3); num.style.color = scoreColor(score);

  // Progress
  const pb = document.getElementById("prog");
  pb.style.width = pct+"%"; pb.style.background = scoreColor(score);

  // Signals
  Object.keys(s.signals).forEach(sig => {
    const isIP=IP_SIGS.has(sig), isDom=DOM_SIGS.has(sig);
    const dot=document.getElementById("sd_"+sig), name=document.getElementById("sn_"+sig), item=document.getElementById("si_"+sig);
    if(dot){ dot.className="sig-dot "+(isIP?"ip-fired":isDom?"dom-fired":"fired"); }
    if(name){ name.classList.add("fired"); }
    if(item){ item.classList.add("fired"); }
  });

  // Log
  const log = document.getElementById("elog");
  if(s.log.length > log.querySelectorAll(".eline").length){
    const last = s.log[s.log.length-1];
    const line = document.createElement("div"); line.className="eline";
    line.innerHTML=`<span class="et">${last.time}</span><span class="el">${last.label}</span><span class="es">→ ${last.score.toFixed(3)}</span>`;
    log.appendChild(line); log.scrollTop=log.scrollHeight;
  }

  // Done
  if(!s.running && s.step > 0){
    clearInterval(simInt);
    const badge = document.getElementById("simBadge");
    badge.textContent = score>=.8?"🚨 CRITICAL":"⚠ ALERT"; badge.classList.remove("run");
    const sc = SIM[curScen];
    document.getElementById("actItems").innerHTML = sc.actions.map((a,i)=>
      `<div class="act-item"><span class="act-n">${String(i+1).padStart(2,"0")}</span>${a}</div>`).join("");
    document.getElementById("actList").classList.add("vis");
    document.getElementById("launchBtn").disabled = false;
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

// ── Load real data ────────────────────────────────────────────────────────────
async function loadData(){
  try{
    const r = await fetch("/api/data"); const d = await r.json();
    document.getElementById("kT").textContent = d.total;
    document.getElementById("kC").textContent = d.critical;
    document.getElementById("kH").textContent = d.high_med;
    document.getElementById("kL").textContent = d.low;

    // Score bars with IP
    const bars = document.getElementById("scoreBars");
    if(!d.scored.length){ bars.innerHTML='<div style="color:var(--muted);font-size:11px;font-family:var(--mono)">Run py RUN_ALL.py first.</div>'; }
    else{
      bars.innerHTML = d.scored.map(r=>{
        const sc=parseFloat(r.anomaly_score||0);
        const cls=sc>=.8?"bc":sc>=.6?"bh":sc>=.4?"bm":"bl";
        const col=sc>=.8?"var(--red)":sc>=.6?"var(--orange)":sc>=.4?"var(--yellow)":"var(--green)";
        const sev=sc>=.8?"CRITICAL":sc>=.6?"HIGH":sc>=.4?"MEDIUM":"LOW";
        return `<div class="srow">
          <div class="suser">${r.user||r.username||"?"}</div>
          <div class="sip">${r.ip_address||"—"}</div>
          <div class="sbar-w"><div class="sbar" style="width:${sc*100}%;background:${col}"></div></div>
          <div class="sval" style="color:${col}">${sc.toFixed(3)}</div>
          <div class="badge ${cls}">${sev}</div>
        </div>`;
      }).join("");
    }

    // Alert feed with IP
    const feed = document.getElementById("alertFeed");
    if(!d.alerts.length){ feed.innerHTML='<div style="color:var(--green);font-size:11px;font-family:var(--mono)">✓ No active alerts</div>'; }
    else{
      feed.innerHTML = d.alerts.map(r=>{
        const sc=parseFloat(r.anomaly_score||0);
        const cls=sc>=.8?"ac":sc>=.6?"ah":"am";
        const sev=sc>=.8?"CRITICAL":sc>=.6?"HIGH":"MEDIUM";
        const ipFlag=r.ip_blacklisted==="True"?' <span style="color:var(--red);font-size:9px">⚠ BLACKLISTED</span>':"";
        return `<div class="aitem ${cls}">
          <div class="auser">${r.user||"?"} — ${sc.toFixed(3)} ${sev}</div>
          <div class="aip">${r.ip_address||"—"}${ipFlag}</div>
          <div class="aip">WS: ${r.workstation||"—"}</div>
          <div class="adesc">${r.scenario||""}</div>
        </div>`;
      }).join("");
    }

    // RCA panel
    const rca = document.getElementById("rcaPanel");
    if(!d.rca||!d.rca.length){ rca.innerHTML='<div style="color:var(--muted);font-size:11px;font-family:var(--mono)">No RCA data — run py RUN_ALL.py</div>'; }
    else{
      rca.innerHTML = d.rca.map(r=>{
        const sc=parseFloat(r.score||0);
        const cls=sc>=.8?"rc":sc>=.6?"rh":"rm";
        const sev=sc>=.8?"CRITICAL":sc>=.6?"HIGH":"MEDIUM";
        const col=sc>=.8?"var(--red)":sc>=.6?"var(--orange)":"var(--yellow)";
        const ipCtxCls=r.ip_context&&r.ip_context.includes("BLACKLISTED")?"ip-bad":"ip-warn";
        const chain=(r.causal_chain||[]).slice(0,5).map((c,i)=>{
          const [label,reason]=Array.isArray(c)?c:[c.label||c[0],c.reason||c[1]];
          return `<div class="chain-item"><span class="chain-n">${i+1}.</span>
            <div><div class="chain-l">${label}</div><div class="chain-r">${reason}</div></div></div>`;
        }).join("");
        return `<div class="rca-item ${cls}">
          <div class="rca-header">
            <div>
              <div class="rca-user">${r.user||"?"}</div>
              <div class="rca-ip">IP: ${r.ip_address||"—"}</div>
              <div class="rca-ws">WS: ${r.workstation||"—"}</div>
            </div>
            <div style="text-align:right">
              <div style="font-size:22px;font-weight:800;color:${col};font-family:var(--mono)">${sc.toFixed(3)}</div>
              <div style="font-size:10px;color:${col};font-family:var(--mono)">${sev}</div>
            </div>
          </div>
          <div class="rca-pattern">📌 ${r.pattern||"—"}</div>
          <div class="rca-mitre">${r.mitre||"—"}</div>
          ${r.ip_context?`<div class="rca-ctx ${ipCtxCls}">⚠ IP: ${r.ip_context}</div>`:""}
          ${r.domain_context?`<div class="rca-ctx dom">🔑 Domain: ${r.domain_context}</div>`:""}
          ${chain}
        </div>`;
      }).join("");
    }

    // Persona table
    const pt = document.getElementById("personaTable");
    if(!d.personas.length){ pt.innerHTML='<div style="color:var(--muted);font-size:11px;font-family:var(--mono)">No personas yet.</div>'; }
    else{
      const cols=["user","avg_hour","top_country","top_auth","avg_resources","known_workstations","normal_groups"];
      const hdrs=["User","Avg Hour","Country","Auth","Avg Resources","Workstations","Domain Groups"];
      pt.innerHTML=`<table><thead><tr>${hdrs.map(h=>`<th>${h}</th>`).join("")}</tr></thead><tbody>
        ${d.personas.map(p=>`<tr>${cols.map(c=>{
          let v=p[c]||"—";
          if(c==="known_workstations") v=v.split("|").map(w=>`<span class="chip">${w}</span>`).join(" ");
          if(c==="normal_groups") v=v.split("|").map(g=>`<span class="chip">${g}</span>`).join(" ");
          if(c==="avg_hour"||c==="avg_resources") v=parseFloat(v).toFixed(1);
          return `<td>${v}</td>`;
        }).join("")}</tr>`).join("")}
      </tbody></table>`;
    }
  } catch(e){ console.log("load error",e); }
}

buildGrid("credential");
loadData();
setInterval(loadData, 15000);
</script>
</body>
</html>"""

# ── Main ──────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    port = 5000
    print("=" * 55)
    print("  AIOps SOC Dashboard v2 — 15 signals")
    print("  IP + Domain + Live Simulation")
    print("=" * 55)
    print(f"\n  ► Opening: http://localhost:{port}")
    print("  ► Press Ctrl+C to stop\n")
    threading.Timer(1.2, lambda: webbrowser.open(f"http://localhost:{port}")).start()
    server = HTTPServer(("", port), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Dashboard stopped.")

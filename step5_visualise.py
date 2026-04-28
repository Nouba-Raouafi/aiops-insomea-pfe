"""
Step 5 — Visualizations (UPGRADED v2)
4 charts including IP reputation and domain signals
Nouba — ESPRIT / Insomea PFE 2026
"""

import sys, pandas as pd
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np
import os
from pathlib import Path
sys.stdout.reconfigure(encoding='utf-8')

BASE_DIR   = Path(__file__).parent
DATA_DIR   = BASE_DIR / "data"
CHARTS_DIR = BASE_DIR / "charts"
CHARTS_DIR.mkdir(exist_ok=True)
plt.style.use("dark_background")

COLORS = {"CRITICAL":"#ef4444","HIGH":"#f97316","MEDIUM":"#eab308","LOW":"#22c55e"}

if __name__ == "__main__":
    results  = pd.read_csv(DATA_DIR / "scored_results.csv")
    features = pd.read_csv(DATA_DIR / "features.csv")

    # Chart 1 — Anomaly Scores
    fig, ax = plt.subplots(figsize=(12, 5))
    colors  = [COLORS.get(s,"#6b7280") for s in results["severity"]]
    bars    = ax.bar(results["scenario"], results["anomaly_score"], color=colors, width=0.6, zorder=3)
    for bar, score, sev in zip(bars, results["anomaly_score"], results["severity"]):
        ax.text(bar.get_x()+bar.get_width()/2, bar.get_height()+0.02,
                f"{score:.3f}\n{sev}", ha="center", va="bottom", fontsize=9,
                color=COLORS.get(sev,"white"), fontweight="bold")
    ax.axhline(0.8, color="#ef4444", linestyle="--", alpha=0.7, label="CRITICAL (0.8)")
    ax.axhline(0.6, color="#f97316", linestyle="--", alpha=0.7, label="HIGH (0.6)")
    ax.axhline(0.4, color="#eab308", linestyle="--", alpha=0.7, label="MEDIUM (0.4)")
    ax.set_ylim(0, 1.25); ax.set_ylabel("Anomaly Score", fontsize=11)
    ax.set_title("AIOps Platform v2 — Anomaly Scores (15 signals)", fontsize=13, fontweight="bold")
    ax.legend(loc="upper right", fontsize=9); ax.grid(axis="y", alpha=0.2, zorder=0)
    ax.set_facecolor("#0e1521"); fig.patch.set_facecolor("#070b12")
    plt.tight_layout(); plt.savefig(CHARTS_DIR / "1_anomaly_scores.png", dpi=150, bbox_inches="tight"); plt.close()
    print("Chart 1 saved → charts/1_anomaly_scores.png")

    # Chart 2 — Signal Heatmap
    signal_cols = ["hour_zscore","new_country","auth_downgrade","weekend_anomaly",
                   "login_volume_ratio","lateral_movement","failed_login_ratio","new_device",
                   "unknown_ip","ip_reputation","ip_blacklisted","simultaneous_ip",
                   "privilege_change","new_domain_group","malicious_process"]
    signal_labels = ["Hour z-score","New country","Auth downgrade","Weekend anomaly",
                     "Login volume","Lateral movement","Failed logins","New device",
                     "Unknown IP","IP reputation","IP blacklisted","Simultaneous IP",
                     "Privilege change","New domain group","Malicious process"]
    heat = features[signal_cols].values.astype(float)
    norm = np.zeros_like(heat)
    for i in range(heat.shape[1]):
        mx = heat[:,i].max()
        norm[:,i] = heat[:,i]/mx if mx>0 else heat[:,i]
    fig, ax = plt.subplots(figsize=(14,6))
    im = ax.imshow(norm.T, cmap="RdYlGn_r", aspect="auto", vmin=0, vmax=1)
    ax.set_xticks(range(len(features))); ax.set_xticklabels(features["scenario"], rotation=20, ha="right", fontsize=9)
    ax.set_yticks(range(len(signal_labels))); ax.set_yticklabels(signal_labels, fontsize=9)
    ax.axhline(7.5, color="white", linewidth=1.5, alpha=0.4)
    ax.axhline(11.5, color="#00d4ff", linewidth=1.5, alpha=0.4)
    plt.colorbar(im, ax=ax, label="Signal intensity (normalized)")
    ax.set_title("Signal Heatmap — 15 Signals × 5 Events", fontsize=13, fontweight="bold")
    ax.set_facecolor("#0e1521"); fig.patch.set_facecolor("#070b12")
    plt.tight_layout(); plt.savefig(CHARTS_DIR / "2_signal_heatmap.png", dpi=150, bbox_inches="tight"); plt.close()
    print("Chart 2 saved → charts/2_signal_heatmap.png")

    # Chart 3 — IP Reputation vs Score
    fig, ax = plt.subplots(figsize=(10,5))
    sc_colors = [COLORS.get(s,"#6b7280") for s in results["severity"]]
    ax.scatter(features["ip_reputation"]*100, results["anomaly_score"],
               c=sc_colors, s=220, zorder=5, edgecolors="white", linewidths=1)
    for i, r in results.iterrows():
        ax.annotate(r["scenario"], (features.iloc[i]["ip_reputation"]*100, r["anomaly_score"]),
                    textcoords="offset points", xytext=(8,5), fontsize=8, color="white")
    ax.axhline(0.8, color="#ef4444", linestyle="--", alpha=0.5)
    ax.axhline(0.4, color="#eab308", linestyle="--", alpha=0.5)
    ax.set_xlabel("IP Reputation Score (0=clean, 100=malicious)", fontsize=11)
    ax.set_ylabel("Anomaly Score", fontsize=11)
    ax.set_title("IP Reputation vs Anomaly Score", fontsize=13, fontweight="bold")
    patches = [mpatches.Patch(color=v, label=k) for k,v in COLORS.items()]
    ax.legend(handles=patches, fontsize=9); ax.grid(alpha=0.15)
    ax.set_facecolor("#0e1521"); fig.patch.set_facecolor("#070b12")
    plt.tight_layout(); plt.savefig(CHARTS_DIR / "3_ip_reputation.png", dpi=150, bbox_inches="tight"); plt.close()
    print("Chart 3 saved → charts/3_ip_reputation.png")

    # Chart 4 — Domain signals
    domain_sigs   = ["privilege_change","new_domain_group","malicious_process"]
    domain_labels = ["Privilege Change","New Domain Group","Malicious Process"]
    fig, ax = plt.subplots(figsize=(10,5))
    x = np.arange(len(results)); w = 0.25
    for i,(sig,lbl) in enumerate(zip(domain_sigs,domain_labels)):
        ax.bar(x+i*w, features[sig].values, w, label=lbl,
               color=["#ef4444","#f97316","#eab308"][i], alpha=0.85, zorder=3)
    ax.set_xticks(x+w); ax.set_xticklabels(results["scenario"], rotation=20, ha="right", fontsize=9)
    ax.set_ylabel("Signal fired (1=yes)", fontsize=11)
    ax.set_title("Domain Signals — Privilege & Process Analysis", fontsize=13, fontweight="bold")
    ax.legend(fontsize=9); ax.grid(axis="y", alpha=0.2, zorder=0)
    ax.set_facecolor("#0e1521"); fig.patch.set_facecolor("#070b12")
    plt.tight_layout(); plt.savefig(CHARTS_DIR / "4_domain_signals.png", dpi=150, bbox_inches="tight"); plt.close()
    print("Chart 4 saved → charts/4_domain_signals.png")

    print("\nAll 4 charts saved. Step 5 complete.")

"""
Step 2 — Build User Personas (UPGRADED v2)
Now includes: IP history, workstation baseline, domain group baseline
Nouba — ESPRIT / Insomea PFE 2026
"""

import sys, pandas as pd
import numpy as np
import os, json
sys.stdout.reconfigure(encoding='utf-8')

os.makedirs("data", exist_ok=True)

if __name__ == "__main__":
    print("Loading 60-day baseline...")
    df = pd.read_csv("data/baseline_60days.csv")
    print(f"  Loaded {len(df)} baseline events for {df['user'].nunique()} users")

    print("\nComputing user personas...")
    personas = []

    for user, grp in df.groupby("user"):
        if len(grp) < 3:
            print(f"  [WARN] {user} has only {len(grp)} baseline events — persona may be unreliable")
        avg_hour     = grp["hour"].mean()
        std_hour     = grp["hour"].std()
        top_auth     = grp["auth_method"].mode()[0]
        avg_res      = grp["resources_accessed"].mean()
        std_res      = grp["resources_accessed"].std()
        top_country  = grp["country"].mode()[0]

        # IP signals
        known_ips    = list(grp["ip_address"].unique())
        avg_ip_rep   = grp["ip_reputation_score"].mean()

        # Workstation signals
        known_ws     = list(grp["workstation"].unique())
        top_ws       = grp["workstation"].mode()[0]

        # Domain group signals
        all_groups   = []
        for g in grp["domain_groups"].dropna():
            all_groups.extend([x.strip() for x in g.split(",")])
        normal_groups = list(set(all_groups))

        # Failed logins
        avg_failed   = grp["failed_logins"].mean()
        std_failed   = grp["failed_logins"].std()
        std_failed   = std_failed if (not np.isnan(std_failed) and std_failed > 0) else 0.1

        # Login volume per day
        grp2         = grp.copy()
        grp2["date"] = pd.to_datetime(grp2["timestamp"]).dt.date
        lpd          = grp2.groupby("date").size()
        avg_logins   = lpd.mean()
        std_logins   = lpd.std()
        std_logins   = std_logins if (not np.isnan(std_logins) and std_logins > 0) else 0.1

        weekend_rate = grp["is_weekend"].mean()
        top_procs    = list(grp["process_name"].value_counts().head(3).index)

        personas.append({
            "user":               user,
            "avg_hour":           round(avg_hour, 2),
            "std_hour":           round(std_hour, 2),
            "top_country":        top_country,
            "top_auth":           top_auth,
            "avg_resources":      round(avg_res, 2),
            "std_resources":      round(std_res, 2),
            "known_ips":          json.dumps(known_ips),
            "avg_ip_reputation":  round(avg_ip_rep, 2),
            "known_workstations": "|".join(known_ws),
            "top_workstation":    top_ws,
            "normal_groups":      "|".join(normal_groups),
            "avg_failed_logins":  round(avg_failed, 2),
            "std_failed_logins":  round(std_failed, 2),
            "avg_logins_per_day": round(avg_logins, 2),
            "std_logins_per_day": round(std_logins, 2),
            "weekend_rate":       round(weekend_rate, 3),
            "normal_processes":   "|".join(top_procs),
        })

    personas_df = pd.DataFrame(personas)
    personas_df.to_csv("data/personas.csv", index=False)

    print("\n── User Personas ──────────────────────────────────────────────────")
    print(f"{'User':<28} {'Hr':>5} {'Country':<10} {'Auth':<8} {'IPs':>5} {'Workstation':<15}")
    print("-" * 80)
    for p in personas:
        n_ips = len(json.loads(p["known_ips"]))
        print(f"{p['user']:<28} {p['avg_hour']:>5.1f} {p['top_country']:<10} "
              f"{p['top_auth']:<8} {n_ips:>5} {p['top_workstation']:<15}")

    print(f"\nPersonas saved → data/personas.csv")
    print("Step 2 complete.")

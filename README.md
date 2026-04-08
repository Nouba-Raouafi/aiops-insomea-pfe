# AIOps Platform — Insomea PFE 2026

**Student:** Nouba Raouafi — ESPRIT 5th Year Network & Security  
**Company:** Insomea (Microsoft Partner)  
**University Supervisor:** TBD  
**Company Supervisor:** M. Emine  
**Period:** February — August 2026  

## Project Description
An AIOps platform using Microsoft Azure and Machine Learning to detect 
anomalies in user behavior and automatically respond to security incidents 
in real time — inspired by a real incident at Insomea.

## Tech Stack
- Python — Isolation Forest (scikit-learn)
- Azure Monitor · Log Analytics · Azure AD
- 15 behavioral signals: login patterns, IP reputation, domain activity
- Real-time SOC dashboard with Root Cause Analysis engine

## How to Run Locally
pip install pandas numpy scikit-learn matplotlib seaborn joblib
py RUN_ALL.py
py dashboard.py

## Platform Architecture
- 25 simulated employees · 6 departments · 60-day baseline
- 10 attack scenarios including the real Insomea VM provisioning incident
- IP reputation scoring · Domain privilege monitoring · MITRE ATT&CK mapping

## Detection Results
| Scenario | Score | Severity |
|----------|-------|----------|
| Credential theft (Russia, 3AM, blacklisted IP) | 1.000 | CRITICAL |
| VM spike attack (Insomea incident) | 0.955 | CRITICAL |
| CEO compromise (UAE, 4AM) | 1.000 | CRITICAL |
| Ransomware propagation | 1.000 | CRITICAL |
| Lateral movement Pass-the-Hash | 0.673 | HIGH |
| Payroll data exfiltration | 0.757 | HIGH |
| Insider threat | 0.522 | MEDIUM |
| Normal late login | 0.000 | LOW |
# SOC-Log-Analysis
A portfolio-ready, interactive Security Operations Center dashboard built with
Python, Streamlit, Pandas, and Plotly. It analyzes authentication logs, highlights
potential incidents, and provides an investigation timeline and exportable report.
## 🚀 Live Dashboard

[![Launch Dashboard](https://img.shields.io/badge/Launch_Dashboard-Streamlit-FF4B4B?style=for-the-badge&logo=streamlit)](https://soc-log-analysis-rfj99fthbclxnbvfib5cv5.streamlit.app/)

Explore the interactive SOC dashboard with 1,000 synthetic
security events, automated threat detection, alert
classification and incident investigation.
## 📸 Dashboard Preview
<img width="827" height="645" alt="dashboard" src="https://github.com/user-attachments/assets/f6ad7eb8-fd77-44ea-afba-634ae2e72722" />

## 🛡️ Security Analysis Results

| Security Metric | Result |
|---|---|
| Total Events Analysed | 1,000 |
| Detection Alerts | 152 |
| Critical/High Alerts | 5 |
| Failed Login Attempts | 147 |
| Flagged Source IPs | 3 |
| Automated Tests Passed | 7/7 |

*Results are based on the synthetic demonstration dataset
and default detection settings.*

## 💻 Technologies Used

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)
![Pandas](https://img.shields.io/badge/Pandas-150458?style=for-the-badge&logo=pandas&logoColor=white)
![Plotly](https://img.shields.io/badge/Plotly-3F4F75?style=for-the-badge&logo=plotly&logoColor=white)

## Features

- Dark-themed dashboard with event trends, severity breakdowns, source-IP charts,
  searchable alerts, and an incident investigation timeline.
- Detection for failed logins, rolling-window brute-force activity, configured
  suspicious-IP indicators/repeated failures, and unusual login countries.
- Critical, High, Medium, and Low severity labels plus MITRE ATT&CK technique
  references where applicable.
- CSV and JSON event ingestion, Markdown/JSON incident reports, and defensive
  remediation guidance.
- A deterministic 1,000-event synthetic dataset using documentation-only
  addresses from RFC 5737 ranges.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
streamlit run app.py
```

By default, the dashboard loads `sample_logs/security_logs.csv`. Upload a CSV
or JSON file from the sidebar to analyze other events. Required fields are
`timestamp`, `source_ip`, and `status`; `username`, `event_type`, `country`,
`city`, `device`, `resource`, and `details` are optional. JSON can be an array
of event objects or an object containing an `events` array. Timestamps are
normalized to UTC.

## Tests and sample data

```bash
pytest -q
python sample_logs/generate_sample_logs.py
```

The generator rebuilds both CSV and JSON files with exactly 1,000 deterministic
synthetic events, including examples for every detection family. Test coverage
includes rolling-window behavior, threshold validation, IOC matching, unusual
login locations, input validation, and the bundled dataset.

## Detection notes

The brute-force rule defaults to five failed logins from one IP in ten minutes.
Detection thresholds and the rolling window are adjustable in the sidebar. The
default indicator list is fictional and limited to documentation-only IPs;
users can change it for local demonstrations. No external threat-intelligence
lookups are performed. These transparent heuristics produce triage leads, not
proof of compromise; validate findings against authoritative identity,
endpoint, network, and threat-intelligence sources before taking action.

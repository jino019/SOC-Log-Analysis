# SOC-Log-Analysis
A portfolio-ready, interactive Security Operations Center dashboard built with
Python, Streamlit, Pandas, and Plotly. It analyzes authentication logs, highlights
potential incidents, and provides an investigation timeline and exportable report.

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

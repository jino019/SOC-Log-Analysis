"""Generate portable incident summaries and remediation guidance."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pandas as pd

RECOMMENDATIONS = {
    "AUTH-001": (
        "Confirm the affected user and authentication context; review adjacent events, "
        "then enforce MFA and reset credentials if compromise is suspected."
    ),
    "AUTH-002": (
        "Temporarily rate-limit or block the source at the edge, verify targeted accounts, "
        "revoke suspicious sessions, and preserve authentication logs."
    ),
    "AUTH-003": (
        "Contact the user through a trusted channel, validate travel or VPN use, and revoke "
        "active sessions if the login cannot be confirmed."
    ),
    "NET-001": (
        "Validate the indicator against an approved threat-intelligence source before "
        "blocking it; inspect related events and preserve evidence."
    ),
}


def _recommendations(alerts: pd.DataFrame) -> list[str]:
    recommendations = {
        RECOMMENDATIONS[rule_id]
        for rule_id in alerts["rule_id"].dropna().astype(str).unique()
        if rule_id in RECOMMENDATIONS
    }
    return sorted(recommendations)


def generate_report(logs: pd.DataFrame, alerts: pd.DataFrame) -> dict[str, object]:
    """Build a JSON-serializable incident report from analyzed events and alerts."""
    severity_counts = {
        severity: int((alerts["severity"] == severity).sum())
        for severity in ("Critical", "High", "Medium", "Low")
    }
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "events_analyzed": int(len(logs)),
            "alerts_generated": int(len(alerts)),
            "unique_source_ips": int(logs["source_ip"].nunique()),
            "severity_counts": severity_counts,
        },
        "alerts": [
            {
                **{
                    key: (value.isoformat() if isinstance(value, pd.Timestamp) else value)
                    for key, value in alert.items()
                }
            }
            for alert in alerts.to_dict(orient="records")
        ],
        "remediation_recommendations": _recommendations(alerts)
        if not alerts.empty
        else [],
        "data_scope_note": (
            "Findings are rule-based triage leads, not proof of compromise. "
            "Demonstration indicators are fictional."
        ),
    }


def render_markdown_report(report: dict[str, object]) -> str:
    """Render the generated incident report as Markdown."""
    summary = report["summary"]
    assert isinstance(summary, dict)
    severity_counts = summary["severity_counts"]
    assert isinstance(severity_counts, dict)
    lines = [
        "# SOC Security Log Analysis Report",
        "",
        f"Generated: {report['generated_at']}",
        "",
        "## Executive summary",
        "",
        f"- Events analyzed: {summary['events_analyzed']}",
        f"- Alerts generated: {summary['alerts_generated']}",
        f"- Unique source IPs: {summary['unique_source_ips']}",
        "- Severity: "
        + ", ".join(f"{level} {count}" for level, count in severity_counts.items()),
        "",
        "## Alert details",
        "",
    ]
    alerts = report["alerts"]
    assert isinstance(alerts, list)
    if alerts:
        for alert in alerts:
            lines.extend(
                [
                    f"### [{alert['severity']}] {alert['title']}",
                    "",
                    f"- Time (UTC): {alert['timestamp']}",
                    f"- Rule: {alert['rule_id']}",
                    f"- Source IP: {alert['source_ip']}",
                    f"- User: {alert['username']}",
                    f"- MITRE ATT&CK: {alert['mitre_id']} — {alert['mitre_tactic']}",
                    f"- Details: {alert['details']}",
                    "",
                ]
            )
    else:
        lines.extend(["No alerts were generated for the analyzed events.", ""])

    lines.extend(["## Recommended response", ""])
    recommendations = report["remediation_recommendations"]
    assert isinstance(recommendations, list)
    if recommendations:
        lines.extend(f"- {recommendation}" for recommendation in recommendations)
    else:
        lines.append("- Continue routine monitoring and review detection coverage.")
    lines.extend(
        [
            "",
            "## Scope and limitations",
            "",
            str(report["data_scope_note"]),
            "Rules are illustrative heuristics. Correlate findings with identity, endpoint, "
            "network, and threat-intelligence sources before taking action.",
            "",
        ]
    )
    return "\n".join(lines)


def render_json_report(report: dict[str, object]) -> str:
    """Serialize a report in a readable, standards-compliant JSON format."""
    return json.dumps(report, indent=2, ensure_ascii=False)

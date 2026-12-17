from __future__ import annotations

import pandas as pd

from detection_rules import (
    classify_severity,
    detect_brute_force,
    detect_suspicious_ips,
    detect_unusual_logins,
)
from log_analyzer import analyze_logs, load_logs
from report_generator import generate_report, render_json_report, render_markdown_report


def _logs(records: list[dict[str, object]]) -> pd.DataFrame:
    frame = pd.DataFrame(records)
    frame["timestamp"] = pd.to_datetime(frame["timestamp"], utc=True)
    return frame


def test_brute_force_uses_rolling_window_and_does_not_flag_spread_attempts() -> None:
    records = [
        {
            "timestamp": f"2025-01-01T00:{minute:02d}:00Z",
            "source_ip": "192.0.2.10",
            "username": "analyst",
            "event_type": "login",
            "status": "failed",
            "country": "Unknown",
        }
        for minute in (0, 2, 4, 6, 8)
    ]
    records.extend(
        {
            "timestamp": f"2025-01-02T00:{minute:02d}:00Z",
            "source_ip": "192.0.2.11",
            "username": "analyst",
            "event_type": "login",
            "status": "failed",
            "country": "Unknown",
        }
        for minute in (0, 15, 30, 45, 59)
    )

    alerts = detect_brute_force(_logs(records), threshold=5, window_minutes=10)

    assert len(alerts) == 1
    assert alerts[0]["source_ip"] == "192.0.2.10"
    assert alerts[0]["severity"] == "High"
    assert alerts[0]["mitre_id"] == "T1110.001"


def test_brute_force_rejects_invalid_thresholds() -> None:
    logs = _logs(
        [
            {
                "timestamp": "2025-01-01T00:00:00Z",
                "source_ip": "192.0.2.10",
                "username": "analyst",
                "event_type": "login",
                "status": "failed",
                "country": "Unknown",
            }
        ]
    )

    try:
        detect_brute_force(logs, threshold=1)
    except ValueError as error:
        assert "at least 2" in str(error)
    else:
        raise AssertionError("A threshold below two must be rejected.")


def test_suspicious_ip_matches_configured_ioc_and_repeated_failures() -> None:
    records = [
            {
                "timestamp": f"2025-01-01T00:0{index}:00Z",
                "source_ip": "192.0.2.99",
                "username": "user",
                "event_type": "login",
                "status": "failed",
                "country": "Unknown",
            }
            for index in range(3)
    ]
    records.append(
        {
            "timestamp": "2025-01-01T00:10:00Z",
            "source_ip": "198.51.100.23",
            "username": "alex",
            "event_type": "login",
            "status": "success",
            "country": "United States",
        }
    )
    logs = _logs(records)

    alerts = detect_suspicious_ips(
        logs,
        known_suspicious_ips={"198.51.100.23"},
        failed_login_threshold=3,
    )

    assert {alert["source_ip"] for alert in alerts} == {"192.0.2.99", "198.51.100.23"}
    assert next(alert for alert in alerts if alert["source_ip"] == "198.51.100.23")["severity"] == "High"


def test_unusual_login_detects_new_country_after_repeated_baseline() -> None:
    records = [
        {
            "timestamp": f"2025-01-01T0{index}:00:00Z",
            "source_ip": f"192.0.2.{index + 1}",
            "username": "alex",
            "event_type": "login",
            "status": "success",
            "country": "United States",
        }
        for index in range(3)
    ]
    records.append(
        {
            "timestamp": "2025-01-01T04:00:00Z",
            "source_ip": "203.0.113.8",
            "username": "alex",
            "event_type": "login",
            "status": "success",
            "country": "Japan",
        }
    )

    alerts = detect_unusual_logins(_logs(records))

    assert len(alerts) == 1
    assert alerts[0]["mitre_id"] == "T1078"
    assert alerts[0]["severity"] == "High"


def test_severity_normalization_and_loader_validation() -> None:
    assert classify_severity({"severity": "critical"}) == "Critical"
    assert classify_severity({"severity": "unexpected"}) == "Low"

    import io

    try:
        load_logs(io.BytesIO(b"timestamp,username\n2025-01-01,alex\n"), "bad.csv")
    except ValueError as error:
        assert "source_ip" in str(error)
    else:
        raise AssertionError("A log missing required columns must be rejected.")


def test_bundled_dataset_runs_all_detection_families() -> None:
    from pathlib import Path

    sample = Path(__file__).resolve().parents[1] / "sample_logs" / "security_logs.csv"
    logs = load_logs(sample)
    alerts = analyze_logs(logs)

    assert len(logs) == 1000
    assert {"AUTH-001", "AUTH-002", "AUTH-003", "NET-001"}.issubset(set(alerts["rule_id"]))
    assert alerts["alert_id"].is_unique
    severity_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    for _, same_timestamp in alerts.groupby("timestamp"):
        ranks = same_timestamp["severity"].map(severity_rank).tolist()
        assert ranks == sorted(ranks)


def test_json_loader_and_report_exports() -> None:
    import json
    from pathlib import Path

    sample = Path(__file__).resolve().parents[1] / "sample_logs" / "security_logs.json"
    logs = load_logs(sample)
    alerts = analyze_logs(logs)
    report = generate_report(logs, alerts)

    assert len(logs) == 1000
    assert json.loads(render_json_report(report))["summary"]["events_analyzed"] == 1000
    assert "SOC Security Log Analysis Report" in render_markdown_report(report)
    assert report["remediation_recommendations"]

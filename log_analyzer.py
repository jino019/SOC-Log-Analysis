"""Load security logs and run the dashboard's detection rules."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import BinaryIO, TextIO

import pandas as pd

from detection_rules import (
    DEMO_SUSPICIOUS_IPS,
    detect_brute_force,
    detect_failed_logins,
    detect_suspicious_ips,
    detect_unusual_logins,
)

REQUIRED_COLUMNS = {"timestamp", "source_ip", "status"}
OPTIONAL_DEFAULTS = {
    "username": "unknown",
    "event_type": "login",
    "country": "Unknown",
    "city": "Unknown",
    "device": "Unknown",
    "resource": "Unknown",
    "details": "",
}


def _read_text(source: str | Path | BinaryIO | TextIO, file_name: str | None) -> tuple[str, str]:
    if isinstance(source, (str, Path)):
        path = Path(source)
        return path.read_text(encoding="utf-8-sig"), file_name or path.name
    content = source.read()
    name = file_name or getattr(source, "name", "uploaded.csv")
    if isinstance(content, bytes):
        content = content.decode("utf-8-sig")
    return str(content), str(name)


def load_logs(
    source: str | Path | BinaryIO | TextIO,
    file_name: str | None = None,
) -> pd.DataFrame:
    """Load CSV or JSON event logs and normalize their columns and timestamps."""
    text, name = _read_text(source, file_name)
    suffix = Path(name).suffix.casefold()
    if suffix == ".csv":
        frame = pd.read_csv(io.StringIO(text))
    elif suffix == ".json":
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as error:
            raise ValueError(f"Invalid JSON log file: {error.msg}") from error
        if isinstance(parsed, dict):
            parsed = parsed.get("events", [parsed])
        if not isinstance(parsed, list):
            raise ValueError("JSON logs must be an array of event objects.")
        frame = pd.DataFrame(parsed)
    else:
        raise ValueError("Unsupported file type. Upload a .csv or .json file.")

    frame.columns = [
        str(column).strip().casefold().replace(" ", "_") for column in frame.columns
    ]
    missing = REQUIRED_COLUMNS - set(frame.columns)
    if missing:
        raise ValueError(f"Missing required columns: {', '.join(sorted(missing))}")
    if frame.empty:
        raise ValueError("The uploaded log file contains no events.")

    for column, default in OPTIONAL_DEFAULTS.items():
        if column not in frame.columns:
            frame[column] = default
        frame[column] = frame[column].fillna(default).astype(str).str.strip()
    frame["source_ip"] = frame["source_ip"].astype(str).str.strip()
    frame["status"] = frame["status"].astype(str).str.strip().str.casefold()
    frame["event_type"] = frame["event_type"].astype(str).str.strip().str.casefold()
    frame["timestamp"] = pd.to_datetime(frame["timestamp"], utc=True, errors="coerce")
    invalid_timestamps = int(frame["timestamp"].isna().sum())
    if invalid_timestamps:
        raise ValueError(f"{invalid_timestamps} event(s) have invalid timestamps.")
    if frame["source_ip"].eq("").any():
        raise ValueError("Every event must include a source_ip.")
    return frame.sort_values("timestamp").reset_index(drop=True)


def analyze_logs(
    logs: pd.DataFrame,
    known_suspicious_ips: set[str] | frozenset[str] = DEMO_SUSPICIOUS_IPS,
    brute_force_threshold: int = 5,
    brute_force_window_minutes: int = 10,
) -> pd.DataFrame:
    """Run all detection rules and return a time-ordered alert table."""
    alerts = [
        *detect_failed_logins(logs),
        *detect_brute_force(logs, brute_force_threshold, brute_force_window_minutes),
        *detect_suspicious_ips(logs, known_suspicious_ips),
        *detect_unusual_logins(logs),
    ]
    if not alerts:
        return pd.DataFrame(
            columns=[
                "alert_id", "timestamp", "rule_id", "title", "severity",
                "source_ip", "username", "details", "mitre_id", "mitre_tactic",
            ]
        )
    alert_frame = pd.DataFrame(alerts)
    severity_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    alert_frame["_severity_rank"] = alert_frame["severity"].map(severity_rank).fillna(4)
    alert_frame = alert_frame.sort_values(
        ["timestamp", "_severity_rank", "rule_id", "source_ip", "username"],
        ascending=[False, True, True, True, True],
    ).drop(columns="_severity_rank").reset_index(drop=True)
    alert_frame["alert_id"] = [f"SOC-{index:06d}" for index in range(1, len(alert_frame) + 1)]
    return alert_frame

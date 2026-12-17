"""Transparent, configurable detection rules for security event data."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import timedelta

import pandas as pd

SEVERITY_ORDER = ("Critical", "High", "Medium", "Low")
DEMO_SUSPICIOUS_IPS = frozenset({"198.51.100.23", "198.51.100.42"})


def _alert(
    *,
    rule_id: str,
    title: str,
    severity: str,
    timestamp: pd.Timestamp,
    source_ip: str,
    username: str,
    details: str,
    mitre_id: str,
    mitre_tactic: str,
) -> dict[str, object]:
    return {
        "alert_id": f"{rule_id}:{timestamp.isoformat()}:{source_ip}:{username}",
        "timestamp": timestamp,
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "source_ip": source_ip,
        "username": username,
        "details": details,
        "mitre_id": mitre_id,
        "mitre_tactic": mitre_tactic,
    }


def detect_failed_logins(logs: pd.DataFrame) -> list[dict[str, object]]:
    """Return one medium-severity alert for each failed authentication event."""
    failures = logs.loc[
        logs["status"].astype(str).str.casefold().isin({"failed", "failure", "denied"})
        & logs["event_type"].astype(str).str.casefold().isin(
            {"login", "authentication", "auth", "failed_login"}
        )
    ]
    return [
        _alert(
            rule_id="AUTH-001",
            title="Failed login",
            severity="Medium",
            timestamp=row.timestamp,
            source_ip=str(row.source_ip),
            username=str(row.username),
            details="Authentication attempt was rejected.",
            mitre_id="T1110",
            mitre_tactic="Credential Access",
        )
        for row in failures.itertuples(index=False)
    ]


def detect_brute_force(
    logs: pd.DataFrame,
    threshold: int = 5,
    window_minutes: int = 10,
) -> list[dict[str, object]]:
    """Find source IPs with at least ``threshold`` failed logins in a rolling window."""
    if threshold < 2:
        raise ValueError("threshold must be at least 2")
    if window_minutes < 1:
        raise ValueError("window_minutes must be positive")

    failures = logs.loc[
        logs["status"].astype(str).str.casefold().isin({"failed", "failure", "denied"})
        & logs["event_type"].astype(str).str.casefold().isin(
            {"login", "authentication", "auth", "failed_login"}
        )
    ]
    alerts: list[dict[str, object]] = []
    window = timedelta(minutes=window_minutes)

    for source_ip, group in failures.groupby("source_ip", sort=True):
        events = group.sort_values("timestamp")
        window_start = 0
        max_count = 0
        best_start = events.iloc[0]["timestamp"]
        best_end = best_start

        for end_index, timestamp in enumerate(events["timestamp"]):
            while timestamp - events.iloc[window_start]["timestamp"] > window:
                window_start += 1
            count = end_index - window_start + 1
            if count > max_count:
                max_count = count
                best_start = events.iloc[window_start]["timestamp"]
                best_end = timestamp

        if max_count < threshold:
            continue

        window_events = events.loc[
            events["timestamp"].between(best_start, best_end, inclusive="both")
        ]
        users = sorted(window_events["username"].astype(str).unique())
        severity = "Critical" if max_count >= threshold * 2 else "High"
        alerts.append(
            _alert(
                rule_id="AUTH-002",
                title="Brute-force activity",
                severity=severity,
                timestamp=best_end,
                source_ip=str(source_ip),
                username=", ".join(users[:5]),
                details=(
                    f"{max_count} failed logins from this IP within "
                    f"{window_minutes} minutes."
                ),
                mitre_id="T1110.001",
                mitre_tactic="Credential Access",
            )
        )

    return alerts


def detect_suspicious_ips(
    logs: pd.DataFrame,
    known_suspicious_ips: Iterable[str] = DEMO_SUSPICIOUS_IPS,
    failed_login_threshold: int = 3,
) -> list[dict[str, object]]:
    """Flag configured demo indicators and IPs with repeated failed logins."""
    configured_ips = {str(ip) for ip in known_suspicious_ips}
    failures = logs.loc[
        logs["status"].astype(str).str.casefold().isin({"failed", "failure", "denied"})
        & logs["event_type"].astype(str).str.casefold().isin(
            {"login", "authentication", "auth", "failed_login"}
        )
    ]
    failure_counts = failures.groupby("source_ip").size().to_dict()
    alerts: list[dict[str, object]] = []

    observed_ips = set(logs["source_ip"].astype(str))
    for source_ip in sorted(set(failure_counts) | configured_ips.intersection(observed_ips)):
        count = int(failure_counts.get(source_ip, 0))
        is_configured = source_ip in configured_ips
        if not is_configured and count < failed_login_threshold:
            continue

        ip_events = logs.loc[logs["source_ip"].astype(str).eq(str(source_ip))]
        latest = ip_events["timestamp"].max()
        alerts.append(
            _alert(
                rule_id="NET-001",
                title="Suspicious source IP",
                severity="High" if is_configured or count >= 8 else "Medium",
                timestamp=latest,
                source_ip=str(source_ip),
                username=",".join(
                    sorted(failures.loc[failures["source_ip"].eq(source_ip), "username"]
                           .astype(str).unique())[:5]
                ),
                details=(
                    "Matches the configured demonstration indicator list."
                    if is_configured
                    else f"Observed {count} failed logins across the loaded events."
                ),
                mitre_id="—",
                mitre_tactic="—",
            )
        )
    return alerts


def detect_unusual_logins(
    logs: pd.DataFrame,
    minimum_history: int = 3,
) -> list[dict[str, object]]:
    """Flag successful logins from countries outside an established user baseline."""
    successful = logs.loc[
        logs["status"].astype(str).str.casefold().isin({"success", "successful", "accepted"})
        & logs["event_type"].astype(str).str.casefold().isin(
            {"login", "authentication", "auth", "successful_login"}
        )
        & logs["country"].notna()
        & logs["country"].astype(str).str.strip().ne("")
    ].sort_values("timestamp")
    if successful.empty:
        return []

    alerts: list[dict[str, object]] = []
    for username, group in successful.groupby("username", sort=True):
        if len(group) < minimum_history:
            continue
        country_counts = Counter(group["country"].astype(str))
        baseline_country, baseline_count = country_counts.most_common(1)[0]
        if baseline_count / len(group) < 0.6:
            continue

        unusual = group.loc[group["country"].astype(str).ne(baseline_country)]
        for row in unusual.itertuples(index=False):
            alerts.append(
                _alert(
                    rule_id="AUTH-003",
                    title="Unusual login location",
                    severity="High",
                    timestamp=row.timestamp,
                    source_ip=str(row.source_ip),
                    username=str(username),
                    details=(
                        f"Successful login from {row.country}; established country "
                        f"baseline is {baseline_country}."
                    ),
                    mitre_id="T1078",
                    mitre_tactic="Initial Access",
                )
            )
    return alerts


def classify_severity(alert: dict[str, object]) -> str:
    """Return an alert's normalized severity, defaulting unknown values to Low."""
    severity = str(alert.get("severity", "Low")).title()
    return severity if severity in SEVERITY_ORDER else "Low"

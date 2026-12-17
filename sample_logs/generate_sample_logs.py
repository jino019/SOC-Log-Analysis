"""Rebuild the deterministic 1,000-event synthetic SOC demonstration dataset."""

from __future__ import annotations

import json
import random
import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUTPUT_DIR = Path(__file__).resolve().parent
BASE_TIME = datetime(2025, 5, 1, 0, 0, tzinfo=timezone.utc)
DOC_NETWORKS = ("192.0.2.", "198.51.100.", "203.0.113.")
USERS = {
    "alex.morgan": ("United States", "Austin"),
    "jordan.lee": ("Canada", "Toronto"),
    "sam.patel": ("United Kingdom", "London"),
    "taylor.chen": ("Australia", "Sydney"),
    "casey.rivera": ("United States", "Denver"),
    "morgan.kim": ("Canada", "Vancouver"),
    "riley.jones": ("United Kingdom", "Manchester"),
    "jamie.park": ("United States", "Seattle"),
}
DEVICES = ("Windows 11 / Edge", "macOS / Chrome", "Ubuntu / Firefox", "iOS / Safari")
RESOURCES = ("vpn-gateway", "mail-portal", "finance-app", "source-control", "admin-console")


def build_events() -> list[dict[str, str]]:
    rng = random.Random(19019)
    events: list[dict[str, str]] = []

    def add_event(
        timestamp: datetime,
        source_ip: str,
        username: str,
        status: str,
        country: str,
        city: str,
        details: str = "",
    ) -> None:
        if not details:
            details = "Routine authentication event."
        events.append(
            {
                "event_id": f"EVT-{len(events) + 1:04d}",
                "timestamp": timestamp.isoformat(),
                "source_ip": source_ip,
                "username": username,
                "event_type": "login",
                "status": status,
                "country": country,
                "city": city,
                "device": rng.choice(DEVICES),
                "resource": rng.choice(RESOURCES),
                "details": details,
            }
        )

    # A stable user baseline plus one successful login from a new country.
    for index in range(12):
        add_event(
            BASE_TIME + timedelta(hours=index * 4),
            f"192.0.2.{10 + index}",
            "alex.morgan",
            "success",
            "United States",
            "Austin",
        )
    add_event(
        BASE_TIME + timedelta(days=2, hours=3),
        "203.0.113.88",
        "alex.morgan",
        "success",
        "Japan",
        "Tokyo",
        "New country for this account's observed baseline.",
    )

    # A concentrated failed-login burst demonstrates the rolling-window rule.
    for index in range(12):
        add_event(
            BASE_TIME + timedelta(days=2, hours=2, minutes=index),
            "203.0.113.77",
            f"admin{index % 4 + 1}",
            "failed",
            "Unknown",
            "Unknown",
            "Repeated rejected authentication attempt.",
        )
    for index in range(4):
        add_event(
            BASE_TIME + timedelta(days=3, hours=1, minutes=index * 2),
            "198.51.100.23",
            "jordan.lee",
            "failed",
            "Unknown",
            "Unknown",
            "Configured fictional demonstration indicator.",
        )

    while len(events) < 1000:
        username = rng.choice(tuple(USERS))
        country, city = USERS[username]
        timestamp = BASE_TIME + timedelta(
            days=rng.randrange(7),
            hours=rng.randrange(24),
            minutes=rng.randrange(60),
            seconds=rng.randrange(60),
        )
        ip_prefix = rng.choice(DOC_NETWORKS)
        source_ip = f"{ip_prefix}{rng.randrange(2, 255)}"
        status = "success" if rng.random() < 0.87 else "failed"
        if status == "failed":
            country, city = "Unknown", "Unknown"
        add_event(timestamp, source_ip, username, status, country, city)

    return sorted(events, key=lambda event: event["timestamp"])


def main() -> None:
    events = build_events()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    with (OUTPUT_DIR / "security_logs.csv").open("w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=events[0].keys(), lineterminator="\n")
        writer.writeheader()
        writer.writerows(events)
    (OUTPUT_DIR / "security_logs.json").write_text(
        json.dumps(events, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote {len(events)} synthetic events to CSV and JSON.")


if __name__ == "__main__":
    main()

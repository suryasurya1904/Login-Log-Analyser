"""
analyzer.py - Authentication log parsing and suspicious activity detection.

This module processes authentication log lines in memory and detects:
1. Brute-force attacks (N or more FAILED logins from an IP within M minutes)
2. Possible compromises (a SUCCESS login from an IP shortly after a brute-force burst)
3. Unusual-hour logins (SUCCESS logins between 00:00 and 05:00)

Written with clear, modular functions so each detection rule is easy to follow.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
import ipaddress
import re
from typing import Iterable


# Supported timestamp formats for log lines
TIMESTAMP_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
)

# Regex for the standard space-separated log format:
# <YYYY-MM-DD HH:MM:SS> <FAILED|SUCCESS> <username> <source_ip>
LOG_LINE_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\s+"
    r"(?P<status>FAILED|SUCCESS)\s+"
    r"(?P<username>\S+)\s+"
    r"(?P<ip>\S+)\s*$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class LogEvent:
    """Represents a single parsed authentication log entry."""

    timestamp: datetime
    status: str  # "FAILED" or "SUCCESS"
    username: str
    ip: str


def _parse_timestamp(raw_ts: str) -> datetime | None:
    """Parse a timestamp string using supported formats, or return None."""
    for fmt in TIMESTAMP_FORMATS:
        try:
            return datetime.strptime(raw_ts, fmt)
        except ValueError:
            continue
    return None


def _is_valid_ip(raw_ip: str) -> bool:
    """Return True if raw_ip is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(raw_ip)
        return True
    except ValueError:
        return False


def parse_log_lines(lines: Iterable[str]) -> tuple[list[LogEvent], int]:
    """
    Parse raw log lines into LogEvent objects.

    Malformed lines (wrong format, invalid timestamp, or invalid IP) are
    safely skipped and counted so the caller can report them.

    Returns:
        (events, skipped_count)
    """
    events: list[LogEvent] = []
    skipped_count = 0

    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            # Ignore blank lines and comment lines without counting as errors
            continue

        match = LOG_LINE_PATTERN.match(line)
        if not match:
            skipped_count += 1
            continue

        timestamp = _parse_timestamp(match.group("timestamp"))
        ip = match.group("ip")
        if timestamp is None or not _is_valid_ip(ip):
            skipped_count += 1
            continue

        events.append(
            LogEvent(
                timestamp=timestamp,
                status=match.group("status").upper(),
                username=match.group("username"),
                ip=ip,
            )
        )

    # Sort chronologically so sliding-window and sequence checks are accurate
    events.sort(key=lambda event: event.timestamp)
    return events, skipped_count


def _format_time_range(start: datetime, end: datetime) -> str:
    """Format a start/end datetime pair into a readable time range string."""
    fmt = "%Y-%m-%d %H:%M:%S"
    if start == end:
        return start.strftime(fmt)
    return f"{start.strftime(fmt)} to {end.strftime(fmt)}"


def detect_brute_force(
    events: list[LogEvent],
    threshold_n: int = 5,
    window_minutes: int = 5,
) -> tuple[list[dict], dict[str, list[tuple[datetime, datetime]]]]:
    """
    Detect brute-force bursts using a sliding time window per source IP.

    An IP is flagged if it has at least `threshold_n` FAILED logins within
    `window_minutes` minutes.

    Returns:
        (alerts, burst_windows_by_ip)
        where burst_windows_by_ip maps each flagged IP to its (start, end)
        burst intervals for downstream compromise detection.
    """
    failed_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.status == "FAILED":
            failed_by_ip[event.ip].append(event)

    alerts: list[dict] = []
    burst_windows_by_ip: dict[str, list[tuple[datetime, datetime]]] = defaultdict(list)
    window_delta = timedelta(minutes=window_minutes)

    for ip, ip_events in failed_by_ip.items():
        if len(ip_events) < threshold_n:
            continue

        # Sliding window: find all events that participate in at least one
        # window of size >= threshold_n within window_minutes.
        burst_indices: set[int] = set()
        left = 0
        for right in range(len(ip_events)):
            while ip_events[right].timestamp - ip_events[left].timestamp > window_delta:
                left += 1
            if right - left + 1 >= threshold_n:
                burst_indices.update(range(left, right + 1))

        if not burst_indices:
            continue

        burst_events = [ip_events[i] for i in sorted(burst_indices)]
        start_ts = burst_events[0].timestamp
        end_ts = burst_events[-1].timestamp
        usernames = sorted({e.username for e in burst_events})

        burst_windows_by_ip[ip].append((start_ts, end_ts))
        alerts.append(
            {
                "ip": ip,
                "type": "Brute Force",
                "count": len(burst_events),
                "usernames": ", ".join(usernames),
                "time_range": _format_time_range(start_ts, end_ts),
            }
        )

    return alerts, burst_windows_by_ip


def detect_possible_compromise(
    events: list[LogEvent],
    burst_windows_by_ip: dict[str, list[tuple[datetime, datetime]]],
    follow_up_minutes: int = 15,
) -> list[dict]:
    """
    Detect possible account compromise.

    Flags any SUCCESS login from an IP that experienced a brute-force burst
    shortly before (between the burst start and `follow_up_minutes` after
    the burst ended).
    """
    if not burst_windows_by_ip:
        return []

    follow_up_delta = timedelta(minutes=follow_up_minutes)
    compromises_by_ip: dict[str, list[LogEvent]] = defaultdict(list)

    for event in events:
        if event.status != "SUCCESS" or event.ip not in burst_windows_by_ip:
            continue

        for burst_start, burst_end in burst_windows_by_ip[event.ip]:
            if burst_start <= event.timestamp <= burst_end + follow_up_delta:
                compromises_by_ip[event.ip].append(event)
                break

    alerts: list[dict] = []
    for ip, comp_events in compromises_by_ip.items():
        usernames = sorted({e.username for e in comp_events})
        alerts.append(
            {
                "ip": ip,
                "type": "Possible Compromise",
                "count": len(comp_events),
                "usernames": ", ".join(usernames),
                "time_range": _format_time_range(
                    comp_events[0].timestamp, comp_events[-1].timestamp
                ),
            }
        )

    return alerts


def detect_unusual_hours(
    events: list[LogEvent],
    start_hour: int = 0,
    end_hour: int = 5,
) -> list[dict]:
    """
    Detect SUCCESS logins occurring during unusual hours (default 00:00 - 05:00).
    """
    unusual_by_ip: dict[str, list[LogEvent]] = defaultdict(list)

    for event in events:
        if event.status == "SUCCESS" and start_hour <= event.timestamp.hour < end_hour:
            unusual_by_ip[event.ip].append(event)

    alerts: list[dict] = []
    for ip, unusual_events in unusual_by_ip.items():
        usernames = sorted({e.username for e in unusual_events})
        alerts.append(
            {
                "ip": ip,
                "type": "Unusual-Hour Login",
                "count": len(unusual_events),
                "usernames": ", ".join(usernames),
                "time_range": _format_time_range(
                    unusual_events[0].timestamp, unusual_events[-1].timestamp
                ),
            }
        )

    return alerts


def analyze_log_text(
    log_text: str,
    threshold_n: int = 5,
    window_minutes: int = 5,
) -> dict:
    """
    Run the full parsing and detection pipeline on raw log text in memory.

    Returns a dictionary with summary metrics, alerts, and top-10 failed IP
    counts for charting.
    """
    events, skipped_count = parse_log_lines(log_text.splitlines())

    brute_force_alerts, burst_windows = detect_brute_force(
        events, threshold_n=threshold_n, window_minutes=window_minutes
    )
    compromise_alerts = detect_possible_compromise(
        events,
        burst_windows,
        follow_up_minutes=max(window_minutes, 15),
    )
    unusual_hour_alerts = detect_unusual_hours(events)

    alerts = brute_force_alerts + compromise_alerts + unusual_hour_alerts
    # Sort alerts so higher-severity / higher-count findings appear first
    severity_order = {
        "Possible Compromise": 0,
        "Brute Force": 1,
        "Unusual-Hour Login": 2,
    }
    alerts.sort(key=lambda a: (severity_order.get(a["type"], 9), -a["count"], a["ip"]))

    failed_counts = Counter(e.ip for e in events if e.status == "FAILED")
    top_failed_ips = failed_counts.most_common(10)

    flagged_ips = sorted({alert["ip"] for alert in alerts})
    total_failed = sum(failed_counts.values())
    total_success = sum(1 for e in events if e.status == "SUCCESS")

    return {
        "summary": {
            "total_events": len(events),
            "failed_count": total_failed,
            "success_count": total_success,
            "flagged_ips_count": len(flagged_ips),
            "skipped_lines": skipped_count,
        },
        "alerts": alerts,
        "top_failed_ips": {
            "labels": [ip for ip, _ in top_failed_ips],
            "counts": [count for _, count in top_failed_ips],
        },
        "settings": {
            "threshold_n": threshold_n,
            "window_minutes": window_minutes,
        },
    }

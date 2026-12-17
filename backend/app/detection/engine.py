"""Orchestrator for running all deterministic threat detection rules."""

from __future__ import annotations

from typing import Any, Optional

from .rules import (
    DEFAULT_THRESHOLDS,
    DetectedAlert,
    rule_error_spikes,
    rule_multiple_accounts_targeted,
    rule_possible_brute_force,
    rule_privilege_related_events,
    rule_repeated_failed_logins,
    rule_suspicious_login_activity,
)


ALL_RULES = [
    rule_repeated_failed_logins,
    rule_possible_brute_force,
    rule_suspicious_login_activity,
    rule_privilege_related_events,
    rule_error_spikes,
    rule_multiple_accounts_targeted,
]


def merge_thresholds(user_thresholds: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    merged = dict(DEFAULT_THRESHOLDS)
    if user_thresholds:
        for key, value in user_thresholds.items():
            if key in merged and value is not None:
                merged[key] = value
    return merged


def run_detection_engine(
    events: list[dict[str, Any]],
    thresholds: Optional[dict[str, Any]] = None,
) -> list[DetectedAlert]:
    """Run all deterministic detection rules against structured log events."""
    cfg = merge_thresholds(thresholds)
    alerts: list[DetectedAlert] = []
    for rule_fn in ALL_RULES:
        alerts.extend(rule_fn(events, cfg))

    # Deduplicate identical alerts produced within the same run
    seen: set[tuple[str, Optional[str], Optional[str], str, str]] = set()
    unique_alerts: list[DetectedAlert] = []
    for alert in alerts:
        key = (
            alert.detection_rule,
            alert.source_ip,
            alert.username,
            alert.first_seen,
            alert.last_seen,
        )
        if key not in seen:
            seen.add(key)
            unique_alerts.append(alert)
    return unique_alerts

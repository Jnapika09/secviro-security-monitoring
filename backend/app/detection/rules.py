"""Deterministic security threat detection rules for LogWatch."""

from __future__ import annotations

from bisect import bisect_left
from collections import defaultdict, deque
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone
from typing import Any, Optional


DEFAULT_THRESHOLDS: dict[str, Any] = {
    "failed_login_threshold": 5,
    "failed_login_window_minutes": 5,
    "brute_force_threshold": 8,
    "brute_force_window_minutes": 10,
    "suspicious_login_window_minutes": 15,
    "error_spike_threshold": 10,
    "error_spike_window_minutes": 5,
    "multi_account_threshold": 3,
    "multi_account_window_minutes": 10,
    "privilege_alert_enabled": True,
}


@dataclass
class DetectedAlert:
    detection_rule: str
    source_ip: Optional[str]
    username: Optional[str]
    severity: str
    description: str
    recommendations: list[str]
    matching_event_count: int
    first_seen: str
    last_seen: str
    related_event_ids: list[int]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_event_time(ev: dict[str, Any]) -> Optional[datetime]:
    ts = ev.get("timestamp") or ev.get("created_at")
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _sort_with_time(events: list[dict[str, Any]]) -> list[tuple[datetime, dict[str, Any]]]:
    timed: list[tuple[datetime, dict[str, Any]]] = []
    for ev in events:
        dt = parse_event_time(ev)
        if dt is not None:
            timed.append((dt, ev))
    timed.sort(key=lambda item: item[0])
    return timed


def _sliding_windows(
    timed_events: list[tuple[datetime, dict[str, Any]]],
    threshold: int,
    window_minutes: int,
) -> list[list[tuple[datetime, dict[str, Any]]]]:
    """Find non-overlapping windows where count >= threshold within window_minutes."""
    windows: list[list[tuple[datetime, dict[str, Any]]]] = []
    if len(timed_events) < threshold:
        return windows

    delta = timedelta(minutes=max(1, window_minutes))
    n = len(timed_events)
    i = 0
    j = 0
    while i < n:
        start_t = timed_events[i][0]
        if j < i:
            j = i
        while j < n and timed_events[j][0] - start_t <= delta:
            j += 1
        if j - i >= threshold:
            windows.append(timed_events[i:j])
            i = j  # Advance past this window to avoid duplicate overlapping alerts
        else:
            i += 1
    return windows


def rule_repeated_failed_logins(
    events: list[dict[str, Any]], thresholds: dict[str, Any]
) -> list[DetectedAlert]:
    threshold = int(thresholds.get("failed_login_threshold", 5))
    window_min = int(thresholds.get("failed_login_window_minutes", 5))
    by_ip: dict[str, list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)

    for dt, ev in _sort_with_time(events):
        if ev.get("event_type") == "login_failed" and ev.get("source_ip"):
            by_ip[str(ev["source_ip"])].append((dt, ev))

    alerts: list[DetectedAlert] = []
    for ip, timed in by_ip.items():
        for win in _sliding_windows(timed, threshold, window_min):
            users = sorted({str(e["username"]) for _, e in win if e.get("username")})
            user_label = users[0] if len(users) == 1 else (", ".join(users[:3]) if users else None)
            count = len(win)
            severity = "Critical" if count >= threshold * 2 else "High"
            alerts.append(
                DetectedAlert(
                    detection_rule="Repeated Failed Login Attempts",
                    source_ip=ip,
                    username=user_label,
                    severity=severity,
                    description=(
                        f"Observed {count} failed login attempts from IP {ip} within "
                        f"{window_min} minutes (threshold: {threshold}). "
                        f"This pattern may indicate misconfigured credentials or automated login probing."
                    ),
                    recommendations=[
                        f"Verify whether IP {ip} belongs to a recognized user or automated service.",
                        "Inspect targeted account(s) for any subsequent successful login events.",
                        "Check application rate-limiting and account lockout controls.",
                        "Temporarily block or throttle the source IP at the firewall if unauthorized.",
                    ],
                    matching_event_count=count,
                    first_seen=_iso(win[0][0]),
                    last_seen=_iso(win[-1][0]),
                    related_event_ids=[int(e["id"]) for _, e in win if e.get("id") is not None],
                )
            )
    return alerts


def rule_possible_brute_force(
    events: list[dict[str, Any]], thresholds: dict[str, Any]
) -> list[DetectedAlert]:
    threshold = int(thresholds.get("brute_force_threshold", 8))
    window_min = int(thresholds.get("brute_force_window_minutes", 10))
    by_ip: dict[str, list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)

    all_timed = _sort_with_time(events)
    success_times_by_ip: dict[str, list[datetime]] = defaultdict(list)
    for dt, ev in all_timed:
        etype = ev.get("event_type")
        if etype == "login_failed" and ev.get("source_ip"):
            by_ip[str(ev["source_ip"])].append((dt, ev))
        elif etype in ("login_success", "admin_access") and ev.get("source_ip"):
            success_times_by_ip[str(ev["source_ip"])].append(dt)

    alerts: list[DetectedAlert] = []
    followup_delta = timedelta(minutes=15)
    for ip, timed in by_ip.items():
        ip_successes = success_times_by_ip.get(ip)
        for win in _sliding_windows(timed, threshold, window_min):
            count = len(win)
            users = sorted({str(e["username"]) for _, e in win if e.get("username")})
            user_label = users[0] if len(users) == 1 else (", ".join(users[:3]) if users else None)
            # Check if any targeted user logged in successfully from this IP shortly after (O(log n))
            win_start, win_end = win[0][0], win[-1][0]
            followed_by_success = False
            if ip_successes:
                pos = bisect_left(ip_successes, win_start)
                if pos < len(ip_successes) and ip_successes[pos] <= win_end + followup_delta:
                    followed_by_success = True
            severity = "Critical" if (followed_by_success or count >= int(threshold * 1.5)) else "High"
            suffix = (
                " A subsequent successful authentication from the same IP was also recorded."
                if followed_by_success
                else ""
            )
            alerts.append(
                DetectedAlert(
                    detection_rule="Possible Brute-Force Activity",
                    source_ip=ip,
                    username=user_label,
                    severity=severity,
                    description=(
                        f"Detected {count} authentication failures from {ip} over {window_min} minutes "
                        f"(brute-force threshold: {threshold}).{suffix} "
                        f"Further verification is needed before confirming malicious intent."
                    ),
                    recommendations=[
                        f"Correlate all events from {ip} around {_iso(win_start)} to {_iso(win_end)}.",
                        "Force a password reset and revoke active sessions if a subsequent login succeeded.",
                        "Confirm multi-factor authentication (MFA) is enforced on targeted accounts.",
                        "Review WAF, reverse proxy, or SSH fail2ban rules.",
                    ],
                    matching_event_count=count,
                    first_seen=_iso(win_start),
                    last_seen=_iso(win_end),
                    related_event_ids=[int(e["id"]) for _, e in win if e.get("id") is not None],
                )
            )
    return alerts


def rule_suspicious_login_activity(
    events: list[dict[str, Any]], thresholds: dict[str, Any]
) -> list[DetectedAlert]:
    window_min = int(thresholds.get("suspicious_login_window_minutes", 15))
    delta = timedelta(minutes=max(1, window_min))
    timed = _sort_with_time(events)
    alerts: list[DetectedAlert] = []

    # Pattern A: Successful login preceded by >= 3 failed logins for same user or IP (O(n) sliding window)
    recent_fail_by_ip: dict[str, deque[tuple[datetime, dict[str, Any]]]] = defaultdict(deque)
    recent_fail_by_user: dict[str, deque[tuple[datetime, dict[str, Any]]]] = defaultdict(deque)

    for dt, ev in timed:
        etype = ev.get("event_type")
        ip = ev.get("source_ip")
        user = ev.get("username")

        if etype == "login_failed":
            if ip:
                q_ip = recent_fail_by_ip[str(ip)]
                q_ip.append((dt, ev))
                while q_ip and dt - q_ip[0][0] > delta:
                    q_ip.popleft()
            if user:
                q_user = recent_fail_by_user[str(user)]
                q_user.append((dt, ev))
                while q_user and dt - q_user[0][0] > delta:
                    q_user.popleft()
            continue

        if etype not in ("login_success", "admin_access"):
            continue

        matched: dict[int, tuple[datetime, dict[str, Any]]] = {}
        if ip and str(ip) in recent_fail_by_ip:
            q_ip = recent_fail_by_ip[str(ip)]
            while q_ip and dt - q_ip[0][0] > delta:
                q_ip.popleft()
            for idx_item, item in enumerate(q_ip):
                eid = int(item[1].get("id") or -(idx_item + 1))
                matched[eid] = item
        if user and str(user) in recent_fail_by_user:
            q_user = recent_fail_by_user[str(user)]
            while q_user and dt - q_user[0][0] > delta:
                q_user.popleft()
            for idx_item, item in enumerate(q_user):
                eid = int(item[1].get("id") or -(idx_item + 1000000))
                matched[eid] = item

        if len(matched) >= 3:
            prior_failures = sorted(matched.values(), key=lambda x: x[0])
            combined = prior_failures + [(dt, ev)]
            alerts.append(
                DetectedAlert(
                    detection_rule="Suspicious Login Activity",
                    source_ip=str(ip) if ip else None,
                    username=str(user) if user else None,
                    severity="High",
                    description=(
                        f"User {user or 'unknown'} logged in successfully after {len(prior_failures)} "
                        f"recent failed authentication attempts within {window_min} minutes."
                    ),
                    recommendations=[
                        f"Contact user {user or 'owner'} out-of-band to confirm they initiated the login.",
                        "Inspect session actions performed immediately after the successful login.",
                        "Consider invalidating active tokens until ownership is verified.",
                    ],
                    matching_event_count=len(combined),
                    first_seen=_iso(combined[0][0]),
                    last_seen=_iso(combined[-1][0]),
                    related_event_ids=[int(e["id"]) for _, e in combined if e.get("id") is not None],
                )
            )

    # Pattern B: Same user authenticating from >= 2 distinct IPs within window_min
    by_user: dict[str, list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)
    for dt, ev in timed:
        if ev.get("event_type") in ("login_success", "admin_access") and ev.get("username") and ev.get("source_ip"):
            by_user[str(ev["username"])].append((dt, ev))

    for user, u_events in by_user.items():
        n = len(u_events)
        left = 0
        right = 0
        ip_counts: dict[str, int] = defaultdict(int)
        while left < n:
            start_t = u_events[left][0]
            if right < left:
                right = left
            while right < n and u_events[right][0] - start_t <= delta:
                ip_val = u_events[right][1].get("source_ip")
                if ip_val:
                    ip_counts[str(ip_val)] += 1
                right += 1
            if len(ip_counts) >= 2:
                slice_ev = u_events[left:right]
                distinct_ips = sorted(ip_counts.keys())
                alerts.append(
                    DetectedAlert(
                        detection_rule="Suspicious Login Activity",
                        source_ip=distinct_ips[-1],
                        username=user,
                        severity="Medium",
                        description=(
                            f"Account '{user}' recorded successful logins from {len(distinct_ips)} distinct IP "
                            f"addresses ({', '.join(distinct_ips[:4])}) within {window_min} minutes. "
                            f"This may reflect VPN switching, shared credentials, or concurrent session use."
                        ),
                        recommendations=[
                            f"Confirm whether user '{user}' expects concurrent access from {', '.join(distinct_ips)}.",
                            "Review network provenance (corporate VPN vs. external ISP) in internal asset logs.",
                        ],
                        matching_event_count=len(slice_ev),
                        first_seen=_iso(slice_ev[0][0]),
                        last_seen=_iso(slice_ev[-1][0]),
                        related_event_ids=[int(e["id"]) for _, e in slice_ev if e.get("id") is not None],
                    )
                )
                left = right
                ip_counts.clear()
            else:
                left_ip = u_events[left][1].get("source_ip")
                if left_ip:
                    key = str(left_ip)
                    ip_counts[key] -= 1
                    if ip_counts[key] <= 0:
                        del ip_counts[key]
                left += 1
    return alerts


def rule_privilege_related_events(
    events: list[dict[str, Any]], thresholds: dict[str, Any]
) -> list[DetectedAlert]:
    if not thresholds.get("privilege_alert_enabled", True):
        return []

    priv_types = {"privilege_escalation", "privilege_change", "unauthorized_access", "admin_access"}
    grouped: dict[tuple[str, str], list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)
    for dt, ev in _sort_with_time(events):
        if ev.get("event_type") in priv_types:
            key = (str(ev.get("source_ip") or "unknown"), str(ev.get("username") or "unknown"))
            grouped[key].append((dt, ev))

    alerts: list[DetectedAlert] = []
    for (ip, user), timed in grouped.items():
        # Group into 15-minute buckets
        bucket_start = timed[0][0]
        bucket: list[tuple[datetime, dict[str, Any]]] = []
        buckets: list[list[tuple[datetime, dict[str, Any]]]] = []
        for item in timed:
            if item[0] - bucket_start <= timedelta(minutes=15):
                bucket.append(item)
            else:
                buckets.append(bucket)
                bucket_start = item[0]
                bucket = [item]
        if bucket:
            buckets.append(bucket)

        for b in buckets:
            types = {e.get("event_type") for _, e in b}
            if "privilege_escalation" in types or "unauthorized_access" in types:
                severity = "Critical" if "privilege_escalation" in types else "High"
            elif "privilege_change" in types:
                severity = "High"
            else:
                severity = "Medium"

            summary_types = ", ".join(sorted(t for t in types if t))
            alerts.append(
                DetectedAlert(
                    detection_rule="Privilege-Related Activity",
                    source_ip=None if ip == "unknown" else ip,
                    username=None if user == "unknown" else user,
                    severity=severity,
                    description=(
                        f"Detected {len(b)} privilege-related log event(s) ({summary_types}) "
                        f"involving user '{user}' from source '{ip}'."
                    ),
                    recommendations=[
                        "Verify whether an approved change ticket or administrative maintenance window matches this activity.",
                        "Inspect exact commands, role changes, or permission modifications in the related log entries.",
                        "Audit current group memberships and sudo/admin permissions for the affected account.",
                    ],
                    matching_event_count=len(b),
                    first_seen=_iso(b[0][0]),
                    last_seen=_iso(b[-1][0]),
                    related_event_ids=[int(e["id"]) for _, e in b if e.get("id") is not None],
                )
            )
    return alerts


def rule_error_spikes(
    events: list[dict[str, Any]], thresholds: dict[str, Any]
) -> list[DetectedAlert]:
    threshold = int(thresholds.get("error_spike_threshold", 10))
    window_min = int(thresholds.get("error_spike_window_minutes", 5))

    error_events = [
        (dt, ev)
        for dt, ev in _sort_with_time(events)
        if ev.get("event_type") == "application_error"
        or str(ev.get("log_level", "")).upper() in ("ERROR", "CRITICAL", "FATAL", "ERR", "CRIT")
    ]
    alerts: list[DetectedAlert] = []
    for win in _sliding_windows(error_events, threshold, window_min):
        count = len(win)
        ips = sorted({str(e["source_ip"]) for _, e in win if e.get("source_ip")})
        severity = "Critical" if count >= threshold * 2 else "High"
        alerts.append(
            DetectedAlert(
                detection_rule="Application Error Spike",
                source_ip=ips[0] if len(ips) == 1 else None,
                username=None,
                severity=severity,
                description=(
                    f"Recorded {count} error-level events within {window_min} minutes "
                    f"(threshold: {threshold}). High error spikes can indicate service degradation, "
                    f"misconfiguration, or anomalous request volume."
                ),
                recommendations=[
                    "Inspect the error messages in the related log events for stack traces or failing dependencies.",
                    "Check whether errors correlate with a recent deployment or specific client IP.",
                    "Verify application health checks, database connectivity, and disk/memory headroom.",
                ],
                matching_event_count=count,
                first_seen=_iso(win[0][0]),
                last_seen=_iso(win[-1][0]),
                related_event_ids=[int(e["id"]) for _, e in win if e.get("id") is not None],
            )
        )
    return alerts


def rule_multiple_accounts_targeted(
    events: list[dict[str, Any]], thresholds: dict[str, Any]
) -> list[DetectedAlert]:
    threshold = int(thresholds.get("multi_account_threshold", 3))
    window_min = int(thresholds.get("multi_account_window_minutes", 10))
    delta = timedelta(minutes=max(1, window_min))

    by_ip: dict[str, list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)
    for dt, ev in _sort_with_time(events):
        if ev.get("event_type") == "login_failed" and ev.get("source_ip") and ev.get("username"):
            by_ip[str(ev["source_ip"])].append((dt, ev))

    alerts: list[DetectedAlert] = []
    for ip, timed in by_ip.items():
        n = len(timed)
        left = 0
        right = 0
        user_counts: dict[str, int] = defaultdict(int)
        while left < n:
            start_t = timed[left][0]
            if right < left:
                right = left
            while right < n and timed[right][0] - start_t <= delta:
                u_val = timed[right][1].get("username")
                if u_val:
                    user_counts[str(u_val)] += 1
                right += 1
            if len(user_counts) >= threshold:
                win = timed[left:right]
                distinct_users = sorted(user_counts.keys())
                severity = "Critical" if len(distinct_users) >= threshold * 2 else "High"
                alerts.append(
                    DetectedAlert(
                        detection_rule="Multiple Accounts Targeted",
                        source_ip=ip,
                        username=", ".join(distinct_users[:5]),
                        severity=severity,
                        description=(
                            f"Source IP {ip} failed authentication against {len(distinct_users)} distinct "
                            f"usernames ({', '.join(distinct_users[:5])}) within {window_min} minutes. "
                            f"This pattern is consistent with password spraying or account enumeration."
                        ),
                        recommendations=[
                            f"Review all authentication activity originating from {ip}.",
                            "Check whether any of the targeted accounts are default or privileged usernames.",
                            "Enable rate-limiting or CAPTCHA challenges for authentication endpoints.",
                        ],
                        matching_event_count=len(win),
                        first_seen=_iso(win[0][0]),
                        last_seen=_iso(win[-1][0]),
                        related_event_ids=[int(e["id"]) for _, e in win if e.get("id") is not None],
                    )
                )
                left = right
                user_counts.clear()
            else:
                u_left = timed[left][1].get("username")
                if u_left:
                    u_key = str(u_left)
                    user_counts[u_key] -= 1
                    if user_counts[u_key] <= 0:
                        del user_counts[u_key]
                left += 1
    return alerts

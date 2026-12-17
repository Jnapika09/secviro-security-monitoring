"""Automated test suite for LogWatch (compatible with pytest and python3 -m unittest)."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.detection.engine import run_detection_engine  # noqa: E402
from app.parsers.log_parser import parse_log_content, parse_log_line  # noqa: E402
import cli_bridge  # noqa: E402


class TestLogParsing(unittest.TestCase):
    def test_standard_app_logs(self):
        e1 = parse_log_line("2026-12-17 10:20:30 INFO User admin logged in from 192.168.1.10", "app.log")
        self.assertIsNotNone(e1)
        self.assertEqual(e1.username, "admin")
        self.assertEqual(e1.source_ip, "192.168.1.10")
        self.assertEqual(e1.event_type, "admin_access")
        self.assertTrue(e1.is_structured)

        e2 = parse_log_line("2026-12-17 10:22:10 WARNING Failed login for user maya from 203.0.113.10", "app.log")
        self.assertIsNotNone(e2)
        self.assertEqual(e2.username, "maya")
        self.assertEqual(e2.source_ip, "203.0.113.10")
        self.assertEqual(e2.event_type, "login_failed")

        e3 = parse_log_line("2026-12-17 10:25:00 INFO User rose logged out from 192.168.1.12", "app.log")
        self.assertIsNotNone(e3)
        self.assertEqual(e3.event_type, "logout")

    def test_json_and_syslog_formats(self):
        j = parse_log_line(
            '{"timestamp":"2026-12-17T11:00:00Z","level":"ERROR","user":"svc","ip":"198.51.100.4","message":"Unauthorized access to /admin"}',
            "json.log",
        )
        self.assertIsNotNone(j)
        self.assertEqual(j.event_type, "unauthorized_access")
        self.assertEqual(j.source_ip, "198.51.100.4")

        s = parse_log_line(
            "Dec 17 10:22:10 web01 sshd[4821]: Failed password for invalid user root from 203.0.113.99 port 51234 ssh2",
            "auth.log",
        )
        self.assertIsNotNone(s)
        self.assertEqual(s.event_type, "login_failed")
        self.assertEqual(s.source_ip, "203.0.113.99")

    def test_unstructured_line_preserved_without_inventing_fields(self):
        raw = "Malformed diagnostic blob without timestamp or user"
        ev = parse_log_line(raw, "weird.log")
        self.assertIsNotNone(ev)
        self.assertFalse(ev.is_structured)
        self.assertEqual(ev.event_type, "unstructured")
        self.assertIsNone(ev.timestamp)
        self.assertIsNone(ev.username)
        self.assertEqual(ev.raw_log, raw)


class TestThreatDetectionEngine(unittest.TestCase):
    def test_repeated_failed_logins_and_brute_force(self):
        lines = "\n".join(
            f"2026-12-17 10:0{i}:00 WARNING Failed login for user admin from 203.0.113.55"
            for i in range(6)
        )
        parsed, _, _ = parse_log_content(lines, "auth.log")
        events = [{"id": idx + 1, **p.to_dict()} for idx, p in enumerate(parsed)]
        alerts = run_detection_engine(events, {"failed_login_threshold": 5, "failed_login_window_minutes": 10})
        rules = {a.detection_rule for a in alerts}
        self.assertIn("Repeated Failed Login Attempts", rules)

    def test_brute_force_and_multi_account(self):
        lines = [
            "2026-12-17 10:00:10 ERROR Authentication failed for user alice from 198.51.100.20",
            "2026-12-17 10:00:20 ERROR Authentication failed for user bob from 198.51.100.20",
            "2026-12-17 10:00:30 ERROR Authentication failed for user carol from 198.51.100.20",
            "2026-12-17 10:00:40 ERROR Authentication failed for user dave from 198.51.100.20",
            "2026-12-17 10:00:50 ERROR Authentication failed for user eve from 198.51.100.20",
            "2026-12-17 10:01:00 ERROR Authentication failed for user frank from 198.51.100.20",
            "2026-12-17 10:01:10 ERROR Authentication failed for user grace from 198.51.100.20",
            "2026-12-17 10:01:20 ERROR Authentication failed for user heidi from 198.51.100.20",
        ]
        parsed, _, _ = parse_log_content("\n".join(lines), "auth.log")
        events = [{"id": idx + 1, **p.to_dict()} for idx, p in enumerate(parsed)]
        alerts = run_detection_engine(events)
        rules = {a.detection_rule for a in alerts}
        self.assertIn("Possible Brute-Force Activity", rules)
        self.assertIn("Multiple Accounts Targeted", rules)


class TestEndToEndBridgeAndIsolation(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "test_logwatch.db")
        os.environ["LOGWATCH_SQLITE_PATH"] = self.db_path
        os.environ["LOGWATCH_RUNTIME_JWT_SECRET"] = "test_secret_key_for_unit_tests_only_12345"

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_auth_upload_alerts_reports_and_user_isolation(self):
        # 1. Register User A
        s, res_a = cli_bridge.handle_action(
            "register",
            {"name": "Alice Analyst", "email": "alice@example.com", "password": "Password123!"},
        )
        self.assertEqual(s, 201)
        token_a = res_a["access_token"]

        # Duplicate registration rejected
        s_dup, _ = cli_bridge.handle_action(
            "register",
            {"name": "Alice Two", "email": "alice@example.com", "password": "Password123!"},
        )
        self.assertEqual(s_dup, 409)

        # Login works and /me works
        s_login, res_login = cli_bridge.handle_action(
            "login", {"email": "alice@example.com", "password": "Password123!"}
        )
        self.assertEqual(s_login, 200)
        s_me, res_me = cli_bridge.handle_action("me", {}, token_a)
        self.assertEqual(s_me, 200)
        self.assertEqual(res_me["email"], "alice@example.com")

        # Invalid extension rejected
        s_bad, _ = cli_bridge.handle_action(
            "upload_log", {"filename": "malware.exe", "content": "bad", "file_size": 3}, token_a
        )
        self.assertEqual(s_bad, 400)

        # Valid upload triggers parser + detection rules
        sample_log = "\n".join(
            [
                "2026-12-17 10:00:01 WARNING Failed login for user admin from 203.0.113.10",
                "2026-12-17 10:00:10 WARNING Failed login for user admin from 203.0.113.10",
                "2026-12-17 10:00:20 WARNING Failed login for user admin from 203.0.113.10",
                "2026-12-17 10:00:30 WARNING Failed login for user admin from 203.0.113.10",
                "2026-12-17 10:00:40 WARNING Failed login for user admin from 203.0.113.10",
                "2026-12-17 10:01:00 WARNING Permission changed for user svc to role admin from 10.0.0.2",
            ]
        )
        s_up, res_up = cli_bridge.handle_action(
            "upload_log",
            {"filename": "prod.log", "content": sample_log, "file_size": len(sample_log)},
            token_a,
        )
        self.assertEqual(s_up, 201)
        self.assertEqual(res_up["processed_lines"], 6)
        self.assertGreaterEqual(res_up["alerts_generated"], 2)

        # List alerts & update status
        s_al, res_al = cli_bridge.handle_action("list_alerts", {}, token_a)
        self.assertEqual(s_al, 200)
        alert_id = res_al["alerts"][0]["id"]

        s_patch, res_patch = cli_bridge.handle_action(
            "update_alert_status", {"alert_id": alert_id, "status": "Investigating"}, token_a
        )
        self.assertEqual(s_patch, 200)
        self.assertEqual(res_patch["alert"]["status"], "Investigating")

        # Database health and schema migration verification
        s_health, res_health = cli_bridge.handle_action("health", {})
        self.assertEqual(s_health, 200)
        self.assertEqual(res_health["database"], "connected")
        self.assertGreaterEqual(res_health["migration_version"], 2)

        # Incident note persistence & settings persistence
        s_note, res_note = cli_bridge.handle_action(
            "add_alert_note", {"alert_id": alert_id, "note": "Verified IP belongs to external scanner."}, token_a
        )
        self.assertEqual(s_note, 201)
        self.assertEqual(res_note["note"]["note"], "Verified IP belongs to external scanner.")

        s_set, res_set = cli_bridge.handle_action(
            "update_settings",
            {"name": "Alice Lead", "detection_thresholds": {"failed_login_threshold": 3}},
            token_a,
        )
        self.assertEqual(s_set, 200)
        self.assertEqual(res_set["detection_thresholds"]["failed_login_threshold"], 3)

        # Re-query alert & settings (simulating fresh connection/session) to verify persistence
        s_al_detail, res_al_detail = cli_bridge.handle_action("get_alert", {"alert_id": alert_id}, token_a)
        self.assertEqual(s_al_detail, 200)
        self.assertEqual(len(res_al_detail["notes"]), 1)

        s_get_set, res_get_set = cli_bridge.handle_action("get_settings", {}, token_a)
        self.assertEqual(s_get_set, 200)
        self.assertEqual(res_get_set["user"]["name"], "Alice Lead")
        self.assertEqual(res_get_set["detection_thresholds"]["failed_login_threshold"], 3)

        # Reports & CSV export
        s_rep, res_rep = cli_bridge.handle_action("reports_summary", {}, token_a)
        self.assertEqual(s_rep, 200)
        self.assertEqual(res_rep["total_events"], 6)

        s_csv, res_csv = cli_bridge.handle_action("reports_export", {}, token_a)
        self.assertEqual(s_csv, 200)
        self.assertIn("Detection Rule", res_csv["csv"])

        # User B isolation check
        _, res_b = cli_bridge.handle_action(
            "register",
            {"name": "Bob Reviewer", "email": "bob@example.com", "password": "Password123!"},
        )
        token_b = res_b["access_token"]

        s_b_logs, res_b_logs = cli_bridge.handle_action("list_logs", {}, token_b)
        self.assertEqual(s_b_logs, 200)
        self.assertEqual(res_b_logs["total"], 0)

        s_b_alert, _ = cli_bridge.handle_action("get_alert", {"alert_id": alert_id}, token_b)
        self.assertEqual(s_b_alert, 404)

        s_b_note, _ = cli_bridge.handle_action(
            "add_alert_note", {"alert_id": alert_id, "note": "Unauthorized note"}, token_b
        )
        self.assertEqual(s_b_note, 404)


if __name__ == "__main__":
    unittest.main()

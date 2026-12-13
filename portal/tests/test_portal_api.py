"""Comprehensive backend tests for Proactive IT Monitoring Portal API."""

from contextlib import contextmanager
from datetime import datetime, timezone
from decimal import Decimal
import json
import os
import sys
import tempfile
import unittest

from fastapi.testclient import TestClient

PORTAL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PORTAL_DIR not in sys.path:
    sys.path.insert(0, PORTAL_DIR)

from app.config import AuthConfig, DatabaseConfig, EnvironmentConfig, MonitoringConfig, PortalConfig, load_config
from app.main import create_app
from app.win_auth import AuthError, WindowsAdAuthProvider


class FakeCursor:
    """Mock psycopg2 RealDictCursor that captures parameterized SQL and returns canned rows."""

    def __init__(self, state: dict) -> None:
        self._state = state
        self._last_rows = []
        self._idx = 0

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, query: str, params=None) -> None:
        self._state["queries"].append((query, params))
        q = " ".join(query.split())
        now = datetime(2026, 12, 8, 10, 50, 0, tzinfo=timezone.utc)

        if "FROM monitored_devices;" in q and "COUNT(*)" in q:
            self._last_rows = [{
                "total_devices": 3, "enabled_devices": 3,
                "healthy": 2, "warning": 1, "critical": 0,
                "offline_or_unreachable": 0, "offline": 0, "winrm_issue": 0, "unknown": 0,
            }]
        elif "FROM monitoring_incidents;" in q and "COUNT(*)" in q:
            self._last_rows = [{
                "open_count": 1, "acknowledged_count": 0,
                "resolved_24h": 1, "critical_open": 0, "warning_open": 1,
            }]
        elif "FROM monitor_runs WHERE status IN ('success', 'partial')" in q:
            self._last_rows = [{
                "id": 5, "started_at": now, "finished_at": now,
                "status": "success", "devices_checked": 3, "incidents_opened": 0,
                "duration_ms": 6763, "host_name": "MON-SERVER", "error_message": None,
                "minutes_ago": Decimal("1.50"),
            }]
        elif "FROM monitor_runs ORDER BY started_at DESC" in q:
            self._last_rows = [{
                "id": 5, "started_at": now, "finished_at": now,
                "status": "success", "devices_checked": 3, "incidents_opened": 0,
                "duration_ms": 6763, "host_name": "MON-SERVER", "error_message": None,
            }]
        elif q == "SELECT NOW() AS server_time;":
            self._last_rows = [{"server_time": now}]
        elif "SELECT DISTINCT department FROM monitored_devices" in q:
            self._last_rows = [{"department": "IT"}]
        elif "SELECT DISTINCT device_type FROM monitored_devices" in q:
            self._last_rows = [{"device_type": "dc"}, {"device_type": "server"}, {"device_type": "workstation"}]
        elif "SELECT DISTINCT last_status FROM monitored_devices" in q:
            self._last_rows = [{"last_status": "healthy"}, {"last_status": "warning"}]
        elif "SELECT COUNT(*) AS total FROM monitored_devices d" in q:
            self._last_rows = [{"total": 1}]
        elif "WITH latest_metrics AS" in q:
            self._last_rows = [{
                "id": 3, "computer_name": "WORKSTATION-01", "fqdn": "WORKSTATION-01.corp.example.com",
                "department": "IT", "ip_address": "10.0.0.21", "device_type": "workstation",
                "os_name": "Windows 11 Pro", "is_enabled": True, "shift_aware": True,
                "last_status": "warning", "last_seen_at": now, "updated_at": now,
                "sampled_at": now, "ping_ok": False, "winrm_ok": True,
                "cpu_pct": Decimal("3.70"), "ram_used_pct": Decimal("53.90"),
                "c_disk_used_pct": Decimal("88.20"), "spooler_status": "Running",
                "spooler_job_count": 0, "service_issues": [], "raw_error": None,
                "open_incident_count": 1,
            }]
        elif "FROM monitored_devices WHERE id = %s;" in q:
            dev_id = params[0]
            if dev_id == 999:
                self._last_rows = []
            else:
                self._last_rows = [{
                    "id": dev_id, "computer_name": "WORKSTATION-01", "fqdn": "WORKSTATION-01.corp.example.com",
                    "department": "IT", "ip_address": "10.0.0.21", "device_type": "workstation",
                    "os_name": "Windows 11 Pro", "is_enabled": True, "shift_aware": True,
                    "last_status": "warning", "last_seen_at": now, "notes": "Pilot",
                    "created_at": now, "updated_at": now,
                }]
        elif "FROM device_metrics WHERE device_id = %s AND sampled_at" in q and "AVG(" in q:
            self._last_rows = [{
                "total_samples": 10, "ping_ok_count": 0, "winrm_ok_count": 10,
                "avg_cpu_pct": Decimal("4.1"), "avg_ram_used_pct": Decimal("54.2"),
                "avg_disk_used_pct": Decimal("88.2"),
            }]
        elif "FROM device_metrics WHERE device_id = %s" in q:
            self._last_rows = [{
                "sampled_at": now, "ping_ok": False, "winrm_ok": True,
                "cpu_pct": Decimal("3.70"), "ram_used_pct": Decimal("53.90"),
                "c_disk_used_pct": Decimal("88.20"), "spooler_status": "Running",
                "spooler_job_count": 0, "service_issues": [], "raw_error": None,
            }]
        elif "FROM monitoring_incidents WHERE device_id = %s" in q:
            self._last_rows = [{
                "id": 2, "device_id": 3, "incident_type": "disk_high",
                "severity": "warning", "status": "open", "summary": "C: drive is at 88.2% capacity.",
                "details": {"c_disk_used_pct": 88.2}, "first_detected_at": now,
                "last_detected_at": now, "resolved_at": None, "acknowledged_at": None,
                "acknowledged_by": None, "resolved_by": None, "resolution_notes": None,
                "occurrence_count": 3,
            }]
        elif "FROM remediation_logs WHERE device_id = %s" in q:
            self._last_rows = [{
                "id": 1, "incident_id": 1, "device_id": 3,
                "remediation_id": "REM-SVC-START-SPOOLER",
                "action_name": "start_service", "target_name": "Spooler",
                "status": "succeeded", "description": "Start stopped Print Spooler service",
                "execution_result": "Start-Service completed",
                "verification_result": "Verified: 'Spooler' Status=Running",
                "failure_reason": None, "is_dry_run": False,
                "success": True, "result_message": "Verified Running", "duration_ms": 842,
                "executed_at": now,
            }]
        elif "SELECT COUNT(*) AS total FROM monitoring_incidents mi" in q:
            self._last_rows = [{"total": 1}]
        elif "FROM monitoring_incidents mi JOIN monitored_devices md" in q:
            self._last_rows = [{
                "id": 2, "device_id": 3, "computer_name": "WORKSTATION-01", "department": "IT",
                "device_type": "workstation", "incident_type": "disk_high", "severity": "warning",
                "status": "open", "summary": "C: drive is at 88.2% capacity.",
                "details": {"c_disk_used_pct": 88.2}, "first_detected_at": now,
                "last_detected_at": now, "resolved_at": None, "acknowledged_at": None,
                "acknowledged_by": None, "resolved_by": None, "resolution_notes": None,
                "occurrence_count": 3,
            }]
        elif "SELECT id, status FROM monitoring_incidents WHERE id = %s;" in q:
            inc_id = params[0]
            if inc_id == 999:
                self._last_rows = []
            elif inc_id == 77:
                self._last_rows = [{"id": 77, "status": "resolved"}]
            else:
                self._last_rows = [{"id": inc_id, "status": self._state["inc_status"]}]
        elif "UPDATE monitoring_incidents SET status = 'acknowledged'" in q:
            self._state["inc_status"] = "acknowledged"
            self._last_rows = [{
                "id": params[2], "device_id": 3, "incident_type": "disk_high",
                "severity": "warning", "status": "acknowledged",
                "summary": "C: drive is at 88.2% capacity.", "acknowledged_at": now,
                "acknowledged_by": params[0], "resolved_at": None,
                "resolved_by": None, "resolution_notes": params[1],
            }]
        elif "UPDATE monitoring_incidents SET status = 'resolved'" in q:
            self._state["inc_status"] = "resolved"
            self._last_rows = [{
                "id": params[2], "device_id": 3, "incident_type": "disk_high",
                "severity": "warning", "status": "resolved",
                "summary": "C: drive is at 88.2% capacity.", "acknowledged_at": now,
                "acknowledged_by": "adminuser", "resolved_at": now,
                "resolved_by": params[0], "resolution_notes": params[1],
            }]
        elif "DELETE FROM monitoring_incidents WHERE id = ANY(%s)" in q:
            if self._state.get("deny_incident_delete"):
                class _FakePrivErr(Exception):
                    pgcode = "42501"
                raise _FakePrivErr("permission denied for table monitoring_incidents")
            req_ids = params[0] if params else []
            existing = self._state.get("deletable_incident_ids", {2, 5, 8})
            deleted = [i for i in req_ids if i in existing]
            self._state["deleted_incidents"].extend(deleted)
            self._last_rows = [{"id": i} for i in deleted]
        elif "FROM information_schema.columns" in q and "remediation_logs" in q:
            self._last_rows = [{"col_count": 0 if self._state.get("legacy_schema") else 4}]
        elif "FROM information_schema.tables" in q and "remediation_policies" in q:
            self._last_rows = [{"tbl_count": 0 if self._state.get("legacy_schema") else 2}]
        elif "FROM monitoring_settings WHERE setting_key = 'remediation_enabled'" in q:
            self._last_rows = [{"setting_value": "false"}]
        elif "FROM remediation_policies ORDER BY policy_id" in q:
            self._last_rows = [
                {
                    "policy_id": "REM-MON-STALE-LOCK-RECOVERY",
                    "name": "Stale Remediation Lock Recovery",
                    "description": "Recover stale locks",
                    "safety_classification": "APPROVED_AUTONOMOUS",
                    "is_enabled": True, "can_authorize": True, "target_scope": "monitoring_engine",
                    "eligible_device_types": ["monitoring_engine"],
                    "trigger_conditions": "stale running", "prerequisites": "db",
                    "cooldown_minutes": 5, "max_attempts_per_incident": 1, "timeout_seconds": 15,
                    "rollback_behavior": "safe", "policy_version": "1.0",
                    "approved_by": "Phase 9", "approved_at": now, "updated_by": None, "updated_at": now,
                },
                {
                    "policy_id": "REM-SVC-START-SPOOLER",
                    "name": "Start Stopped Print Spooler Service",
                    "description": "Start stopped Spooler",
                    "safety_classification": self._state.get("spooler_cls", "DISABLED_PENDING_REVIEW"),
                    "is_enabled": self._state.get("spooler_enabled", False),
                    "can_authorize": True, "target_scope": "client_device",
                    "eligible_device_types": ["workstation", "laptop"],
                    "trigger_conditions": "spooler stopped", "prerequisites": "client",
                    "cooldown_minutes": 30, "max_attempts_per_incident": 1, "timeout_seconds": 15,
                    "rollback_behavior": "manual stop", "policy_version": "1.0",
                    "approved_by": None, "approved_at": None, "updated_by": None, "updated_at": now,
                },
            ]
        elif "FROM remediation_policy_audit" in q:
            self._last_rows = list(self._state.get("policy_audit", []))
        elif "SELECT safety_classification, is_enabled FROM remediation_policies WHERE policy_id = %s;" in q:
            pid = params[0]
            if pid == "REM-SVC-START-SPOOLER":
                self._last_rows = [{
                    "safety_classification": self._state.get("spooler_cls", "DISABLED_PENDING_REVIEW"),
                    "is_enabled": self._state.get("spooler_enabled", False),
                }]
            elif pid in {
                "PROHIB-PROC-TERMINATE", "PROHIB-WU-CACHE-RESET", "PROHIB-TIME-SERVICE-MUTATION", "PROHIB-GPO-REMOTE-REFRESH",
                "DIAG-DISK-PRESSURE", "DIAG-WU-CACHE-HEALTH", "DIAG-TIME-SYNC-SKEW"
            }:
                cls = "PROHIBITED" if pid.startswith("PROHIB") else "DIAGNOSTIC_ONLY"
                self._last_rows = [{"safety_classification": cls, "is_enabled": False}]
            else:
                self._last_rows = []
        elif "FROM remediation_policies WHERE policy_id = %s;" in q:
            pid = params[0]
            if pid == "REM-SVC-START-SPOOLER":
                self._last_rows = [{
                    "policy_id": "REM-SVC-START-SPOOLER",
                    "safety_classification": self._state.get("spooler_cls", "DISABLED_PENDING_REVIEW"),
                    "is_enabled": self._state.get("spooler_enabled", False),
                    "can_authorize": True, "target_scope": "client_device",
                }]
            else:
                self._last_rows = []
        elif "UPDATE remediation_policies SET safety_classification" in q:
            self._state["spooler_cls"] = params[0]
            self._state["spooler_enabled"] = ("is_enabled = TRUE" in q)
            self._last_rows = [{
                "policy_id": "REM-SVC-START-SPOOLER",
                "name": "Start Stopped Print Spooler Service",
                "description": "Start stopped Spooler",
                "safety_classification": self._state["spooler_cls"],
                "is_enabled": self._state["spooler_enabled"],
                "can_authorize": True, "target_scope": "client_device",
                "eligible_device_types": ["workstation", "laptop"],
                "trigger_conditions": "spooler stopped", "prerequisites": "client",
                "cooldown_minutes": 30, "max_attempts_per_incident": 1, "timeout_seconds": 15,
                "rollback_behavior": "manual stop", "policy_version": "1.0",
                "approved_by": "adminuser", "approved_at": now, "updated_by": "adminuser", "updated_at": now,
            }]
        elif "INSERT INTO remediation_policy_audit" in q:
            if "'blocked_tamper'" in q:
                action_val = "blocked_tamper"
            elif "'blocked_unauthorized'" in q:
                action_val = "blocked_unauthorized"
            else:
                action_val = params[1]
            self._state.setdefault("policy_audit", []).append({
                "id": len(self._state.get("policy_audit", [])) + 1,
                "policy_id": params[0],
                "action": action_val,
                "changed_by": params[-2],
                "notes": params[-1],
                "changed_at": now,
            })
            self._last_rows = []
        elif "COUNT(*) AS total_attempts" in q and "FROM remediation_logs" in q:
            self._last_rows = [{
                "total_attempts": 2,
                "automatic_executions": 2,
                "succeeded_count": 1,
                "failed_only_count": 0,
                "failed_count": 0,
                "verification_failed_count": 0,
                "skipped_only_count": 0,
                "blocked_only_count": 1,
                "skipped_or_blocked_count": 1,
                "dry_run_count": 0,
                "latest_activity_at": now,
            }]
        elif "GROUP BY COALESCE(remediation_id, action_name)" in q or "GROUP BY action_name" in q:
            self._last_rows = [{"remediation_id": "REM-SVC-START-SPOOLER", "total_count": 1, "succeeded_count": 1}]
        elif "SELECT COUNT(*) AS total FROM remediation_logs rl" in q:
            self._last_rows = [{"total": 1}]
        elif "FROM remediation_logs rl LEFT JOIN monitored_devices md" in q:
            self._last_rows = [{
                "id": 1, "incident_id": 1, "device_id": 3, "computer_name": "WORKSTATION-01",
                "department": "IT", "remediation_id": "REM-SVC-START-SPOOLER",
                "action_name": "start_service", "target_name": "Spooler",
                "status": "succeeded", "description": "Start stopped Print Spooler service",
                "execution_result": "Start-Service completed",
                "verification_result": "Verified: 'Spooler' Status=Running",
                "failure_reason": None, "is_dry_run": False,
                "success": True, "result_message": "Verified Running", "duration_ms": 842,
                "executed_at": now,
            }]
        elif "to_timestamp(FLOOR(EXTRACT(EPOCH FROM dm.sampled_at)" in q:
            self._last_rows = [{
                "bucket": now, "avg_cpu_pct": Decimal("4.5"), "max_cpu_pct": Decimal("10.0"),
                "avg_ram_used_pct": Decimal("38.0"), "max_ram_used_pct": Decimal("55.2"),
                "avg_disk_used_pct": Decimal("40.5"), "max_disk_used_pct": Decimal("88.2"),
                "ping_availability_pct": Decimal("66.7"), "winrm_availability_pct": Decimal("100.0"),
                "sample_count": 3,
            }]
        elif "GROUP BY md.id, md.computer_name, md.department, md.device_type" in q:
            self._last_rows = [{
                "device_id": 3, "computer_name": "WORKSTATION-01", "department": "IT",
                "device_type": "workstation", "avg_cpu_pct": Decimal("3.7"),
                "max_cpu_pct": Decimal("4.1"), "avg_ram_used_pct": Decimal("53.9"),
                "avg_disk_used_pct": Decimal("88.2"), "availability_pct": Decimal("100.0"),
                "sample_count": 5,
            }]
        else:
            self._last_rows = []
        self._idx = 0

    def fetchone(self):
        if self._idx < len(self._last_rows):
            row = self._last_rows[self._idx]
            self._idx += 1
            return row
        return None

    def fetchall(self):
        rows = self._last_rows[self._idx:]
        self._idx = len(self._last_rows)
        return rows


class FakeConnection:
    def __init__(self, state: dict) -> None:
        self._state = state
        self.closed = False

    def cursor(self):
        return FakeCursor(self._state)

    def commit(self):
        pass

    def rollback(self):
        pass


class FakeDbManager:
    def __init__(self) -> None:
        self.state = {"queries": [], "inc_status": "open"}

    @contextmanager
    def connection(self):
        yield FakeConnection(self.state)

    def close(self):
        pass


def _make_test_config() -> PortalConfig:
    return PortalConfig(
        environment=EnvironmentConfig("Proactive IT", "CORP", "corp.example.com", "127.0.0.1", 8080),
        database=DatabaseConfig("127.0.0.1", 5432, "proactive_monitor", "itmonitor_portal", "UNUSED", "", 5, 10000),
        auth=AuthConfig(
            require_auth=True,
            allowed_ad_groups=["GRP_ITMonitor_Users", "Domain Admins"],
            allowed_users=[],
            denied_users=["svc_itmonitor", "guest"],
            session_secret_env_var="UNUSED",
            session_secret_dpapi_file="",
            session_ttl_minutes=60,
            cookie_name="proactive_mon_session",
            cookie_secure=False,
            max_failed_logins=3,
            lockout_window_seconds=300,
        ),
        monitoring=MonitoringConfig(stale_threshold_minutes=10),
        _session_secret=b"test-only-32-byte-signing-secret!",
    )


def _fake_logon(username: str, domain: str, password: str):
    if username == "adminuser" and password == "CorrectPass!":
        return ["CORP\\Domain Users", "CORP\\Domain Admins"]
    if username == "itviewer" and password == "CorrectPass!":
        return ["CORP\\Domain Users", "CORP\\GRP_ITMonitor_Users"]
    if username == "regularuser" and password == "CorrectPass!":
        return ["CORP\\Domain Users", "CORP\\Production"]
    if username == "svc_itmonitor" and password == "CorrectPass!":
        return ["CORP\\Domain Users"]
    raise AuthError("Invalid username or password.", status_code=401)


class PortalApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = _make_test_config()
        self.db = FakeDbManager()
        self.auth = WindowsAdAuthProvider(self.cfg, logon_fn=_fake_logon)
        self.app = create_app(config=self.cfg, db_manager=self.db, auth_provider=self.auth)
        self.client = TestClient(self.app)

    def _login_it(self) -> str:
        res = self.client.post("/api/auth/login", json={"username": "CORP\\adminuser", "password": "CorrectPass!"})
        self.assertEqual(res.status_code, 200)
        return res.json()["csrf_token"]

    def test_health_is_minimal_and_unauthenticated(self):
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json(), {"status": "ok", "service": "proactive-monitor-portal"})
        self.assertEqual(res.headers["X-Frame-Options"], "DENY")
        self.assertEqual(res.headers["X-Content-Type-Options"], "nosniff")

    def test_static_frontend_assets_served(self):
        idx = self.client.get("/")
        self.assertEqual(idx.status_code, 200)
        self.assertIn("Proactive IT", idx.text)
        css = self.client.get("/static/css/app.css")
        self.assertEqual(css.status_code, 200)
        js = self.client.get("/static/js/app.js")
        self.assertEqual(js.status_code, 200)
        logo = self.client.get("/static/assets/logo.svg")
        self.assertEqual(logo.status_code, 200)

    def test_open_lan_mode_when_require_auth_false(self):
        cfg = _make_test_config()
        cfg.auth = AuthConfig(
            require_auth=False,
            allowed_ad_groups=cfg.auth.allowed_ad_groups,
            allowed_users=cfg.auth.allowed_users,
            denied_users=cfg.auth.denied_users,
            session_secret_env_var=cfg.auth.session_secret_env_var,
            session_secret_dpapi_file=cfg.auth.session_secret_dpapi_file,
            session_ttl_minutes=cfg.auth.session_ttl_minutes,
            cookie_name=cfg.auth.cookie_name,
            cookie_secure=cfg.auth.cookie_secure,
            max_failed_logins=cfg.auth.max_failed_logins,
            lockout_window_seconds=cfg.auth.lockout_window_seconds,
        )
        open_app = create_app(config=cfg, db_manager=FakeDbManager(), auth_provider=WindowsAdAuthProvider(cfg, logon_fn=_fake_logon))
        open_client = TestClient(open_app)
        me = open_client.get("/api/auth/me")
        self.assertEqual(me.status_code, 200)
        self.assertFalse(me.json()["auth_required"])
        ov = open_client.get("/api/overview")
        self.assertEqual(ov.status_code, 200)

    def test_protected_endpoints_reject_unauthenticated_requests(self):
        for path in [
            "/api/auth/me",
            "/api/overview",
            "/api/devices",
            "/api/devices/filters",
            "/api/devices/3",
            "/api/incidents",
            "/api/remediations",
            "/api/performance",
        ]:
            res = self.client.get(path)
            self.assertEqual(res.status_code, 401, f"Expected 401 on {path}, got {res.status_code}")

    def test_non_it_and_service_account_are_rejected(self):
        r1 = self.client.post("/api/auth/login", json={"username": "regularuser@corp.example.com", "password": "CorrectPass!"})
        self.assertEqual(r1.status_code, 403)

        r2 = self.client.post("/api/auth/login", json={"username": "svc_itmonitor", "password": "CorrectPass!"})
        self.assertEqual(r2.status_code, 403)

        r3 = self.client.post("/api/auth/login", json={"username": "OTHER\\adminuser", "password": "CorrectPass!"})
        self.assertEqual(r3.status_code, 401)

    def test_rate_limiter_blocks_repeated_bad_logins(self):
        for _ in range(3):
            r = self.client.post("/api/auth/login", json={"username": "adminuser", "password": "Wrong"})
            self.assertEqual(r.status_code, 401)
        r4 = self.client.post("/api/auth/login", json={"username": "adminuser", "password": "Wrong"})
        self.assertEqual(r4.status_code, 429)

    def test_overview_devices_incidents_remediations_performance(self):
        csrf = self._login_it()
        self.assertTrue(csrf)

        ov = self.client.get("/api/overview")
        self.assertEqual(ov.status_code, 200)
        ov_data = ov.json()
        self.assertEqual(ov_data["devices"]["total"], 3)
        self.assertEqual(ov_data["engine"]["status"], "healthy")
        self.assertFalse(ov_data["engine"]["is_stale"])

        devs = self.client.get("/api/devices?search=WORKSTATION-01&connectivity=winrm_ok&active_incidents_only=true&sort_by=c_disk_used_pct&sort_dir=desc")
        self.assertEqual(devs.status_code, 200)
        self.assertEqual(devs.json()["items"][0]["computer_name"], "WORKSTATION-01")
        self.assertEqual(devs.json()["items"][0]["c_disk_used_pct"], 88.2)

        bad_sort = self.client.get("/api/devices?sort_by=id;DROP TABLE")
        self.assertEqual(bad_sort.status_code, 400)

        det = self.client.get("/api/devices/3?hours=24")
        self.assertEqual(det.status_code, 200)
        self.assertEqual(det.json()["connectivity_summary"]["winrm_ok_pct"], 100.0)
        self.assertEqual(det.json()["remediations"][0]["status"], "succeeded")
        self.assertEqual(det.json()["remediations"][0]["remediation_id"], "REM-SVC-START-SPOOLER")

        not_found = self.client.get("/api/devices/999")
        self.assertEqual(not_found.status_code, 404)

        incs = self.client.get("/api/incidents?status=open&department=IT")
        self.assertEqual(incs.status_code, 200)
        self.assertEqual(incs.json()["items"][0]["incident_type"], "disk_high")

        rems = self.client.get("/api/remediations?status=succeeded")
        self.assertEqual(rems.status_code, 200)
        rem_json = rems.json()
        self.assertEqual(rem_json["items"][0]["target_name"], "Spooler")
        self.assertEqual(rem_json["items"][0]["status"], "succeeded")
        self.assertEqual(rem_json["summary"]["total_attempts"], 2)
        self.assertEqual(rem_json["summary"]["succeeded"], 1)
        self.assertEqual(rem_json["summary"]["skipped_or_blocked"], 1)

        # Confirm portal exposes no remediation execution endpoint
        bad_trigger = self.client.post("/api/remediations/1/execute", headers={"X-CSRF-Token": csrf})
        self.assertEqual(bad_trigger.status_code, 404)

        perf = self.client.get("/api/performance?hours=24")
        self.assertEqual(perf.status_code, 200)
        self.assertEqual(perf.json()["bucket_minutes"], 15)
        self.assertEqual(len(perf.json()["series"]), 1)

    def test_csrf_and_incident_state_transitions(self):
        csrf = self._login_it()

        # Missing CSRF -> 403
        no_csrf = self.client.post("/api/incidents/2/acknowledge", json={"notes": "Investigating"})
        self.assertEqual(no_csrf.status_code, 403)

        # Acknowledge with CSRF -> 200
        ack = self.client.post(
            "/api/incidents/2/acknowledge",
            headers={"X-CSRF-Token": csrf},
            json={"notes": "Investigating disk cleanup"},
        )
        self.assertEqual(ack.status_code, 200)
        self.assertEqual(ack.json()["incident"]["status"], "acknowledged")
        self.assertEqual(ack.json()["incident"]["acknowledged_by"], "adminuser")

        # Duplicate acknowledge -> 409
        ack2 = self.client.post(
            "/api/incidents/2/acknowledge",
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(ack2.status_code, 409)

        # Resolve with CSRF -> 200
        res = self.client.post(
            "/api/incidents/2/resolve",
            headers={"X-CSRF-Token": csrf},
            json={"notes": "Cleaned temp files"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["incident"]["status"], "resolved")

        # Already resolved -> 409
        res2 = self.client.post("/api/incidents/77/resolve", headers={"X-CSRF-Token": csrf})
        self.assertEqual(res2.status_code, 409)

        # Logout clears session
        out = self.client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
        self.assertEqual(out.status_code, 200)
        self.assertEqual(self.client.get("/api/auth/me").status_code, 401)

    def test_bulk_delete_incidents(self):
        self.db.state["deleted_incidents"] = []
        csrf = self._login_it()

        # Missing CSRF -> 403
        no_csrf = self.client.post("/api/incidents/bulk-delete", json={"incident_ids": [2, 5]})
        self.assertEqual(no_csrf.status_code, 403)

        # Empty list -> 422
        empty = self.client.post(
            "/api/incidents/bulk-delete",
            headers={"X-CSRF-Token": csrf},
            json={"incident_ids": []},
        )
        self.assertEqual(empty.status_code, 422)

        # Non-positive ID -> 422
        bad_id = self.client.post(
            "/api/incidents/bulk-delete",
            headers={"X-CSRF-Token": csrf},
            json={"incident_ids": [2, 0]},
        )
        self.assertEqual(bad_id.status_code, 422)

        # Valid bulk delete deduplicates IDs and deletes matching incidents
        res = self.client.post(
            "/api/incidents/bulk-delete",
            headers={"X-CSRF-Token": csrf},
            json={"incident_ids": [2, 5, 2, 999]},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json(), {"deleted_ids": [2, 5], "deleted_count": 2})
        self.assertEqual(self.db.state["deleted_incidents"], [2, 5])

        # None found -> 404
        missing = self.client.post(
            "/api/incidents/bulk-delete",
            headers={"X-CSRF-Token": csrf},
            json={"incident_ids": [999]},
        )
        self.assertEqual(missing.status_code, 404)

        # Missing DB DELETE grant -> 503 with migration hint
        self.db.state["deny_incident_delete"] = True
        priv_err = self.client.post(
            "/api/incidents/bulk-delete",
            headers={"X-CSRF-Token": csrf},
            json={"incident_ids": [2]},
        )
        self.assertEqual(priv_err.status_code, 503)
        self.assertIn("009_portal_incident_delete.sql", priv_err.json()["detail"])

    def test_remediations_backward_compatible_with_001_schema(self):
        self.db.state["legacy_schema"] = True
        csrf = self._login_it()
        self.assertTrue(csrf)

        rems = self.client.get("/api/remediations?status=succeeded")
        self.assertEqual(rems.status_code, 200)
        self.assertEqual(rems.json()["items"][0]["status"], "succeeded")

        det = self.client.get("/api/devices/3?hours=24")
        self.assertEqual(det.status_code, 200)
        self.assertEqual(det.json()["remediations"][0]["status"], "succeeded")

    def test_phase9_policy_registry_authorization_and_tamper_protection(self):
        csrf = self._login_it()

        pols = self.client.get("/api/remediations/policies")
        self.assertEqual(pols.status_code, 200)
        pdata = pols.json()
        self.assertTrue(pdata["registry_valid"])
        self.assertTrue(pdata["policy_db_ready"])
        self.assertGreaterEqual(pdata["summary"]["prohibited"], 5)
        self.assertGreaterEqual(pdata["summary"]["diagnostic_only"], 4)

        # Toggle requires CSRF
        no_csrf = self.client.post("/api/remediations/policies/REM-SVC-START-SPOOLER/toggle", json={"enabled": True})
        self.assertEqual(no_csrf.status_code, 403)

        # Authorizing PROHIBITED or DIAGNOSTIC_ONLY policies is rejected (403) and tamper-audited
        bad_prohib = self.client.post(
            "/api/remediations/policies/PROHIB-PROC-TERMINATE/toggle",
            headers={"X-CSRF-Token": csrf},
            json={"enabled": True, "notes": "Tamper test"},
        )
        self.assertEqual(bad_prohib.status_code, 403)
        self.assertEqual(self.db.state["policy_audit"][-1]["action"], "blocked_tamper")

        bad_diag = self.client.post(
            "/api/remediations/policies/DIAG-DISK-PRESSURE/toggle",
            headers={"X-CSRF-Token": csrf},
            json={"enabled": True},
        )
        self.assertEqual(bad_diag.status_code, 403)
        self.assertEqual(self.db.state["policy_audit"][-1]["action"], "blocked_tamper")

        # Valid one-time authorization + disable on REM-SVC-START-SPOOLER succeeds and is audited
        auth_res = self.client.post(
            "/api/remediations/policies/REM-SVC-START-SPOOLER/toggle",
            headers={"X-CSRF-Token": csrf},
            json={"enabled": True, "notes": "Approved for workstations"},
        )
        self.assertEqual(auth_res.status_code, 200)
        self.assertEqual(auth_res.json()["action"], "authorized")
        self.assertEqual(auth_res.json()["policy"]["safety_classification"], "APPROVED_AUTONOMOUS")
        self.assertTrue(auth_res.json()["policy"]["is_enabled"])

        dis_res = self.client.post(
            "/api/remediations/policies/REM-SVC-START-SPOOLER/toggle",
            headers={"X-CSRF-Token": csrf},
            json={"enabled": False},
        )
        self.assertEqual(dis_res.status_code, 200)
        self.assertEqual(dis_res.json()["action"], "disabled")
        self.assertFalse(dis_res.json()["policy"]["is_enabled"])

        # Missing 006 tables returns 503 on toggle while still returning catalog on GET
        self.db.state["legacy_schema"] = True
        get_legacy = self.client.get("/api/remediations/policies")
        self.assertEqual(get_legacy.status_code, 200)
        self.assertFalse(get_legacy.json()["policy_db_ready"])
        tog_legacy = self.client.post(
            "/api/remediations/policies/REM-SVC-START-SPOOLER/toggle",
            headers={"X-CSRF-Token": csrf},
            json={"enabled": True},
        )
        self.assertEqual(tog_legacy.status_code, 503)

    def test_phase9_1_policy_authorization_enforced_when_require_auth_false(self):
        cfg = _make_test_config()
        cfg.auth = AuthConfig(
            require_auth=False,
            allowed_ad_groups=cfg.auth.allowed_ad_groups,
            allowed_users=cfg.auth.allowed_users,
            denied_users=cfg.auth.denied_users,
            session_secret_env_var=cfg.auth.session_secret_env_var,
            session_secret_dpapi_file=cfg.auth.session_secret_dpapi_file,
            session_ttl_minutes=cfg.auth.session_ttl_minutes,
            cookie_name=cfg.auth.cookie_name,
            cookie_secure=cfg.auth.cookie_secure,
            max_failed_logins=cfg.auth.max_failed_logins,
            lockout_window_seconds=cfg.auth.lockout_window_seconds,
            policy_admin_groups=["Domain Admins"],
            policy_admin_users=[],
            require_policy_admin_auth=True,
        )
        fake_db = FakeDbManager()
        open_app = create_app(config=cfg, db_manager=fake_db, auth_provider=WindowsAdAuthProvider(cfg, logon_fn=_fake_logon))
        open_client = TestClient(open_app)

        # 1. Read-only monitoring and policy catalog remain open for LAN viewers
        self.assertEqual(open_client.get("/api/overview").status_code, 200)
        pol_view = open_client.get("/api/remediations/policies")
        self.assertEqual(pol_view.status_code, 200)
        self.assertFalse(pol_view.json()["policy_admin_authenticated"])
        self.assertFalse(pol_view.json()["admin_authenticated"])

        # 2. Direct unauthenticated API call bypassing dashboard is REJECTED (401) & AUDITED
        anon_toggle = open_client.post(
            "/api/remediations/policies/REM-SVC-START-SPOOLER/toggle",
            json={"enabled": True, "notes": "Direct API bypass test"},
        )
        self.assertEqual(anon_toggle.status_code, 401)
        self.assertEqual(fake_db.state["policy_audit"][-1]["action"], "blocked_unauthorized")
        self.assertIn("unauthenticated:", fake_db.state["policy_audit"][-1]["changed_by"])
        self.assertFalse(fake_db.state.get("spooler_enabled", False))

        # 3. Signed-in non-admin IT viewer (GRP_ITMonitor_Users, not Domain Admins) is REJECTED (403) & AUDITED
        viewer_login = open_client.post("/api/auth/login", json={"username": "CORP\\itviewer", "password": "CorrectPass!"})
        self.assertEqual(viewer_login.status_code, 200)
        self.assertFalse(viewer_login.json()["is_policy_admin"])
        viewer_csrf = viewer_login.json()["csrf_token"]

        viewer_toggle = open_client.post(
            "/api/remediations/policies/REM-SVC-START-SPOOLER/toggle",
            headers={"X-CSRF-Token": viewer_csrf},
            json={"enabled": True},
        )
        self.assertEqual(viewer_toggle.status_code, 403)
        self.assertEqual(fake_db.state["policy_audit"][-1]["action"], "blocked_unauthorized")
        self.assertIn("itviewer@", fake_db.state["policy_audit"][-1]["changed_by"])
        self.assertFalse(fake_db.state.get("spooler_enabled", False))

        # 4. Authorized Policy Admin (adminuser / Domain Admins) with missing CSRF is REJECTED (403) & AUDITED
        admin_login = open_client.post("/api/auth/login", json={"username": "CORP\\adminuser", "password": "CorrectPass!"})
        self.assertEqual(admin_login.status_code, 200)
        self.assertTrue(admin_login.json()["is_policy_admin"])
        admin_csrf = admin_login.json()["csrf_token"]

        no_csrf = open_client.post(
            "/api/remediations/policies/REM-SVC-START-SPOOLER/toggle",
            json={"enabled": True},
        )
        self.assertEqual(no_csrf.status_code, 403)
        self.assertEqual(fake_db.state["policy_audit"][-1]["action"], "blocked_unauthorized")

        # 5. Authorized Policy Admin + valid CSRF authorizes policy without executing remediation immediately
        ok_res = open_client.post(
            "/api/remediations/policies/REM-SVC-START-SPOOLER/toggle",
            headers={"X-CSRF-Token": admin_csrf},
            json={"enabled": True, "notes": "Authorized by Policy Admin"},
        )
        self.assertEqual(ok_res.status_code, 200)
        self.assertEqual(ok_res.json()["action"], "authorized")
        self.assertTrue(fake_db.state["spooler_enabled"])
        self.assertEqual(fake_db.state["policy_audit"][-1]["action"], "authorized")
        self.assertEqual(fake_db.state["policy_audit"][-1]["changed_by"], "adminuser")

        # Confirm PROHIBITED still rejected (403) & tamper-audited even for Policy Admin
        prohib = open_client.post(
            "/api/remediations/policies/PROHIB-PROC-TERMINATE/toggle",
            headers={"X-CSRF-Token": admin_csrf},
            json={"enabled": True},
        )
        self.assertEqual(prohib.status_code, 403)
        self.assertEqual(fake_db.state["policy_audit"][-1]["action"], "blocked_tamper")

        # Disable & logout preserve clean state
        dis_res = open_client.post(
            "/api/remediations/policies/REM-SVC-START-SPOOLER/toggle",
            headers={"X-CSRF-Token": admin_csrf},
            json={"enabled": False},
        )
        self.assertEqual(dis_res.status_code, 200)
        self.assertFalse(fake_db.state["spooler_enabled"])
        out = open_client.post("/api/auth/logout", headers={"X-CSRF-Token": admin_csrf})
        self.assertEqual(out.status_code, 200)
        self.assertFalse(open_client.get("/api/remediations/policies").json()["policy_admin_authenticated"])

    def test_phase11_1_policy_admin_auth_fails_closed_on_missing_and_false_config(self):
        # 1. Missing RequirePolicyAdminAuth in portal_config.json with RequireAuth=false must default to True
        raw_cfg = {
            "Environment": {"CompanyName": "Proactive IT", "Domain": "CORP", "DomainFQDN": "corp.example.com", "Host": "127.0.0.1", "Port": 8080},
            "Database": {"Host": "127.0.0.1", "Port": 5432, "DatabaseName": "proactive_monitor", "Username": "itmonitor_portal", "PasswordEnvVar": "UNUSED", "PasswordDpapiFile": "", "ConnectTimeoutSeconds": 5, "StatementTimeoutMs": 10000},
            "Auth": {"RequireAuth": False, "AllowedAdGroups": ["GRP_ITMonitor_Users", "Domain Admins"], "DeniedUsers": ["svc_itmonitor", "guest"]},
            "Monitoring": {"StaleThresholdMinutes": 10},
        }
        tmp_fd, tmp_path = tempfile.mkstemp(suffix=".json")
        os.close(tmp_fd)
        try:
            with open(tmp_path, "w", encoding="utf-8") as fh:
                json.dump(raw_cfg, fh)
            loaded_missing = load_config(tmp_path)
            self.assertFalse(loaded_missing.auth.require_auth)
            self.assertTrue(loaded_missing.auth.require_policy_admin_auth)

            raw_cfg["Auth"]["RequirePolicyAdminAuth"] = False
            with open(tmp_path, "w", encoding="utf-8") as fh:
                json.dump(raw_cfg, fh)
            loaded_false = load_config(tmp_path)
            self.assertFalse(loaded_false.auth.require_policy_admin_auth)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

        # 2. Even when RequirePolicyAdminAuth=False and RequireAuth=False, unauthenticated LAN callers cannot mutate policies
        cfg = _make_test_config()
        cfg.auth = AuthConfig(
            require_auth=False,
            allowed_ad_groups=cfg.auth.allowed_ad_groups,
            allowed_users=cfg.auth.allowed_users,
            denied_users=cfg.auth.denied_users,
            session_secret_env_var=cfg.auth.session_secret_env_var,
            session_secret_dpapi_file=cfg.auth.session_secret_dpapi_file,
            session_ttl_minutes=cfg.auth.session_ttl_minutes,
            cookie_name=cfg.auth.cookie_name,
            cookie_secure=cfg.auth.cookie_secure,
            max_failed_logins=cfg.auth.max_failed_logins,
            lockout_window_seconds=cfg.auth.lockout_window_seconds,
            policy_admin_groups=["Domain Admins"],
            policy_admin_users=[],
            require_policy_admin_auth=False,
        )
        fake_db = FakeDbManager()
        open_app = create_app(config=cfg, db_manager=fake_db, auth_provider=WindowsAdAuthProvider(cfg, logon_fn=_fake_logon))
        open_client = TestClient(open_app)

        # Read-only portal remains accessible
        self.assertEqual(open_client.get("/api/overview").status_code, 200)
        me_view = open_client.get("/api/auth/me")
        self.assertEqual(me_view.status_code, 200)
        self.assertFalse(me_view.json()["admin_authenticated"])
        self.assertFalse(me_view.json()["is_policy_admin"])

        pol_view = open_client.get("/api/remediations/policies")
        self.assertEqual(pol_view.status_code, 200)
        self.assertFalse(pol_view.json()["admin_authenticated"])
        self.assertFalse(pol_view.json()["policy_admin_authenticated"])

        # Unauthenticated toggle is rejected (401) and audited
        anon_res = open_client.post("/api/remediations/policies/REM-SVC-START-SPOOLER/toggle", json={"enabled": True})
        self.assertEqual(anon_res.status_code, 401)
        self.assertFalse(fake_db.state.get("spooler_enabled", False))
        self.assertEqual(fake_db.state["policy_audit"][-1]["action"], "blocked_unauthorized")
        self.assertIn("unauthenticated:", fake_db.state["policy_audit"][-1]["changed_by"])

        # Non-admin user is rejected (403) and audited
        viewer_login = open_client.post("/api/auth/login", json={"username": "CORP\\itviewer", "password": "CorrectPass!"})
        self.assertEqual(viewer_login.status_code, 200)
        self.assertFalse(viewer_login.json()["is_policy_admin"])
        viewer_res = open_client.post(
            "/api/remediations/policies/REM-SVC-START-SPOOLER/toggle",
            headers={"X-CSRF-Token": viewer_login.json()["csrf_token"]},
            json={"enabled": True},
        )
        self.assertEqual(viewer_res.status_code, 403)
        self.assertEqual(fake_db.state["policy_audit"][-1]["action"], "blocked_unauthorized")

        # Valid Domain Admin without CSRF is rejected (403); with CSRF succeeds (200)
        admin_login = open_client.post("/api/auth/login", json={"username": "CORP\\adminuser", "password": "CorrectPass!"})
        self.assertEqual(admin_login.status_code, 200)
        self.assertTrue(admin_login.json()["is_policy_admin"])
        admin_csrf = admin_login.json()["csrf_token"]

        no_csrf = open_client.post("/api/remediations/policies/REM-SVC-START-SPOOLER/toggle", json={"enabled": True})
        self.assertEqual(no_csrf.status_code, 403)
        self.assertEqual(fake_db.state["policy_audit"][-1]["action"], "blocked_unauthorized")

        ok_res = open_client.post(
            "/api/remediations/policies/REM-SVC-START-SPOOLER/toggle",
            headers={"X-CSRF-Token": admin_csrf},
            json={"enabled": True, "notes": "Authorized by Domain Admin"},
        )
        self.assertEqual(ok_res.status_code, 200)
        self.assertTrue(fake_db.state["spooler_enabled"])

        dis_res = open_client.post(
            "/api/remediations/policies/REM-SVC-START-SPOOLER/toggle",
            headers={"X-CSRF-Token": admin_csrf},
            json={"enabled": False},
        )
        self.assertEqual(dis_res.status_code, 200)
        self.assertFalse(fake_db.state["spooler_enabled"])

        # PROHIBITED and DIAGNOSTIC_ONLY remain permanently blocked (403) & tamper-audited
        prohib = open_client.post(
            "/api/remediations/policies/PROHIB-PROC-TERMINATE/toggle",
            headers={"X-CSRF-Token": admin_csrf},
            json={"enabled": True},
        )
        self.assertEqual(prohib.status_code, 403)
        self.assertEqual(fake_db.state["policy_audit"][-1]["action"], "blocked_tamper")
        diag = open_client.post(
            "/api/remediations/policies/DIAG-DISK-PRESSURE/toggle",
            headers={"X-CSRF-Token": admin_csrf},
            json={"enabled": True},
        )
        self.assertEqual(diag.status_code, 403)
        self.assertEqual(fake_db.state["policy_audit"][-1]["action"], "blocked_tamper")

    def test_phase10_expanded_policy_catalog_and_prohibited_ceilings(self):
        csrf = self._login_it()
        pols = self.client.get("/api/remediations/policies")
        self.assertEqual(pols.status_code, 200)
        summary = pols.json()["summary"]
        self.assertEqual(summary["total_policies"], 24)
        self.assertGreaterEqual(summary["approved_autonomous"], 7)
        self.assertEqual(summary["prohibited"], 8)
        self.assertEqual(summary["diagnostic_only"], 6)

        for pid in ["PROHIB-WU-CACHE-RESET", "PROHIB-TIME-SERVICE-MUTATION", "PROHIB-GPO-REMOTE-REFRESH", "DIAG-WU-CACHE-HEALTH", "DIAG-TIME-SYNC-SKEW"]:
            r = self.client.post(f"/api/remediations/policies/{pid}/toggle", headers={"X-CSRF-Token": csrf}, json={"enabled": True})
            self.assertEqual(r.status_code, 403)

    def test_overview_and_fixes_grouped_status_filters(self):
        self._login_it()

        for dev_status in ["winrm_issue", "unknown", "warning"]:
            res = self.client.get(f"/api/devices?status={dev_status}")
            self.assertEqual(res.status_code, 200)

        for rem_status in ["automatic", "failed_all", "skipped_or_blocked"]:
            res = self.client.get(f"/api/remediations?status={rem_status}")
            self.assertEqual(res.status_code, 200)

        self.db.state["legacy_schema"] = True
        for rem_status in ["automatic", "failed_all", "skipped_or_blocked"]:
            res = self.client.get(f"/api/remediations?status={rem_status}")
            self.assertEqual(res.status_code, 200)

    def test_phase12_notification_auth_dedup_race_and_failure_handling(self):
        from app.config import NotificationsConfig

        # Extend FakeCursor with in-memory outbox / state simulation via dedicated test app
        outbox_state = {
            "tables_ready": True,
            "states": {
                10: {"id": 10, "is_alert_delivered": False, "lifecycle_state": "pending_alert"},
                11: {"id": 11, "is_alert_delivered": True, "lifecycle_state": "alert_sent"},
            },
            "outbox": {
                1: {
                    "id": 1, "notification_state_id": 10, "event_kind": "critical_alert",
                    "incident_fingerprint": "device:1:incident:cpu_high", "dedup_key": "alert:device:1:cpu:c1",
                    "device_id": 1, "incident_id": 201, "computer_name": "MON-SERVER", "ip_address": "10.0.0.10",
                    "device_type": "server", "incident_type": "cpu_high", "category": "server_cpu_sustained",
                    "severity": "critical", "subject": "[TEST] [CRITICAL] MON-SERVER - CPU",
                    "payload": {"computer_name": "MON-SERVER", "current_value": 94},
                    "delivery_status": "pending", "attempt_count": 0, "max_attempts": 2,
                    "next_attempt_at": datetime(2026, 12, 10, 8, 0, tzinfo=timezone.utc),
                    "claimed_at": None, "claimed_by": None, "sent_at": None, "last_error": None,
                },
                2: {
                    "id": 2, "notification_state_id": 10, "event_kind": "critical_alert",
                    "incident_fingerprint": "device:30:incident:device_offline", "dedup_key": "alert:ws30",
                    "device_id": 30, "incident_id": 202, "computer_name": "WORKSTATION-02", "ip_address": "10.0.0.50",
                    "device_type": "workstation", "incident_type": "device_offline", "category": "server_unavailable",
                    "severity": "critical", "subject": "WS",
                    "payload": {"computer_name": "WORKSTATION-02"},
                    "delivery_status": "pending", "attempt_count": 0, "max_attempts": 5,
                    "next_attempt_at": datetime(2026, 12, 10, 8, 0, tzinfo=timezone.utc),
                    "claimed_at": None, "claimed_by": None, "sent_at": None, "last_error": None,
                },
                3: {
                    "id": 3, "notification_state_id": 10, "event_kind": "recovery_alert",
                    "incident_fingerprint": "device:1:incident:cpu_high", "dedup_key": "rec:undelivered",
                    "device_id": 1, "incident_id": 201, "computer_name": "MON-SERVER", "ip_address": "10.0.0.10",
                    "device_type": "server", "incident_type": "cpu_high", "category": "server_cpu_sustained",
                    "severity": "info", "subject": "REC",
                    "payload": {"computer_name": "MON-SERVER", "is_alert_delivered": True},
                    "delivery_status": "pending", "attempt_count": 0, "max_attempts": 5,
                    "next_attempt_at": datetime(2026, 12, 10, 8, 0, tzinfo=timezone.utc),
                    "claimed_at": None, "claimed_by": None, "sent_at": None, "last_error": None,
                },
            },
            "health_events": [],
        }

        class NotifyCursor:
            def __init__(self):
                self._rows = []
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def execute(self, q, p=None):
                nq = " ".join(q.split())
                if "SELECT 1 AS ok" in nq:
                    self._rows = [{"ok": 1}]
                elif "FROM information_schema.tables" in nq:
                    self._rows = [{"tbl_count": 4}]
                elif "SET delivery_status = 'dead_letter'" in nq and "claimed_at < NOW()" in nq:
                    self._rows = []
                elif "FROM notification_outbox WHERE ( delivery_status = 'pending'" in nq:
                    claimed = []
                    for oid in sorted(outbox_state["outbox"]):
                        r = outbox_state["outbox"][oid]
                        if r["delivery_status"] == "pending":
                            r["delivery_status"] = "processing"
                            r["attempt_count"] += 1
                            claimed.append(dict(r))
                    self._rows = claimed
                elif "WHERE id = %s AND ( delivery_status = 'pending'" in nq:
                    oid = p[0]
                    r = outbox_state["outbox"].get(oid)
                    if r and r["delivery_status"] == "pending":
                        r["delivery_status"] = "processing"
                        r["attempt_count"] += 1
                        self._rows = [dict(r)]
                    else:
                        self._rows = []
                elif "SELECT is_alert_delivered FROM notification_states" in nq:
                    st = outbox_state["states"].get(p[0])
                    self._rows = [{"is_alert_delivered": st["is_alert_delivered"]}] if st else []
                elif "SET delivery_status = 'suppressed'" in nq:
                    oid = p[1]
                    outbox_state["outbox"][oid]["delivery_status"] = "suppressed"
                    outbox_state["outbox"][oid]["last_error"] = p[0]
                    self._rows = []
                elif "FROM notification_outbox WHERE id = %s FOR UPDATE" in nq:
                    r = outbox_state["outbox"].get(p[0])
                    self._rows = [dict(r)] if r else []
                elif "SET delivery_status = 'sent'" in nq:
                    oid = p[0]
                    outbox_state["outbox"][oid]["delivery_status"] = "sent"
                    self._rows = [{"id": oid, "delivery_status": "sent", "sent_at": datetime(2026, 12, 10, 8, 5, tzinfo=timezone.utc)}]
                elif "SET lifecycle_state = 'alert_sent'" in nq:
                    outbox_state["states"][p[0]]["is_alert_delivered"] = True
                    outbox_state["states"][p[0]]["lifecycle_state"] = "alert_sent"
                    self._rows = []
                elif "UPDATE monitoring_incidents SET last_notified_at" in nq:
                    self._rows = []
                elif "UPDATE notification_outbox SET delivery_status = %s, next_attempt_at" in nq:
                    oid = p[3]
                    outbox_state["outbox"][oid]["delivery_status"] = p[0]
                    outbox_state["outbox"][oid]["last_error"] = p[2]
                    self._rows = [{"id": oid, "delivery_status": p[0], "attempt_count": outbox_state["outbox"][oid]["attempt_count"], "max_attempts": 2, "next_attempt_at": datetime(2026, 12, 10, 8, 10, tzinfo=timezone.utc), "last_error": p[2]}]
                elif "SET lifecycle_state = CASE WHEN is_alert_delivered" in nq:
                    self._rows = []
                elif "INSERT INTO notification_health_events" in nq:
                    ev = {"id": len(outbox_state["health_events"]) + 1, "source": p[0], "status": p[1], "outbox_id": p[2], "error_message": p[3], "details": json.loads(p[4]), "recorded_at": datetime(2026, 12, 10, 8, 5, tzinfo=timezone.utc)}
                    outbox_state["health_events"].append(ev)
                    self._rows = [ev]
                elif "COUNT(*) FILTER (WHERE delivery_status" in nq:
                    self._rows = [{"pending": 0, "processing": 0, "sent": 1, "failed": 0, "dead_letter": 0, "suppressed": 2}]
                elif "FROM notification_health_events" in nq:
                    self._rows = list(outbox_state["health_events"])
                elif "FROM notification_states;" in nq:
                    self._rows = [{"active_alerts": 1, "recovered_alerts": 0}]
            def fetchone(self): return self._rows[0] if self._rows else None
            def fetchall(self): return list(self._rows)

        class NotifyDb:
            @contextmanager
            def connection(self):
                class C:
                    def cursor(self_inner): return NotifyCursor()
                yield C()

        cfg = PortalConfig(
            environment=EnvironmentConfig("Proactive IT", "CORP", "corp.example.com", "127.0.0.1", 8080),
            database=DatabaseConfig("127.0.0.1", 5432, "proactive_monitor", "itmonitor_portal", "UNUSED", "", 5, 10000),
            auth=AuthConfig(False, ["GRP_ITMonitor_Users"], [], ["svc_itmonitor"], "UNUSED", "", 480, "proactive_mon_session", False, 5, 300),
            monitoring=MonitoringConfig(10),
            notifications=NotificationsConfig(enabled=True, mode="test", api_token_env_var="TEST_N8N_API_TOK"),
        )
        cfg._session_secret = b"test-secret-0123456789abcdef012345"
        os.environ["TEST_N8N_API_TOK"] = "super-secret-notify-token-123"
        try:
            client = TestClient(create_app(config=cfg, db_manager=NotifyDb(), auth_provider=self.auth))

            # Unauthenticated LAN caller rejected on pending, claim, ack, health POST
            self.assertEqual(client.get("/api/notifications/pending").status_code, 401)
            self.assertEqual(client.post("/api/notifications/outbox/1/claim").status_code, 401)
            self.assertEqual(client.post("/api/notifications/outbox/1/ack", json={"status": "sent"}).status_code, 401)
            self.assertEqual(client.post("/api/notifications/health", json={"source": "x", "status": "failed"}).status_code, 401)
            self.assertEqual(client.get("/api/notifications/pending", headers={"X-Monitor-Notify-Token": "wrong"}).status_code, 403)

            # Atomic claim succeeds once for #1, second concurrent claim returns claimed=False
            hdrs = {"X-Monitor-Notify-Token": "super-secret-notify-token-123"}
            c1 = client.post("/api/notifications/outbox/1/claim", headers=hdrs)
            self.assertEqual(c1.status_code, 200)
            self.assertTrue(c1.json()["claimed"])
            c2 = client.post("/api/notifications/outbox/1/claim", headers=hdrs)
            self.assertEqual(c2.status_code, 200)
            self.assertFalse(c2.json()["claimed"])

            # Pending poller suppresses ineligible workstation (#2) and undelivered recovery (#3)
            pend = client.get("/api/notifications/pending", headers=hdrs)
            self.assertEqual(pend.status_code, 200)
            self.assertEqual(pend.json()["items"], [])
            self.assertEqual(outbox_state["outbox"][2]["delivery_status"], "suppressed")
            self.assertEqual(outbox_state["outbox"][3]["delivery_status"], "suppressed")

            # Failed ack sanitizes password= secrets and records health event; second failure hits dead_letter
            ack_fail = client.post("/api/notifications/outbox/1/ack", headers=hdrs, json={"status": "failed", "error_message": "SMTP auth failed password=MySecretPass123"})
            self.assertEqual(ack_fail.status_code, 200)
            self.assertEqual(ack_fail.json()["outbox"]["delivery_status"], "failed")
            self.assertNotIn("MySecretPass123", ack_fail.json()["outbox"]["last_error"])
            self.assertEqual(len(outbox_state["health_events"]), 1)

            # Reset #1 to processing at max_attempts=2 -> ack failed moves to dead_letter
            outbox_state["outbox"][1]["attempt_count"] = 2
            ack_dead = client.post("/api/notifications/outbox/1/ack", headers=hdrs, json={"status": "failed", "error_message": "SMTP timeout"})
            self.assertEqual(ack_dead.json()["outbox"]["delivery_status"], "dead_letter")

            # Read-only health summary works without leaking token/secrets
            h = client.get("/api/notifications/health")
            self.assertEqual(h.status_code, 200)
            self.assertTrue(h.json()["db_ok"])
            self.assertNotIn("super-secret-notify-token-123", h.text)
        finally:
            os.environ.pop("TEST_N8N_API_TOK", None)


if __name__ == "__main__":
    unittest.main()

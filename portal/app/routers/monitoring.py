"""Protected monitoring data API endpoints backed by proactive_monitor PostgreSQL."""

from datetime import datetime
from decimal import Decimal
import json
import logging
import os
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from ..config import PortalConfig
from ..db import DatabaseManager
from ..security import (
    SessionManager,
    SessionUser,
    get_config,
    get_current_user,
    get_session_manager,
    is_policy_admin,
    require_csrf,
    verify_policy_admin_request,
)


router = APIRouter(prefix="/api", tags=["monitoring"])
auth_logger = logging.getLogger("proactive_portal.auth")
monitoring_logger = logging.getLogger("proactive_portal.monitoring")


_DEVICE_SORT_COLUMNS: Dict[str, str] = {
    "computer_name": "d.computer_name",
    "department": "COALESCE(d.department, '')",
    "device_type": "d.device_type",
    "last_status": "d.last_status",
    "cpu_pct": "m.cpu_pct",
    "ram_used_pct": "m.ram_used_pct",
    "c_disk_used_pct": "m.c_disk_used_pct",
    "last_seen_at": "d.last_seen_at",
    "sampled_at": "m.sampled_at",
}


def _get_db(request: Request) -> DatabaseManager:
    return request.app.state.db


def _serialize_val(val: Any) -> Any:
    if isinstance(val, Decimal):
        return float(val)
    if isinstance(val, datetime):
        return val.isoformat()
    if isinstance(val, list):
        return [_serialize_val(v) for v in val]
    if isinstance(val, dict):
        return {k: _serialize_val(v) for k, v in val.items()}
    return val


def _serialize_row(row: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if row is None:
        return None
    return {k: _serialize_val(v) for k, v in row.items()}


def _serialize_rows(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [_serialize_row(r) for r in rows]  # type: ignore[misc]


class IncidentActionBody(BaseModel):
    notes: Optional[str] = Field(default=None, max_length=1000)


class BulkDeleteIncidentsBody(BaseModel):
    incident_ids: List[int] = Field(..., min_length=1, max_length=500)


@router.get("/overview")
def get_overview(
    user: SessionUser = Depends(get_current_user),
    db: DatabaseManager = Depends(_get_db),
    config: PortalConfig = Depends(get_config),
):
    stale_threshold = config.monitoring.stale_threshold_minutes
    with db.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    COUNT(*) AS total_devices,
                    COUNT(*) FILTER (WHERE is_enabled) AS enabled_devices,
                    COUNT(*) FILTER (WHERE is_enabled AND last_status = 'healthy') AS healthy,
                    COUNT(*) FILTER (WHERE is_enabled AND last_status = 'warning') AS warning,
                    COUNT(*) FILTER (WHERE is_enabled AND last_status = 'critical') AS critical,
                    COUNT(*) FILTER (WHERE is_enabled AND last_status IN ('offline', 'winrm_blocked', 'winrm_error')) AS offline_or_unreachable,
                    COUNT(*) FILTER (WHERE is_enabled AND last_status = 'offline') AS offline,
                    COUNT(*) FILTER (WHERE is_enabled AND last_status IN ('winrm_blocked', 'winrm_error')) AS winrm_issue,
                    COUNT(*) FILTER (WHERE is_enabled AND last_status NOT IN ('healthy', 'warning', 'critical', 'offline', 'winrm_blocked', 'winrm_error')) AS unknown
                FROM monitored_devices;
                """
            )
            dev_counts = _serialize_row(cur.fetchone()) or {}

            cur.execute(
                """
                SELECT
                    COUNT(*) FILTER (WHERE status = 'open') AS open_count,
                    COUNT(*) FILTER (WHERE status = 'acknowledged') AS acknowledged_count,
                    COUNT(*) FILTER (WHERE status = 'resolved' AND resolved_at >= NOW() - INTERVAL '24 hours') AS resolved_24h,
                    COUNT(*) FILTER (WHERE status = 'open' AND severity = 'critical') AS critical_open,
                    COUNT(*) FILTER (WHERE status = 'open' AND severity = 'warning') AS warning_open
                FROM monitoring_incidents;
                """
            )
            inc_counts = _serialize_row(cur.fetchone()) or {}

            cur.execute(
                """
                SELECT
                    id, started_at, finished_at, status, devices_checked,
                    incidents_opened, duration_ms, host_name, error_message,
                    ROUND(EXTRACT(EPOCH FROM (NOW() - finished_at)) / 60.0, 2) AS minutes_ago
                FROM monitor_runs
                WHERE status IN ('success', 'partial') AND finished_at IS NOT NULL
                ORDER BY finished_at DESC
                LIMIT 1;
                """
            )
            last_success = _serialize_row(cur.fetchone())

            cur.execute(
                """
                SELECT
                    id, started_at, finished_at, status, devices_checked,
                    incidents_opened, duration_ms, host_name, error_message
                FROM monitor_runs
                ORDER BY started_at DESC
                LIMIT 1;
                """
            )
            latest_run = _serialize_row(cur.fetchone())

            cur.execute("SELECT NOW() AS server_time;")
            srv_row = _serialize_row(cur.fetchone()) or {}

    mins_ago = last_success.get("minutes_ago") if last_success else None
    is_stale = (last_success is None) or (mins_ago is not None and mins_ago > stale_threshold)

    if is_stale:
        engine_status = "stale"
    elif latest_run and latest_run.get("status") == "failed":
        engine_status = "failing"
    elif latest_run and latest_run.get("status") == "partial":
        engine_status = "degraded"
    elif last_success is not None:
        engine_status = "healthy"
    else:
        engine_status = "unknown"

    return {
        "devices": {
            "total": dev_counts.get("total_devices", 0),
            "enabled": dev_counts.get("enabled_devices", 0),
            "by_status": {
                "healthy": dev_counts.get("healthy", 0),
                "warning": dev_counts.get("warning", 0),
                "critical": dev_counts.get("critical", 0),
                "offline": dev_counts.get("offline", 0),
                "winrm_issue": dev_counts.get("winrm_issue", 0),
                "offline_or_unreachable": dev_counts.get("offline_or_unreachable", 0),
                "unknown": dev_counts.get("unknown", 0),
            },
        },
        "incidents": {
            "open": inc_counts.get("open_count", 0),
            "acknowledged": inc_counts.get("acknowledged_count", 0),
            "resolved_24h": inc_counts.get("resolved_24h", 0),
            "critical_open": inc_counts.get("critical_open", 0),
            "warning_open": inc_counts.get("warning_open", 0),
        },
        "engine": {
            "status": engine_status,
            "is_stale": is_stale,
            "stale_threshold_minutes": stale_threshold,
            "minutes_since_last_success": mins_ago,
            "last_successful_run": last_success,
            "latest_run": latest_run,
        },
        "server_time": srv_row.get("server_time"),
    }


@router.get("/devices/filters")
def get_device_filters(
    user: SessionUser = Depends(get_current_user),
    db: DatabaseManager = Depends(_get_db),
):
    with db.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT DISTINCT department FROM monitored_devices WHERE department IS NOT NULL ORDER BY department;")
            depts = [r["department"] for r in cur.fetchall()]
            cur.execute("SELECT DISTINCT device_type FROM monitored_devices ORDER BY device_type;")
            types = [r["device_type"] for r in cur.fetchall()]
            cur.execute("SELECT DISTINCT last_status FROM monitored_devices ORDER BY last_status;")
            statuses = [r["last_status"] for r in cur.fetchall()]
    return {"departments": depts, "device_types": types, "statuses": statuses}


@router.get("/devices")
def list_devices(
    search: Optional[str] = Query(default=None, max_length=100),
    department: Optional[str] = Query(default=None, max_length=100),
    device_type: Optional[str] = Query(default=None, max_length=30),
    status_filter: Optional[str] = Query(default=None, alias="status", max_length=30),
    connectivity: Optional[str] = Query(default=None, pattern="^(winrm_ok|winrm_fail|ping_fail)$"),
    active_incidents_only: bool = Query(default=False),
    enabled_only: bool = Query(default=True),
    sort_by: str = Query(default="computer_name"),
    sort_dir: str = Query(default="asc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1, le=500),
    page_size: int = Query(default=50, ge=1, le=200),
    user: SessionUser = Depends(get_current_user),
    db: DatabaseManager = Depends(_get_db),
):
    sort_col = _DEVICE_SORT_COLUMNS.get(sort_by)
    if not sort_col:
        raise HTTPException(status_code=400, detail="Invalid sort_by column.")
    direction = "ASC" if sort_dir == "asc" else "DESC"

    base_clauses: List[str] = []
    base_params: List[Any] = []

    if enabled_only:
        base_clauses.append("d.is_enabled = TRUE")
    if search and search.strip():
        like = f"%{search.strip()}%"
        base_clauses.append("(d.computer_name ILIKE %s OR COALESCE(d.fqdn,'') ILIKE %s OR COALESCE(d.department,'') ILIKE %s)")
        base_params.extend([like, like, like])
    if department and department.strip():
        base_clauses.append("d.department = %s")
        base_params.append(department.strip())
    if device_type and device_type.strip():
        base_clauses.append("d.device_type = %s")
        base_params.append(device_type.strip())
    if status_filter and status_filter.strip():
        status_val = status_filter.strip()
        if status_val == "winrm_issue":
            base_clauses.append("d.last_status IN ('winrm_blocked', 'winrm_error')")
        elif status_val == "unknown":
            base_clauses.append(
                "d.last_status NOT IN ('healthy', 'warning', 'critical', 'offline', 'winrm_blocked', 'winrm_error')"
            )
        else:
            base_clauses.append("d.last_status = %s")
            base_params.append(status_val)

    joined_clauses = list(base_clauses)
    if connectivity == "winrm_ok":
        joined_clauses.append("m.winrm_ok IS TRUE")
    elif connectivity == "winrm_fail":
        joined_clauses.append("m.winrm_ok IS FALSE")
    elif connectivity == "ping_fail":
        joined_clauses.append("m.ping_ok IS FALSE")
    if active_incidents_only:
        joined_clauses.append("COALESCE(oi.open_incident_count, 0) > 0")

    base_where_sql = ("WHERE " + " AND ".join(base_clauses)) if base_clauses else ""
    where_sql = ("WHERE " + " AND ".join(joined_clauses)) if joined_clauses else ""
    offset = (page - 1) * page_size

    with db.connection() as conn:
        with conn.cursor() as cur:
            if connectivity is None and not active_incidents_only:
                cur.execute(f"SELECT COUNT(*) AS total FROM monitored_devices d {base_where_sql};", base_params)
            else:
                cur.execute(
                    f"""
                    WITH latest_metrics AS (
                        SELECT DISTINCT ON (device_id)
                            device_id, ping_ok, winrm_ok
                        FROM device_metrics
                        ORDER BY device_id, sampled_at DESC
                    ),
                    open_inc AS (
                        SELECT device_id, COUNT(*) AS open_incident_count
                        FROM monitoring_incidents
                        WHERE status IN ('open', 'acknowledged')
                        GROUP BY device_id
                    )
                    SELECT COUNT(*) AS total
                    FROM monitored_devices d
                    LEFT JOIN latest_metrics m ON m.device_id = d.id
                    LEFT JOIN open_inc oi ON oi.device_id = d.id
                    {where_sql};
                    """,
                    base_params,
                )
            total = int(cur.fetchone()["total"])

            query = f"""
                WITH latest_metrics AS (
                    SELECT DISTINCT ON (device_id)
                        device_id, sampled_at, ping_ok, winrm_ok,
                        cpu_pct, ram_used_pct, c_disk_used_pct,
                        spooler_status, spooler_job_count, service_issues, raw_error
                    FROM device_metrics
                    ORDER BY device_id, sampled_at DESC
                ),
                open_inc AS (
                    SELECT device_id, COUNT(*) AS open_incident_count
                    FROM monitoring_incidents
                    WHERE status IN ('open', 'acknowledged')
                    GROUP BY device_id
                )
                SELECT
                    d.id, d.computer_name, d.fqdn, d.department,
                    HOST(d.ip_address) AS ip_address,
                    d.device_type, d.os_name, d.is_enabled, d.shift_aware,
                    d.last_status, d.last_seen_at, d.updated_at,
                    m.sampled_at, m.ping_ok, m.winrm_ok,
                    m.cpu_pct, m.ram_used_pct, m.c_disk_used_pct,
                    m.spooler_status, m.spooler_job_count, m.service_issues, m.raw_error,
                    COALESCE(oi.open_incident_count, 0) AS open_incident_count
                FROM monitored_devices d
                LEFT JOIN latest_metrics m ON m.device_id = d.id
                LEFT JOIN open_inc oi ON oi.device_id = d.id
                {where_sql}
                ORDER BY {sort_col} {direction} NULLS LAST, d.id ASC
                LIMIT %s OFFSET %s;
            """
            cur.execute(query, base_params + [page_size, offset])
            items = _serialize_rows(cur.fetchall())

    return {"items": items, "total": total, "page": page, "page_size": page_size}


@router.get("/devices/{device_id}")
def get_device_detail(
    device_id: int,
    hours: int = Query(default=24, ge=1, le=720),
    user: SessionUser = Depends(get_current_user),
    db: DatabaseManager = Depends(_get_db),
):
    with db.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    id, computer_name, fqdn, department,
                    HOST(ip_address) AS ip_address,
                    device_type, os_name, is_enabled, shift_aware,
                    last_status, last_seen_at, notes, created_at, updated_at
                FROM monitored_devices
                WHERE id = %s;
                """,
                [device_id],
            )
            device = _serialize_row(cur.fetchone())
            if not device:
                raise HTTPException(status_code=404, detail="Device not found.")

            cur.execute(
                """
                SELECT
                    sampled_at, ping_ok, winrm_ok, cpu_pct, ram_used_pct,
                    c_disk_used_pct, spooler_status, spooler_job_count,
                    service_issues, raw_error
                FROM device_metrics
                WHERE device_id = %s
                  AND sampled_at >= NOW() - (%s * INTERVAL '1 hour')
                ORDER BY sampled_at ASC
                LIMIT 2000;
                """,
                [device_id, hours],
            )
            metrics_history = _serialize_rows(cur.fetchall())

            cur.execute(
                """
                SELECT
                    sampled_at, ping_ok, winrm_ok, cpu_pct, ram_used_pct,
                    c_disk_used_pct, spooler_status, spooler_job_count,
                    service_issues, raw_error
                FROM device_metrics
                WHERE device_id = %s
                ORDER BY sampled_at DESC
                LIMIT 1;
                """,
                [device_id],
            )
            latest_metric = _serialize_row(cur.fetchone())

            cur.execute(
                """
                SELECT
                    COUNT(*) AS total_samples,
                    COUNT(*) FILTER (WHERE ping_ok) AS ping_ok_count,
                    COUNT(*) FILTER (WHERE winrm_ok) AS winrm_ok_count,
                    ROUND(AVG(cpu_pct), 1) AS avg_cpu_pct,
                    ROUND(AVG(ram_used_pct), 1) AS avg_ram_used_pct,
                    ROUND(AVG(c_disk_used_pct), 1) AS avg_disk_used_pct
                FROM device_metrics
                WHERE device_id = %s
                  AND sampled_at >= NOW() - (%s * INTERVAL '1 hour');
                """,
                [device_id, hours],
            )
            summary_row = _serialize_row(cur.fetchone()) or {}

            cur.execute(
                """
                SELECT
                    id, device_id, incident_type, severity, status, summary, details,
                    first_detected_at, last_detected_at, resolved_at,
                    acknowledged_at, acknowledged_by, resolved_by, resolution_notes,
                    occurrence_count
                FROM monitoring_incidents
                WHERE device_id = %s
                ORDER BY
                    CASE status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END,
                    last_detected_at DESC
                LIMIT 100;
                """,
                [device_id],
            )
            incidents = _serialize_rows(cur.fetchall())

            if _has_rich_remediation_columns(cur):
                cur.execute(
                    """
                    SELECT
                        id, incident_id, device_id, remediation_id, action_name, target_name,
                        status, description, execution_result, verification_result, failure_reason,
                        is_dry_run, success, result_message, duration_ms, executed_at
                    FROM remediation_logs
                    WHERE device_id = %s
                    ORDER BY executed_at DESC
                    LIMIT 100;
                    """,
                    [device_id],
                )
            else:
                cur.execute(
                    """
                    SELECT
                        id, incident_id, device_id,
                        NULL::text AS remediation_id, action_name, target_name,
                        CASE WHEN success THEN 'succeeded' ELSE 'failed' END AS status,
                        NULL::text AS description, NULL::text AS execution_result,
                        CASE WHEN success THEN 'Verified' ELSE 'Failed' END AS verification_result,
                        CASE WHEN success THEN NULL ELSE result_message END AS failure_reason,
                        FALSE AS is_dry_run, success, result_message, duration_ms, executed_at
                    FROM remediation_logs
                    WHERE device_id = %s
                    ORDER BY executed_at DESC
                    LIMIT 100;
                    """,
                    [device_id],
                )
            remediations = _serialize_rows(cur.fetchall())

    total_samples = summary_row.get("total_samples") or 0
    ping_pct = round((summary_row["ping_ok_count"] / total_samples) * 100, 1) if total_samples > 0 else None
    winrm_pct = round((summary_row["winrm_ok_count"] / total_samples) * 100, 1) if total_samples > 0 else None

    return {
        "device": device,
        "hours": hours,
        "latest_metric": latest_metric,
        "connectivity_summary": {
            "total_samples": total_samples,
            "ping_ok_pct": ping_pct,
            "winrm_ok_pct": winrm_pct,
            "avg_cpu_pct": summary_row.get("avg_cpu_pct"),
            "avg_ram_used_pct": summary_row.get("avg_ram_used_pct"),
            "avg_disk_used_pct": summary_row.get("avg_disk_used_pct"),
        },
        "metrics_history": metrics_history,
        "incidents": incidents,
        "remediations": remediations,
    }


@router.get("/incidents")
def list_incidents(
    status_filter: str = Query(default="all", alias="status", pattern="^(open|acknowledged|resolved|active|all)$"),
    severity: Optional[str] = Query(default=None, pattern="^(info|warning|critical)$"),
    department: Optional[str] = Query(default=None, max_length=100),
    device_id: Optional[int] = Query(default=None, ge=1),
    search: Optional[str] = Query(default=None, max_length=100),
    page: int = Query(default=1, ge=1, le=500),
    page_size: int = Query(default=50, ge=1, le=200),
    user: SessionUser = Depends(get_current_user),
    db: DatabaseManager = Depends(_get_db),
):
    where_clauses: List[str] = []
    params: List[Any] = []

    if status_filter == "active":
        where_clauses.append("mi.status IN ('open', 'acknowledged')")
    elif status_filter != "all":
        where_clauses.append("mi.status = %s")
        params.append(status_filter)

    if severity:
        where_clauses.append("mi.severity = %s")
        params.append(severity)
    if department and department.strip():
        where_clauses.append("md.department = %s")
        params.append(department.strip())
    if device_id is not None:
        where_clauses.append("mi.device_id = %s")
        params.append(device_id)
    if search and search.strip():
        like = f"%{search.strip()}%"
        where_clauses.append("(md.computer_name ILIKE %s OR mi.incident_type ILIKE %s OR mi.summary ILIKE %s)")
        params.extend([like, like, like])

    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
    offset = (page - 1) * page_size

    with db.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT COUNT(*) AS total
                FROM monitoring_incidents mi
                JOIN monitored_devices md ON md.id = mi.device_id
                {where_sql};
                """,
                params,
            )
            total = int(cur.fetchone()["total"])

            cur.execute(
                f"""
                SELECT
                    mi.id, mi.device_id, md.computer_name, md.department, md.device_type,
                    mi.incident_type, mi.severity, mi.status, mi.summary, mi.details,
                    mi.first_detected_at, mi.last_detected_at, mi.resolved_at,
                    mi.acknowledged_at, mi.acknowledged_by, mi.resolved_by, mi.resolution_notes,
                    mi.occurrence_count
                FROM monitoring_incidents mi
                JOIN monitored_devices md ON md.id = mi.device_id
                {where_sql}
                ORDER BY
                    CASE mi.status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END,
                    CASE mi.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END,
                    mi.last_detected_at DESC
                LIMIT %s OFFSET %s;
                """,
                params + [page_size, offset],
            )
            items = _serialize_rows(cur.fetchall())

    return {"items": items, "total": total, "page": page, "page_size": page_size}


@router.post("/incidents/{incident_id}/acknowledge")
def acknowledge_incident(
    incident_id: int,
    body: Optional[IncidentActionBody] = None,
    user: SessionUser = Depends(require_csrf),
    db: DatabaseManager = Depends(_get_db),
):
    notes = body.notes.strip() if (body and body.notes) else None
    with db.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, status FROM monitoring_incidents WHERE id = %s;", [incident_id])
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Incident not found.")
            if row["status"] != "open":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Incident is already '{row['status']}'.",
                )
            cur.execute(
                """
                UPDATE monitoring_incidents
                SET status = 'acknowledged',
                    acknowledged_at = NOW(),
                    acknowledged_by = %s,
                    resolution_notes = COALESCE(%s, resolution_notes)
                WHERE id = %s
                RETURNING
                    id, device_id, incident_type, severity, status, summary,
                    acknowledged_at, acknowledged_by, resolved_at, resolved_by, resolution_notes;
                """,
                [user.username, notes, incident_id],
            )
            updated = _serialize_row(cur.fetchone())
    return {"incident": updated}


@router.post("/incidents/{incident_id}/resolve")
def resolve_incident(
    incident_id: int,
    body: Optional[IncidentActionBody] = None,
    user: SessionUser = Depends(require_csrf),
    db: DatabaseManager = Depends(_get_db),
):
    notes = body.notes.strip() if (body and body.notes) else None
    with db.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, status FROM monitoring_incidents WHERE id = %s;", [incident_id])
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Incident not found.")
            if row["status"] == "resolved":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Incident is already resolved.",
                )
            cur.execute(
                """
                UPDATE monitoring_incidents
                SET status = 'resolved',
                    resolved_at = NOW(),
                    resolved_by = %s,
                    resolution_notes = COALESCE(%s, resolution_notes)
                WHERE id = %s
                RETURNING
                    id, device_id, incident_type, severity, status, summary,
                    acknowledged_at, acknowledged_by, resolved_at, resolved_by, resolution_notes;
                """,
                [user.username, notes, incident_id],
            )
            updated = _serialize_row(cur.fetchone())
    return {"incident": updated}


@router.post("/incidents/bulk-delete")
def bulk_delete_incidents(
    body: BulkDeleteIncidentsBody,
    user: SessionUser = Depends(require_csrf),
    db: DatabaseManager = Depends(_get_db),
):
    unique_ids: List[int] = []
    seen = set()
    for raw_id in body.incident_ids:
        if raw_id < 1:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Incident IDs must be positive integers.",
            )
        if raw_id not in seen:
            seen.add(raw_id)
            unique_ids.append(raw_id)

    try:
        with db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    DELETE FROM monitoring_incidents
                    WHERE id = ANY(%s)
                    RETURNING id;
                    """,
                    [unique_ids],
                )
                deleted_rows = cur.fetchall()
    except Exception as exc:
        if getattr(exc, "pgcode", None) == "42501":
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Database role lacks DELETE permission on monitoring_incidents. Apply sql/009_portal_incident_delete.sql.",
            ) from exc
        raise

    deleted_ids = [int(row["id"]) for row in deleted_rows]
    if not deleted_ids:
        raise HTTPException(status_code=404, detail="No matching incidents found.")

    monitoring_logger.info(
        "User %s bulk-deleted %d incident(s): %s",
        user.username,
        len(deleted_ids),
        deleted_ids,
    )
    return {"deleted_ids": deleted_ids, "deleted_count": len(deleted_ids)}


class PolicyToggleBody(BaseModel):
    enabled: bool
    notes: Optional[str] = Field(default=None, max_length=500)


_PROHIBITED_POLICY_IDS = {
    "PROHIB-PROC-TERMINATE",
    "PROHIB-DEVICE-REBOOT",
    "PROHIB-PRINT-QUEUE-CLEAR",
    "PROHIB-TEMP-USER-DELETE",
    "PROHIB-SERVER-REMEDIATION",
    "PROHIB-WU-CACHE-RESET",
    "PROHIB-TIME-SERVICE-MUTATION",
    "PROHIB-GPO-REMOTE-REFRESH",
}
_DIAGNOSTIC_POLICY_IDS = {
    "DIAG-STUCK-PRINT-QUEUE",
    "DIAG-DISK-PRESSURE",
    "DIAG-HIGH-RESOURCE",
    "DIAG-WINRM-KERBEROS",
    "DIAG-WU-CACHE-HEALTH",
    "DIAG-TIME-SYNC-SKEW",
}


def _policy_catalog_path() -> str:
    portal_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    project_root = os.path.dirname(portal_root)
    return os.path.join(project_root, "config", "remediation.policies.json")


def _load_policy_catalog() -> Dict[str, Any]:
    path = _policy_catalog_path()
    if not os.path.isfile(path):
        return {"valid": False, "error": f"Policy registry file not found: {path}", "policies": []}
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            data = json.load(f)
        raw_list = data.get("policies") or []
        policies = []
        for p in raw_list:
            pid = str(p.get("policy_id", "")).strip()
            if not pid:
                continue
            cls = str(p.get("safety_classification", "DISABLED_PENDING_REVIEW"))
            en = bool(p.get("is_enabled", False))
            can_auth = bool(p.get("can_authorize", False))
            if pid in _PROHIBITED_POLICY_IDS:
                cls, en, can_auth = "PROHIBITED", False, False
            elif pid in _DIAGNOSTIC_POLICY_IDS:
                cls, can_auth = "DIAGNOSTIC_ONLY", False
            types = [
                t for t in (p.get("eligible_device_types") or [])
                if str(t).lower() not in {"server", "dc", "domain_controller"}
            ]
            policies.append({
                "policy_id": pid,
                "name": p.get("name", pid),
                "description": p.get("description", ""),
                "safety_classification": cls,
                "is_enabled": en,
                "can_authorize": can_auth,
                "target_scope": p.get("target_scope", "client_device"),
                "eligible_device_types": types,
                "trigger_conditions": p.get("trigger_conditions", ""),
                "prerequisites": p.get("prerequisites", ""),
                "cooldown_minutes": int(p.get("cooldown_minutes", 30)),
                "max_attempts_per_incident": int(p.get("max_attempts_per_incident", 1)),
                "timeout_seconds": int(p.get("timeout_seconds", 15)),
                "rollback_behavior": p.get("rollback_behavior", ""),
                "policy_version": str(p.get("policy_version", "1.0")),
                "approved_by": p.get("approved_by"),
                "approved_at": p.get("approved_at"),
                "updated_by": None,
                "updated_at": None,
            })
        return {"valid": True, "error": None, "policies": policies}
    except Exception as exc:
        return {"valid": False, "error": f"Failed to parse policy registry: {exc}", "policies": []}


def _has_rich_remediation_columns(cur) -> bool:
    """Detect whether additive migration 005 audit columns exist on remediation_logs."""
    cur.execute(
        """
        SELECT COUNT(*) AS col_count
        FROM information_schema.columns
        WHERE table_schema = 'public'
          AND table_name = 'remediation_logs'
          AND column_name IN ('remediation_id', 'status', 'verification_result', 'is_dry_run');
        """
    )
    row = cur.fetchone()
    return bool(row and int(row.get("col_count", 0)) >= 4)


def _has_remediation_policy_tables(cur) -> bool:
    """Detect whether additive migration 006 policy tables exist."""
    cur.execute(
        """
        SELECT COUNT(*) AS tbl_count
        FROM information_schema.tables
        WHERE table_schema = 'public'
          AND table_name IN ('remediation_policies', 'remediation_policy_audit');
        """
    )
    row = cur.fetchone()
    return bool(row and int(row.get("tbl_count", 0)) >= 2)


@router.get("/remediations/policies")
def list_remediation_policies(
    user: SessionUser = Depends(get_current_user),
    config: PortalConfig = Depends(get_config),
    db: DatabaseManager = Depends(_get_db),
):
    catalog = _load_policy_catalog()
    policies_by_id = {p["policy_id"]: dict(p) for p in catalog["policies"]}
    policy_db_ready = False
    global_db_enabled = False
    audit_rows: List[Dict[str, Any]] = []

    with db.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT setting_value FROM monitoring_settings WHERE setting_key = 'remediation_enabled' LIMIT 1;"
            )
            ms = cur.fetchone()
            if ms and str(ms.get("setting_value", "")).strip().lower() == "true":
                global_db_enabled = True

            policy_db_ready = _has_remediation_policy_tables(cur)
            if policy_db_ready:
                cur.execute(
                    """
                    SELECT
                        policy_id, name, description, safety_classification, is_enabled, can_authorize,
                        target_scope, eligible_device_types, trigger_conditions, prerequisites,
                        cooldown_minutes, max_attempts_per_incident, timeout_seconds, rollback_behavior,
                        policy_version, approved_by, approved_at, updated_by, updated_at
                    FROM remediation_policies
                    ORDER BY policy_id;
                    """
                )
                for row in _serialize_rows(cur.fetchall()):
                    pid = row["policy_id"]
                    if pid in _PROHIBITED_POLICY_IDS:
                        row["safety_classification"] = "PROHIBITED"
                        row["is_enabled"] = False
                        row["can_authorize"] = False
                    elif pid in _DIAGNOSTIC_POLICY_IDS:
                        row["safety_classification"] = "DIAGNOSTIC_ONLY"
                        row["can_authorize"] = False
                    elif row.get("safety_classification") == "DISABLED_PENDING_REVIEW":
                        row["is_enabled"] = False
                    row["eligible_device_types"] = [
                        t for t in (row.get("eligible_device_types") or [])
                        if str(t).lower() not in {"server", "dc", "domain_controller"}
                    ]
                    policies_by_id[pid] = row

                cur.execute(
                    """
                    SELECT
                        id, policy_id, action, previous_classification, new_classification,
                        previous_enabled, new_enabled, changed_by, notes, changed_at
                    FROM remediation_policy_audit
                    ORDER BY changed_at DESC, id DESC
                    LIMIT 25;
                    """
                )
                audit_rows = _serialize_rows(cur.fetchall())

    policies = list(policies_by_id.values())
    counts = {
        "total_policies": len(policies),
        "approved_autonomous": sum(1 for p in policies if p["safety_classification"] == "APPROVED_AUTONOMOUS"),
        "disabled_pending_review": sum(1 for p in policies if p["safety_classification"] == "DISABLED_PENDING_REVIEW"),
        "diagnostic_only": sum(1 for p in policies if p["safety_classification"] == "DIAGNOSTIC_ONLY"),
        "prohibited": sum(1 for p in policies if p["safety_classification"] == "PROHIBITED"),
        "enabled": sum(1 for p in policies if p.get("is_enabled")),
    }

    return {
        "registry_valid": catalog["valid"],
        "registry_error": catalog["error"],
        "policy_db_ready": policy_db_ready,
        "global_remediation_enabled": global_db_enabled,
        "admin_authenticated": bool(user.is_authenticated),
        "policy_admin_authenticated": is_policy_admin(user, config),
        "admin_username": user.username if user.is_authenticated else None,
        "policy_admin_groups": list(config.auth.policy_admin_groups or []),
        "summary": counts,
        "policies": policies,
        "audit_history": audit_rows,
    }


@router.post("/remediations/policies/{policy_id}/toggle")
def toggle_remediation_policy(
    policy_id: str,
    body: PolicyToggleBody,
    request: Request,
    x_csrf_token: Optional[str] = Header(default=None, alias="X-CSRF-Token"),
    config: PortalConfig = Depends(get_config),
    sessions: SessionManager = Depends(get_session_manager),
    db: DatabaseManager = Depends(_get_db),
):
    user, auth_err = verify_policy_admin_request(request, config, sessions, x_csrf_token)
    if auth_err is not None:
        err_status, err_detail, audit_actor = auth_err
        auth_logger.warning(
            "Unauthorized remediation policy change blocked: policy=%s actor=%s status=%s detail=%s",
            policy_id,
            audit_actor,
            err_status,
            err_detail,
        )
        try:
            with db.connection() as conn:
                with conn.cursor() as cur:
                    if _has_remediation_policy_tables(cur):
                        cur.execute(
                            """
                            SELECT safety_classification, is_enabled
                            FROM remediation_policies
                            WHERE policy_id = %s;
                            """,
                            [policy_id],
                        )
                        existing = cur.fetchone()
                        if existing:
                            cur.execute(
                                """
                                INSERT INTO remediation_policy_audit (
                                    policy_id, action, previous_classification, new_classification,
                                    previous_enabled, new_enabled, changed_by, notes
                                ) VALUES (%s, 'blocked_unauthorized', %s, %s, %s, %s, %s, %s);
                                """,
                                [
                                    policy_id,
                                    existing["safety_classification"],
                                    existing["safety_classification"],
                                    bool(existing["is_enabled"]),
                                    bool(existing["is_enabled"]),
                                    audit_actor[:120],
                                    f"HTTP {err_status}: {err_detail}",
                                ],
                            )
        except Exception as audit_exc:
            auth_logger.warning("Failed to write blocked_unauthorized audit record for policy=%s: %s", policy_id, audit_exc)
        raise HTTPException(status_code=err_status, detail=err_detail)

    catalog = _load_policy_catalog()
    known_ids = {p["policy_id"] for p in catalog["policies"]}
    if policy_id not in known_ids and policy_id not in _PROHIBITED_POLICY_IDS and policy_id not in _DIAGNOSTIC_POLICY_IDS:
        raise HTTPException(status_code=404, detail=f"Policy '{policy_id}' not found.")

    notes = body.notes.strip() if (body and body.notes) else None

    with db.connection() as conn:
        with conn.cursor() as cur:
            policy_db_ready = _has_remediation_policy_tables(cur)

            if policy_id in _PROHIBITED_POLICY_IDS:
                if policy_db_ready:
                    cur.execute(
                        """
                        INSERT INTO remediation_policy_audit (
                            policy_id, action, previous_classification, new_classification,
                            previous_enabled, new_enabled, changed_by, notes
                        ) VALUES (%s, 'blocked_tamper', 'PROHIBITED', 'PROHIBITED', FALSE, %s, %s, %s);
                        """,
                        [policy_id, body.enabled, user.username, notes or "Blocked attempt to enable prohibited policy"],
                    )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Policy '{policy_id}' is permanently PROHIBITED and cannot be enabled.",
                )

            if policy_id in _DIAGNOSTIC_POLICY_IDS:
                if policy_db_ready:
                    cur.execute(
                        """
                        INSERT INTO remediation_policy_audit (
                            policy_id, action, previous_classification, new_classification,
                            previous_enabled, new_enabled, changed_by, notes
                        ) VALUES (%s, 'blocked_tamper', 'DIAGNOSTIC_ONLY', 'DIAGNOSTIC_ONLY', TRUE, %s, %s, %s);
                        """,
                        [policy_id, body.enabled, user.username, notes or "Blocked attempt to convert diagnostic-only policy"],
                    )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Policy '{policy_id}' is DIAGNOSTIC_ONLY and cannot be converted into a mutating remediation.",
                )

            if not policy_db_ready:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Migration 006_remediation_policies.sql has not been executed yet; policy state cannot be persisted.",
                )

            cur.execute(
                """
                SELECT policy_id, safety_classification, is_enabled, can_authorize, target_scope
                FROM remediation_policies
                WHERE policy_id = %s;
                """,
                [policy_id],
            )
            current = cur.fetchone()
            if not current:
                raise HTTPException(status_code=404, detail=f"Policy '{policy_id}' not found in database.")
            if not current["can_authorize"] or current["safety_classification"] in {"PROHIBITED", "DIAGNOSTIC_ONLY"}:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Policy '{policy_id}' cannot be authorized.",
                )

            prev_cls = current["safety_classification"]
            prev_en = bool(current["is_enabled"])
            if body.enabled:
                new_cls = "APPROVED_AUTONOMOUS"
                new_en = True
                action = "authorized" if prev_cls == "DISABLED_PENDING_REVIEW" else "enabled"
                cur.execute(
                    """
                    UPDATE remediation_policies
                    SET safety_classification = %s,
                        is_enabled = TRUE,
                        approved_by = COALESCE(approved_by, %s),
                        approved_at = COALESCE(approved_at, NOW()),
                        updated_by = %s,
                        updated_at = NOW()
                    WHERE policy_id = %s
                    RETURNING
                        policy_id, name, description, safety_classification, is_enabled, can_authorize,
                        target_scope, eligible_device_types, trigger_conditions, prerequisites,
                        cooldown_minutes, max_attempts_per_incident, timeout_seconds, rollback_behavior,
                        policy_version, approved_by, approved_at, updated_by, updated_at;
                    """,
                    [new_cls, user.username, user.username, policy_id],
                )
            else:
                new_cls = (
                    "DISABLED_PENDING_REVIEW"
                    if current.get("target_scope") == "client_device"
                    else prev_cls
                )
                new_en = False
                action = "disabled"
                cur.execute(
                    """
                    UPDATE remediation_policies
                    SET safety_classification = %s,
                        is_enabled = FALSE,
                        updated_by = %s,
                        updated_at = NOW()
                    WHERE policy_id = %s
                    RETURNING
                        policy_id, name, description, safety_classification, is_enabled, can_authorize,
                        target_scope, eligible_device_types, trigger_conditions, prerequisites,
                        cooldown_minutes, max_attempts_per_incident, timeout_seconds, rollback_behavior,
                        policy_version, approved_by, approved_at, updated_by, updated_at;
                    """,
                    [new_cls, user.username, policy_id],
                )
            updated_policy = _serialize_row(cur.fetchone())

            cur.execute(
                """
                INSERT INTO remediation_policy_audit (
                    policy_id, action, previous_classification, new_classification,
                    previous_enabled, new_enabled, changed_by, notes
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s);
                """,
                [policy_id, action, prev_cls, new_cls, prev_en, new_en, user.username, notes],
            )

    return {"policy": updated_policy, "action": action}


@router.get("/remediations")
def list_remediations(
    device_id: Optional[int] = Query(default=None, ge=1),
    success: Optional[bool] = Query(default=None),
    status_filter: Optional[str] = Query(
        default=None,
        alias="status",
        pattern="^(skipped|blocked|dry_run|running|succeeded|failed|verification_failed|automatic|failed_all|skipped_or_blocked)$",
    ),
    search: Optional[str] = Query(default=None, max_length=100),
    hours: Optional[int] = Query(default=None, ge=1, le=2160),
    page: int = Query(default=1, ge=1, le=500),
    page_size: int = Query(default=50, ge=1, le=200),
    user: SessionUser = Depends(get_current_user),
    db: DatabaseManager = Depends(_get_db),
):
    where_clauses: List[str] = []
    params: List[Any] = []

    if device_id is not None:
        where_clauses.append("rl.device_id = %s")
        params.append(device_id)
    if success is not None:
        where_clauses.append("rl.success = %s")
        params.append(success)
    if hours is not None:
        where_clauses.append("rl.executed_at >= NOW() - (%s * INTERVAL '1 hour')")
        params.append(hours)

    with db.connection() as conn:
        with conn.cursor() as cur:
            rich = _has_rich_remediation_columns(cur)

            if status_filter:
                if status_filter == "automatic":
                    if rich:
                        where_clauses.append("rl.status IN ('running', 'succeeded', 'failed', 'verification_failed')")
                elif status_filter == "failed_all":
                    if rich:
                        where_clauses.append("rl.status IN ('failed', 'verification_failed')")
                    else:
                        where_clauses.append("rl.success = FALSE")
                elif status_filter == "skipped_or_blocked":
                    if rich:
                        where_clauses.append("rl.status IN ('skipped', 'blocked')")
                    else:
                        where_clauses.append("1 = 0")
                elif rich:
                    where_clauses.append("rl.status = %s")
                    params.append(status_filter)
                else:
                    if status_filter == "succeeded":
                        where_clauses.append("rl.success = TRUE")
                    elif status_filter == "failed":
                        where_clauses.append("rl.success = FALSE")
                    else:
                        where_clauses.append("1 = 0")

            if search and search.strip():
                like = f"%{search.strip()}%"
                if rich:
                    where_clauses.append(
                        "(COALESCE(md.computer_name,'MONITORING-ENGINE') ILIKE %s OR rl.action_name ILIKE %s OR COALESCE(rl.remediation_id,'') ILIKE %s OR COALESCE(rl.target_name,'') ILIKE %s OR COALESCE(rl.result_message,'') ILIKE %s OR COALESCE(rl.failure_reason,'') ILIKE %s)"
                    )
                    params.extend([like, like, like, like, like, like])
                else:
                    where_clauses.append(
                        "(COALESCE(md.computer_name,'MONITORING-ENGINE') ILIKE %s OR rl.action_name ILIKE %s OR COALESCE(rl.target_name,'') ILIKE %s OR COALESCE(rl.result_message,'') ILIKE %s)"
                    )
                    params.extend([like, like, like, like])

            where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
            offset = (page - 1) * page_size

            if rich:
                cur.execute(
                    """
                    SELECT
                        COUNT(*) AS total_attempts,
                        COUNT(*) FILTER (WHERE status IN ('running', 'succeeded', 'failed', 'verification_failed')) AS automatic_executions,
                        COUNT(*) FILTER (WHERE status = 'succeeded') AS succeeded_count,
                        COUNT(*) FILTER (WHERE status = 'failed') AS failed_only_count,
                        COUNT(*) FILTER (WHERE status IN ('failed', 'verification_failed')) AS failed_count,
                        COUNT(*) FILTER (WHERE status = 'verification_failed') AS verification_failed_count,
                        COUNT(*) FILTER (WHERE status = 'skipped') AS skipped_only_count,
                        COUNT(*) FILTER (WHERE status = 'blocked') AS blocked_only_count,
                        COUNT(*) FILTER (WHERE status IN ('skipped', 'blocked')) AS skipped_or_blocked_count,
                        COUNT(*) FILTER (WHERE status = 'dry_run') AS dry_run_count,
                        MAX(executed_at) AS latest_activity_at
                    FROM remediation_logs;
                    """
                )
            else:
                cur.execute(
                    """
                    SELECT
                        COUNT(*) AS total_attempts,
                        COUNT(*) AS automatic_executions,
                        COUNT(*) FILTER (WHERE success = TRUE) AS succeeded_count,
                        COUNT(*) FILTER (WHERE success = FALSE) AS failed_only_count,
                        COUNT(*) FILTER (WHERE success = FALSE) AS failed_count,
                        0 AS verification_failed_count,
                        0 AS skipped_only_count,
                        0 AS blocked_only_count,
                        0 AS skipped_or_blocked_count,
                        0 AS dry_run_count,
                        MAX(executed_at) AS latest_activity_at
                    FROM remediation_logs;
                    """
                )
            summary = _serialize_row(cur.fetchone()) or {}

            if rich:
                cur.execute(
                    """
                    SELECT
                        COALESCE(remediation_id, action_name) AS remediation_id,
                        COUNT(*) AS total_count,
                        COUNT(*) FILTER (WHERE status = 'succeeded') AS succeeded_count
                    FROM remediation_logs
                    GROUP BY COALESCE(remediation_id, action_name)
                    ORDER BY total_count DESC, remediation_id ASC
                    LIMIT 5;
                    """
                )
            else:
                cur.execute(
                    """
                    SELECT
                        action_name AS remediation_id,
                        COUNT(*) AS total_count,
                        COUNT(*) FILTER (WHERE success = TRUE) AS succeeded_count
                    FROM remediation_logs
                    GROUP BY action_name
                    ORDER BY total_count DESC, remediation_id ASC
                    LIMIT 5;
                    """
                )
            top_remediations = _serialize_rows(cur.fetchall())

            cur.execute(
                f"""
                SELECT COUNT(*) AS total
                FROM remediation_logs rl
                LEFT JOIN monitored_devices md ON md.id = rl.device_id
                {where_sql};
                """,
                params,
            )
            total = int(cur.fetchone()["total"])

            if rich:
                select_cols = """
                    rl.id, rl.incident_id, rl.device_id,
                    COALESCE(md.computer_name, 'MONITORING-ENGINE') AS computer_name,
                    md.department,
                    rl.remediation_id, rl.action_name, rl.target_name, rl.status,
                    rl.description, rl.execution_result, rl.verification_result, rl.failure_reason,
                    rl.is_dry_run, rl.success, rl.result_message, rl.duration_ms, rl.executed_at
                """
            else:
                select_cols = """
                    rl.id, rl.incident_id, rl.device_id,
                    COALESCE(md.computer_name, 'MONITORING-ENGINE') AS computer_name,
                    md.department,
                    NULL::text AS remediation_id, rl.action_name, rl.target_name,
                    CASE WHEN rl.success THEN 'succeeded' ELSE 'failed' END AS status,
                    NULL::text AS description, NULL::text AS execution_result,
                    CASE WHEN rl.success THEN 'Verified' ELSE 'Failed' END AS verification_result,
                    CASE WHEN rl.success THEN NULL ELSE rl.result_message END AS failure_reason,
                    FALSE AS is_dry_run, rl.success, rl.result_message, rl.duration_ms, rl.executed_at
                """

            cur.execute(
                f"""
                SELECT
                    {select_cols}
                FROM remediation_logs rl
                LEFT JOIN monitored_devices md ON md.id = rl.device_id
                {where_sql}
                ORDER BY rl.executed_at DESC
                LIMIT %s OFFSET %s;
                """,
                params + [page_size, offset],
            )
            items = _serialize_rows(cur.fetchall())

    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "summary": {
            "total_attempts": summary.get("total_attempts", 0),
            "automatic_executions": summary.get("automatic_executions", 0),
            "succeeded": summary.get("succeeded_count", 0),
            "failed": summary.get("failed_count", 0),
            "failed_only": summary.get("failed_only_count", 0),
            "verification_failed": summary.get("verification_failed_count", 0),
            "skipped": summary.get("skipped_only_count", 0),
            "blocked": summary.get("blocked_only_count", 0),
            "skipped_or_blocked": summary.get("skipped_or_blocked_count", 0),
            "dry_run": summary.get("dry_run_count", 0),
            "latest_activity_at": summary.get("latest_activity_at"),
            "top_remediations": top_remediations,
        },
    }


@router.get("/performance")
def get_performance(
    hours: int = Query(default=24, ge=1, le=720),
    device_id: Optional[int] = Query(default=None, ge=1),
    department: Optional[str] = Query(default=None, max_length=100),
    user: SessionUser = Depends(get_current_user),
    db: DatabaseManager = Depends(_get_db),
):
    bucket_seconds = 300 if hours <= 6 else (900 if hours <= 72 else 3600)
    where_clauses = ["dm.sampled_at >= NOW() - (%s * INTERVAL '1 hour')", "md.is_enabled = TRUE"]
    params: List[Any] = [hours]

    if device_id is not None:
        where_clauses.append("md.id = %s")
        params.append(device_id)
    if department and department.strip():
        where_clauses.append("md.department = %s")
        params.append(department.strip())

    where_sql = "WHERE " + " AND ".join(where_clauses)

    with db.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT
                    to_timestamp(FLOOR(EXTRACT(EPOCH FROM dm.sampled_at) / %s) * %s) AS bucket,
                    ROUND(AVG(dm.cpu_pct), 1) AS avg_cpu_pct,
                    ROUND(MAX(dm.cpu_pct), 1) AS max_cpu_pct,
                    ROUND(AVG(dm.ram_used_pct), 1) AS avg_ram_used_pct,
                    ROUND(MAX(dm.ram_used_pct), 1) AS max_ram_used_pct,
                    ROUND(AVG(dm.c_disk_used_pct), 1) AS avg_disk_used_pct,
                    ROUND(MAX(dm.c_disk_used_pct), 1) AS max_disk_used_pct,
                    ROUND(100.0 * COUNT(*) FILTER (WHERE dm.ping_ok) / NULLIF(COUNT(*), 0), 1) AS ping_availability_pct,
                    ROUND(100.0 * COUNT(*) FILTER (WHERE dm.winrm_ok) / NULLIF(COUNT(*), 0), 1) AS winrm_availability_pct,
                    COUNT(*) AS sample_count
                FROM device_metrics dm
                JOIN monitored_devices md ON md.id = dm.device_id
                {where_sql}
                GROUP BY bucket
                ORDER BY bucket ASC;
                """,
                [bucket_seconds, bucket_seconds] + params,
            )
            series = _serialize_rows(cur.fetchall())

            cur.execute(
                f"""
                SELECT
                    md.id AS device_id,
                    md.computer_name,
                    md.department,
                    md.device_type,
                    ROUND(AVG(dm.cpu_pct), 1) AS avg_cpu_pct,
                    ROUND(MAX(dm.cpu_pct), 1) AS max_cpu_pct,
                    ROUND(AVG(dm.ram_used_pct), 1) AS avg_ram_used_pct,
                    ROUND(AVG(dm.c_disk_used_pct), 1) AS avg_disk_used_pct,
                    ROUND(100.0 * COUNT(*) FILTER (WHERE dm.winrm_ok) / NULLIF(COUNT(*), 0), 1) AS availability_pct,
                    COUNT(*) AS sample_count
                FROM device_metrics dm
                JOIN monitored_devices md ON md.id = dm.device_id
                {where_sql}
                GROUP BY md.id, md.computer_name, md.department, md.device_type
                ORDER BY md.computer_name ASC;
                """,
                params,
            )
            device_summary = _serialize_rows(cur.fetchall())

    return {
        "hours": hours,
        "bucket_minutes": bucket_seconds // 60,
        "series": series,
        "device_summary": device_summary,
    }

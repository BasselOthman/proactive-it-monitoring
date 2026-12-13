"""Authenticated n8n notification outbox, deduplication state, and health endpoints."""

from datetime import datetime
from decimal import Decimal
import hmac
import json
import logging
import re
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from ..config import PortalConfig
from ..db import DatabaseManager
from ..security import SessionUser, get_config, get_current_user


router = APIRouter(prefix="/api/notifications", tags=["notifications"])
notify_logger = logging.getLogger("proactive_portal.notifications")

_ALLOWED_CRITICAL_CATEGORIES = {
    "server_unavailable",
    "dc_unavailable",
    "monitoring_db_unavailable",
    "companion_app_db_unavailable",
    "monitoring_engine_down",
    "security_incident",
    "remediation_failed",
    "server_cpu_sustained",
    "server_ram_sustained",
    "server_service_stopped",
    "server_disk_sustained",
    "server_predictive_critical",
}

_EXCLUDED_DEVICE_TYPES = {"workstation", "laptop"}

_SECRET_REDACT_PATTERNS = [
    re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|authorization)\s*[:=]\s*\S+"),
    re.compile(r"(?i)([a-z0-9+.\-]+://[^:\s/]+:)([^@\s]+)(@)"),
]


def _get_db(request: Request) -> DatabaseManager:
    return request.app.state.db


def _sanitize_error(msg: Optional[str], max_len: int = 1000) -> Optional[str]:
    if not msg:
        return None
    cleaned = str(msg).strip()
    for pat in _SECRET_REDACT_PATTERNS:
        if pat.groups >= 3:
            cleaned = pat.sub(r"\1***REDACTED***\3", cleaned)
        else:
            cleaned = pat.sub(r"\1=***REDACTED***", cleaned)
    return cleaned[:max_len]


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


def _has_notification_tables(cur) -> bool:
    cur.execute(
        """
        SELECT COUNT(*) AS tbl_count
        FROM information_schema.tables
        WHERE table_schema = 'public'
          AND table_name IN (
              'notification_states',
              'notification_outbox',
              'notification_health_events',
              'sustained_metric_windows'
          );
        """
    )
    row = cur.fetchone()
    return bool(row and int(row["tbl_count"]) >= 4)


def _require_notify_token(
    x_proactive_notify_token: Optional[str] = Header(default=None, alias="X-Monitor-Notify-Token"),
    config: PortalConfig = Depends(get_config),
) -> str:
    expected = config.resolve_notify_token()
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Notification API token is not configured.",
        )
    if not x_proactive_notify_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-Monitor-Notify-Token header.",
        )
    if not hmac.compare_digest(x_proactive_notify_token.strip().encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid notification API token.",
        )
    return "n8n_service"


def _is_eligible_outbox_row(row: Dict[str, Any]) -> Optional[str]:
    """Return None if eligible, or a suppression reason string if ineligible."""
    device_type = str(row.get("device_type") or "").strip().lower()
    category = str(row.get("category") or "").strip().lower()
    event_kind = str(row.get("event_kind") or "").strip().lower()
    severity = str(row.get("severity") or "").strip().lower()
    fingerprint = str(row.get("incident_fingerprint") or "").strip()
    computer_name = str(row.get("computer_name") or "").strip()

    if not fingerprint or not computer_name or not category:
        return "Malformed outbox row: missing required fingerprint, computer_name, or category."
    if device_type in _EXCLUDED_DEVICE_TYPES and category != "remediation_failed":
        return f"Excluded device_type '{device_type}' for category '{category}'."
    if category not in _ALLOWED_CRITICAL_CATEGORIES:
        return f"Ineligible notification category '{category}'."
    if event_kind == "critical_alert" and severity != "critical":
        return f"Non-critical severity '{severity}' rejected for critical_alert."
    return None


def _reap_stale_processing(cur, claim_timeout_minutes: int) -> None:
    """Mark timed-out 'processing' items as dead_letter instead of blindly re-sending."""
    cur.execute(
        """
        UPDATE notification_outbox
        SET delivery_status = 'dead_letter',
            last_error = 'Worker claim timeout; delivery status uncertain (manual verification required)',
            updated_at = NOW()
        WHERE delivery_status = 'processing'
          AND claimed_at IS NOT NULL
          AND claimed_at < NOW() - (%s * INTERVAL '1 minute')
        RETURNING id;
        """,
        (max(1, int(claim_timeout_minutes)),),
    )
    timed_out = cur.fetchall()
    for row in timed_out:
        cur.execute(
            """
            INSERT INTO notification_health_events (source, status, outbox_id, error_message, details)
            VALUES (%s, 'degraded', %s, %s, %s::jsonb);
            """,
            (
                "portal_outbox_reaper",
                row["id"],
                "Claim timeout; delivery status uncertain (marked dead_letter to prevent duplicate email).",
                json.dumps({"reason": "claim_timeout_uncertain"}),
            ),
        )


class OutboxAckBody(BaseModel):
    status: Literal["sent", "failed", "uncertain"]
    error_message: Optional[str] = Field(default=None, max_length=1500)
    worker_id: Optional[str] = Field(default="n8n", max_length=120)


class NotificationHealthBody(BaseModel):
    source: str = Field(..., min_length=2, max_length=60)
    status: Literal["healthy", "degraded", "failed"]
    outbox_id: Optional[int] = Field(default=None, ge=1)
    error_message: Optional[str] = Field(default=None, max_length=1500)
    details: Optional[Dict[str, Any]] = None


@router.get("/pending")
def claim_pending_notifications(
    kind: Optional[str] = Query(default=None, pattern="^(critical_alert|recovery_alert)$"),
    limit: int = Query(default=20, ge=1, le=100),
    worker_id: str = Query(default="n8n", max_length=80),
    _caller: str = Depends(_require_notify_token),
    db: DatabaseManager = Depends(_get_db),
    config: PortalConfig = Depends(get_config),
):
    """Atomically claim due critical or recovery outbox rows using FOR UPDATE SKIP LOCKED."""
    valid_items: List[Dict[str, Any]] = []
    with db.connection() as conn:
        with conn.cursor() as cur:
            if not _has_notification_tables(cur):
                return {
                    "items": [],
                    "migration_ready": False,
                    "mode": config.notifications.mode,
                    "portal_url": config.notifications.portal_url,
                }

            _reap_stale_processing(cur, config.notifications.claim_timeout_minutes)

            kind_clause = "AND event_kind = %s" if kind else ""
            params: List[Any] = []
            if kind:
                params.append(kind)
            params.extend([limit, worker_id.strip() or "n8n"])

            cur.execute(
                f"""
                WITH due AS (
                    SELECT id
                    FROM notification_outbox
                    WHERE (
                        delivery_status = 'pending'
                        OR (
                            delivery_status = 'failed'
                            AND next_attempt_at <= NOW()
                            AND attempt_count < max_attempts
                        )
                    )
                    {kind_clause}
                    ORDER BY created_at ASC, id ASC
                    LIMIT %s
                    FOR UPDATE SKIP LOCKED
                )
                UPDATE notification_outbox o
                SET delivery_status = 'processing',
                    claimed_at = NOW(),
                    claimed_by = %s,
                    attempt_count = o.attempt_count + 1,
                    updated_at = NOW()
                FROM due
                WHERE o.id = due.id
                RETURNING o.*;
                """,
                params,
            )
            claimed_rows = cur.fetchall()

            for row in claimed_rows:
                reason = _is_eligible_outbox_row(row)
                if not reason and row.get("event_kind") == "recovery_alert" and row.get("notification_state_id"):
                    cur.execute(
                        "SELECT is_alert_delivered FROM notification_states WHERE id = %s;",
                        (row["notification_state_id"],),
                    )
                    st = cur.fetchone()
                    if not st or not bool(st["is_alert_delivered"]):
                        reason = "Recovery suppressed: initial critical alert was not delivered."

                if reason:
                    cur.execute(
                        """
                        UPDATE notification_outbox
                        SET delivery_status = 'suppressed',
                            last_error = %s,
                            updated_at = NOW()
                        WHERE id = %s;
                        """,
                        (reason, row["id"]),
                    )
                    continue

                valid_items.append(_serialize_row(row))  # type: ignore[arg-type]

    return {
        "items": valid_items,
        "migration_ready": True,
        "mode": config.notifications.mode,
        "portal_url": config.notifications.portal_url,
    }


@router.post("/outbox/{outbox_id}/claim")
def claim_specific_outbox_item(
    outbox_id: int,
    worker_id: str = Query(default="n8n_webhook", max_length=80),
    _caller: str = Depends(_require_notify_token),
    db: DatabaseManager = Depends(_get_db),
    config: PortalConfig = Depends(get_config),
):
    """Atomically claim a specific outbox item when triggered by real-time webhook."""
    with db.connection() as conn:
        with conn.cursor() as cur:
            if not _has_notification_tables(cur):
                return {"claimed": False, "reason": "migration_not_applied"}

            cur.execute(
                """
                WITH target AS (
                    SELECT id
                    FROM notification_outbox
                    WHERE id = %s
                      AND (
                          delivery_status = 'pending'
                          OR (
                              delivery_status = 'failed'
                              AND next_attempt_at <= NOW()
                              AND attempt_count < max_attempts
                          )
                      )
                    FOR UPDATE SKIP LOCKED
                )
                UPDATE notification_outbox o
                SET delivery_status = 'processing',
                    claimed_at = NOW(),
                    claimed_by = %s,
                    attempt_count = o.attempt_count + 1,
                    updated_at = NOW()
                FROM target
                WHERE o.id = target.id
                RETURNING o.*;
                """,
                (outbox_id, worker_id.strip() or "n8n_webhook"),
            )
            row = cur.fetchone()
            if not row:
                return {"claimed": False, "reason": "already_claimed_or_sent"}

            reason = _is_eligible_outbox_row(row)
            if not reason and row.get("event_kind") == "recovery_alert" and row.get("notification_state_id"):
                cur.execute(
                    "SELECT is_alert_delivered FROM notification_states WHERE id = %s;",
                    (row["notification_state_id"],),
                )
                st = cur.fetchone()
                if not st or not bool(st["is_alert_delivered"]):
                    reason = "Recovery suppressed: initial critical alert was not delivered."

            if reason:
                cur.execute(
                    """
                    UPDATE notification_outbox
                    SET delivery_status = 'suppressed',
                        last_error = %s,
                        updated_at = NOW()
                    WHERE id = %s;
                    """,
                    (reason, row["id"]),
                )
                return {"claimed": False, "reason": reason}

            return {
                "claimed": True,
                "item": _serialize_row(row),
                "mode": config.notifications.mode,
                "portal_url": config.notifications.portal_url,
            }


@router.post("/outbox/{outbox_id}/ack")
def acknowledge_outbox_delivery(
    outbox_id: int,
    body: OutboxAckBody,
    _caller: str = Depends(_require_notify_token),
    db: DatabaseManager = Depends(_get_db),
):
    """Record final SMTP delivery outcome (sent, failed with bounded backoff, or uncertain)."""
    clean_err = _sanitize_error(body.error_message)

    with db.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, notification_state_id, event_kind, incident_id, attempt_count, max_attempts, delivery_status
                FROM notification_outbox
                WHERE id = %s
                FOR UPDATE;
                """,
                (outbox_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Outbox item not found.")

            state_id = row.get("notification_state_id")
            event_kind = row.get("event_kind")
            incident_id = row.get("incident_id")
            attempts = int(row.get("attempt_count") or 1)
            max_attempts = int(row.get("max_attempts") or 5)

            if body.status == "sent":
                cur.execute(
                    """
                    UPDATE notification_outbox
                    SET delivery_status = 'sent',
                        sent_at = NOW(),
                        last_error = NULL,
                        updated_at = NOW()
                    WHERE id = %s
                    RETURNING id, delivery_status, sent_at;
                    """,
                    (outbox_id,),
                )
                updated = cur.fetchone()

                if state_id:
                    if event_kind == "critical_alert":
                        cur.execute(
                            """
                            UPDATE notification_states
                            SET lifecycle_state = 'alert_sent',
                                is_alert_delivered = TRUE,
                                alert_sent_at = COALESCE(alert_sent_at, NOW()),
                                last_error = NULL,
                                updated_at = NOW()
                            WHERE id = %s;
                            """,
                            (state_id,),
                        )
                    else:
                        cur.execute(
                            """
                            UPDATE notification_states
                            SET lifecycle_state = 'recovered',
                                recovery_sent_at = COALESCE(recovery_sent_at, NOW()),
                                last_error = NULL,
                                updated_at = NOW()
                            WHERE id = %s;
                            """,
                            (state_id,),
                        )

                if incident_id:
                    cur.execute(
                        "UPDATE monitoring_incidents SET last_notified_at = NOW() WHERE id = %s;",
                        (incident_id,),
                    )

                notify_logger.info("Outbox #%s (%s) marked sent.", outbox_id, event_kind)
                return {"ok": True, "outbox": _serialize_row(updated)}

            if body.status == "uncertain":
                msg = clean_err or "SMTP delivery outcome uncertain; stopped retries to prevent duplicate alerts."
                cur.execute(
                    """
                    UPDATE notification_outbox
                    SET delivery_status = 'dead_letter',
                        last_error = %s,
                        updated_at = NOW()
                    WHERE id = %s
                    RETURNING id, delivery_status, last_error;
                    """,
                    (msg, outbox_id),
                )
                updated = cur.fetchone()
                cur.execute(
                    """
                    INSERT INTO notification_health_events (source, status, outbox_id, error_message, details)
                    VALUES (%s, 'failed', %s, %s, %s::jsonb);
                    """,
                    (
                        body.worker_id or "n8n",
                        outbox_id,
                        msg,
                        json.dumps({"event_kind": event_kind, "attempt_count": attempts, "uncertain": True}),
                    ),
                )
                return {"ok": True, "outbox": _serialize_row(updated)}

            # status == 'failed'
            exhausted = attempts >= max_attempts
            new_delivery = "dead_letter" if exhausted else "failed"
            backoff_mins = min(60, 2 ** min(attempts, 6))
            err_text = clean_err or "SMTP delivery failed."

            cur.execute(
                """
                UPDATE notification_outbox
                SET delivery_status = %s,
                    next_attempt_at = NOW() + (%s * INTERVAL '1 minute'),
                    last_error = %s,
                    updated_at = NOW()
                WHERE id = %s
                RETURNING id, delivery_status, attempt_count, max_attempts, next_attempt_at, last_error;
                """,
                (new_delivery, backoff_mins, err_text, outbox_id),
            )
            updated = cur.fetchone()

            if state_id and event_kind == "critical_alert":
                cur.execute(
                    """
                    UPDATE notification_states
                    SET lifecycle_state = CASE WHEN is_alert_delivered THEN lifecycle_state ELSE 'alert_failed' END,
                        retry_count = retry_count + 1,
                        last_error = %s,
                        updated_at = NOW()
                    WHERE id = %s;
                    """,
                    (err_text, state_id),
                )
            elif state_id:
                cur.execute(
                    """
                    UPDATE notification_states
                    SET retry_count = retry_count + 1,
                        last_error = %s,
                        updated_at = NOW()
                    WHERE id = %s;
                    """,
                    (err_text, state_id),
                )

            cur.execute(
                """
                INSERT INTO notification_health_events (source, status, outbox_id, error_message, details)
                VALUES (%s, %s, %s, %s, %s::jsonb);
                """,
                (
                    body.worker_id or "n8n",
                    "failed" if exhausted else "degraded",
                    outbox_id,
                    err_text,
                    json.dumps(
                        {
                            "event_kind": event_kind,
                            "attempt_count": attempts,
                            "max_attempts": max_attempts,
                            "backoff_minutes": backoff_mins,
                        }
                    ),
                ),
            )
            notify_logger.warning("Outbox #%s (%s) failed (status=%s): %s", outbox_id, event_kind, new_delivery, err_text)
            return {"ok": True, "outbox": _serialize_row(updated)}


@router.post("/health")
def record_notification_health(
    body: NotificationHealthBody,
    _caller: str = Depends(_require_notify_token),
    db: DatabaseManager = Depends(_get_db),
):
    """Record visible workflow or SMTP health events without triggering recursive alert emails."""
    clean_err = _sanitize_error(body.error_message)
    details_json = json.dumps(body.details or {})
    with db.connection() as conn:
        with conn.cursor() as cur:
            if not _has_notification_tables(cur):
                return {"ok": False, "migration_ready": False}
            cur.execute(
                """
                INSERT INTO notification_health_events (source, status, outbox_id, error_message, details)
                VALUES (%s, %s, %s, %s, %s::jsonb)
                RETURNING id, source, status, outbox_id, error_message, recorded_at;
                """,
                (body.source.strip(), body.status, body.outbox_id, clean_err, details_json),
            )
            row = cur.fetchone()
    return {"ok": True, "event": _serialize_row(row)}


@router.get("/health")
def get_notification_health(
    user: SessionUser = Depends(get_current_user),
    db: DatabaseManager = Depends(_get_db),
    config: PortalConfig = Depends(get_config),
):
    """Read-only summary of notification pipeline health, outbox counts, and recent delivery failures."""
    with db.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 AS ok;")
            db_ok = bool(cur.fetchone())

            if not _has_notification_tables(cur):
                return {
                    "db_ok": db_ok,
                    "migration_ready": False,
                    "notifications_enabled": config.notifications.enabled,
                    "mode": config.notifications.mode,
                    "outbox_counts": {},
                    "recent_health_events": [],
                }

            cur.execute(
                """
                SELECT
                    COUNT(*) FILTER (WHERE delivery_status = 'pending') AS pending,
                    COUNT(*) FILTER (WHERE delivery_status = 'processing') AS processing,
                    COUNT(*) FILTER (WHERE delivery_status = 'sent') AS sent,
                    COUNT(*) FILTER (WHERE delivery_status = 'failed') AS failed,
                    COUNT(*) FILTER (WHERE delivery_status = 'dead_letter') AS dead_letter,
                    COUNT(*) FILTER (WHERE delivery_status = 'suppressed') AS suppressed
                FROM notification_outbox;
                """
            )
            counts = _serialize_row(cur.fetchone()) or {}

            cur.execute(
                """
                SELECT id, source, status, outbox_id, error_message, details, recorded_at
                FROM notification_health_events
                ORDER BY recorded_at DESC
                LIMIT 10;
                """
            )
            events = [_serialize_row(r) for r in cur.fetchall()]

            cur.execute(
                """
                SELECT
                    COUNT(*) FILTER (WHERE lifecycle_state IN ('pending_alert', 'alert_sent', 'alert_failed')) AS active_alerts,
                    COUNT(*) FILTER (WHERE lifecycle_state = 'recovered') AS recovered_alerts
                FROM notification_states;
                """
            )
            state_counts = _serialize_row(cur.fetchone()) or {}

    has_failures = (counts.get("dead_letter", 0) > 0) or (counts.get("failed", 0) > 0)
    pipeline_status = "degraded" if has_failures else "healthy"

    return {
        "db_ok": db_ok,
        "migration_ready": True,
        "pipeline_status": pipeline_status,
        "notifications_enabled": config.notifications.enabled,
        "mode": config.notifications.mode,
        "outbox_counts": counts,
        "state_counts": state_counts,
        "recent_health_events": events,
    }

"""Signed HttpOnly session cookies, CSRF protection, and FastAPI auth dependencies."""

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import secrets
import time
from typing import List, Optional

from fastapi import Depends, Header, HTTPException, Request, status

from .config import PortalConfig
from .win_auth import AuthenticatedPrincipal


@dataclass(frozen=True)
class SessionUser:
    username: str
    domain: str
    groups: List[str]
    csrf_token: str
    issued_at: int
    expires_at: int
    is_authenticated: bool = True


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * ((4 - len(encoded) % 4) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


class SessionManager:
    """Creates and verifies HMAC-SHA256 signed session tokens."""

    def __init__(self, config: PortalConfig) -> None:
        self._config = config

    def create_token(self, principal: AuthenticatedPrincipal) -> tuple[str, SessionUser]:
        now = int(time.time())
        exp = now + self._config.auth.session_ttl_minutes * 60
        csrf = _b64url_encode(secrets.token_bytes(24))
        payload = {
            "sub": principal.username,
            "dom": principal.domain,
            "grp": principal.groups,
            "csrf": csrf,
            "iat": now,
            "exp": exp,
        }
        body = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        secret = self._config.resolve_session_secret()
        sig = hmac.new(secret, body.encode("ascii"), hashlib.sha256).digest()
        token = f"{body}.{_b64url_encode(sig)}"
        user = SessionUser(
            username=principal.username,
            domain=principal.domain,
            groups=list(principal.groups),
            csrf_token=csrf,
            issued_at=now,
            expires_at=exp,
        )
        return token, user

    def verify_token(self, token: Optional[str]) -> Optional[SessionUser]:
        if not token or "." not in token:
            return None
        try:
            body, sig_b64 = token.split(".", 1)
            secret = self._config.resolve_session_secret()
            expected_sig = hmac.new(secret, body.encode("ascii"), hashlib.sha256).digest()
            actual_sig = _b64url_decode(sig_b64)
            if not hmac.compare_digest(expected_sig, actual_sig):
                return None
            payload = json.loads(_b64url_decode(body).decode("utf-8"))
            now = int(time.time())
            if int(payload.get("exp", 0)) <= now:
                return None
            username = str(payload["sub"])
            if username.lower() in {u.lower() for u in self._config.auth.denied_users}:
                return None
            return SessionUser(
                username=username,
                domain=str(payload["dom"]),
                groups=list(payload.get("grp", [])),
                csrf_token=str(payload["csrf"]),
                issued_at=int(payload["iat"]),
                expires_at=int(payload["exp"]),
            )
        except Exception:
            return None


def get_config(request: Request) -> PortalConfig:
    return request.app.state.config


def get_session_manager(request: Request) -> SessionManager:
    return request.app.state.session_manager


_OPEN_LAN_USER = SessionUser(
    username="lan-operator",
    domain="CORP",
    groups=["Open-LAN-Preview"],
    csrf_token="open-lan-csrf",
    issued_at=0,
    expires_at=0,
    is_authenticated=False,
)


def is_policy_admin(user: SessionUser, config: PortalConfig) -> bool:
    """Return True only for an authenticated AD session in PolicyAdminGroups or PolicyAdminUsers."""
    if not user or not user.is_authenticated:
        return False
    denied = {u.lower() for u in config.auth.denied_users}
    if user.username.lower() in denied:
        return False
    admin_users = {u.lower() for u in (config.auth.policy_admin_users or [])}
    if user.username.lower() in admin_users:
        return True
    admin_groups = {g.lower() for g in (config.auth.policy_admin_groups or [])}
    for grp in (user.groups or []):
        short = str(grp).split("\\", 1)[-1].lower()
        if str(grp).lower() in admin_groups or short in admin_groups:
            return True
    return False


def get_optional_authenticated_user(
    request: Request,
    config: PortalConfig,
    sessions: SessionManager,
) -> Optional[SessionUser]:
    token = request.cookies.get(config.auth.cookie_name)
    return sessions.verify_token(token)


def get_current_user(
    request: Request,
    config: PortalConfig = Depends(get_config),
    sessions: SessionManager = Depends(get_session_manager),
) -> SessionUser:
    auth_user = get_optional_authenticated_user(request, config, sessions)
    if auth_user is not None:
        return auth_user
    if not config.auth.require_auth:
        return _OPEN_LAN_USER
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required.",
    )


def require_csrf(
    request: Request,
    config: PortalConfig = Depends(get_config),
    user: SessionUser = Depends(get_current_user),
    x_csrf_token: Optional[str] = Header(default=None, alias="X-CSRF-Token"),
) -> SessionUser:
    if not user.is_authenticated and not config.auth.require_auth:
        return user
    if not x_csrf_token or not hmac.compare_digest(x_csrf_token, user.csrf_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token.",
        )
    return user


def verify_policy_admin_request(
    request: Request,
    config: PortalConfig,
    sessions: SessionManager,
    x_csrf_token: Optional[str],
) -> tuple[Optional[SessionUser], Optional[tuple[int, str, str]]]:
    """
    Strictly verify AD session + Policy Admin privilege + CSRF for every policy-changing request,
    failing closed even when general portal viewing runs with RequireAuth=false or RequirePolicyAdminAuth=false.
    Returns (admin_user, None) when authorized, or (user_or_none, (status_code, detail, audit_actor)) on rejection.
    """
    client_ip = request.client.host if request.client else "unknown"
    auth_user = get_optional_authenticated_user(request, config, sessions)
    if auth_user is None or not auth_user.is_authenticated:
        return None, (
            status.HTTP_401_UNAUTHORIZED,
            "Administrator AD authentication is required to modify remediation policies.",
            f"unauthenticated:{client_ip}",
        )
    if not is_policy_admin(auth_user, config):
        return auth_user, (
            status.HTTP_403_FORBIDDEN,
            "Authenticated account lacks administrator authorization (PolicyAdminGroups / PolicyAdminUsers) for policy changes.",
            f"{auth_user.username}@{client_ip}",
        )
    if not x_csrf_token or not hmac.compare_digest(x_csrf_token, auth_user.csrf_token):
        return auth_user, (
            status.HTTP_403_FORBIDDEN,
            "Invalid or missing CSRF token for administrator policy change.",
            f"{auth_user.username}@{client_ip}",
        )
    return auth_user, None

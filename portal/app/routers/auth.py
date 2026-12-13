"""Authentication endpoints for corp.example.com IT personnel."""

import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from ..config import PortalConfig
from ..security import (
    SessionManager,
    SessionUser,
    get_config,
    get_current_user,
    get_session_manager,
    is_policy_admin,
    require_csrf,
)
from ..win_auth import AuthError


logger = logging.getLogger("proactive_portal.auth")
router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=256)


@router.post("/login")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    config: PortalConfig = Depends(get_config),
    sessions: SessionManager = Depends(get_session_manager),
):
    client_ip = request.client.host if request.client else "unknown"
    auth_provider = request.app.state.auth_provider
    try:
        principal = auth_provider.authenticate(payload.username, payload.password, client_ip)
    except AuthError as exc:
        logger.warning("Failed login attempt user=%s ip=%s status=%s", payload.username, client_ip, exc.status_code)
        raise HTTPException(status_code=exc.status_code, detail=exc.message)

    token, session_user = sessions.create_token(principal)
    response.set_cookie(
        key=config.auth.cookie_name,
        value=token,
        max_age=config.auth.session_ttl_minutes * 60,
        httponly=True,
        secure=config.auth.cookie_secure,
        samesite="lax",
        path="/",
    )
    logger.info("Successful portal login user=%s ip=%s", session_user.username, client_ip)
    return {
        "authenticated": True,
        "admin_authenticated": True,
        "is_policy_admin": is_policy_admin(session_user, config),
        "user": {
            "username": session_user.username,
            "domain": session_user.domain,
            "groups": session_user.groups,
        },
        "csrf_token": session_user.csrf_token,
        "expires_at": session_user.expires_at,
    }


@router.post("/logout")
def logout(
    response: Response,
    config: PortalConfig = Depends(get_config),
    user: SessionUser = Depends(require_csrf),
):
    response.delete_cookie(key=config.auth.cookie_name, path="/")
    logger.info("Portal logout user=%s", user.username)
    return {"authenticated": False}


@router.get("/me")
def me(
    user: SessionUser = Depends(get_current_user),
    config: PortalConfig = Depends(get_config),
):
    return {
        "authenticated": True,
        "auth_required": config.auth.require_auth,
        "admin_authenticated": user.is_authenticated,
        "is_policy_admin": is_policy_admin(user, config),
        "user": {
            "username": user.username,
            "domain": user.domain,
            "groups": user.groups,
        },
        "csrf_token": user.csrf_token,
        "expires_at": user.expires_at,
    }

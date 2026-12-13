"""FastAPI application entrypoint for Proactive IT Monitoring Portal (Backend)."""

from contextlib import asynccontextmanager
import logging
import os
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .config import PortalConfig, load_config
from .db import DatabaseManager
from .routers import auth as auth_router
from .routers import monitoring as monitoring_router
from .routers import notifications as notifications_router
from .security import SessionManager
from .win_auth import AuthProvider, WindowsAdAuthProvider


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("proactive_portal")

_PORTAL_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_STATIC_DIR = os.path.join(_PORTAL_ROOT, "static")


def create_app(
    config: Optional[PortalConfig] = None,
    db_manager: Optional[DatabaseManager] = None,
    auth_provider: Optional[AuthProvider] = None,
) -> FastAPI:
    """Application factory supporting dependency overrides for testing."""
    cfg = config or load_config()
    db = db_manager or DatabaseManager(cfg)
    auth_prov = auth_provider or WindowsAdAuthProvider(cfg)
    sessions = SessionManager(cfg)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            db.close()

    app = FastAPI(
        title="Proactive IT Monitoring Portal API",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.config = cfg
    app.state.db = db
    app.state.auth_provider = auth_prov
    app.state.session_manager = sessions

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        else:
            response.headers["Cache-Control"] = "no-cache"
        return response

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception("Unhandled portal error on %s %s", request.method, request.url.path)
        return JSONResponse(status_code=500, content={"detail": "Internal server error."})

    @app.get("/api/health", tags=["health"])
    def health():
        return {"status": "ok", "service": "proactive-monitor-portal"}

    app.include_router(auth_router.router)
    app.include_router(monitoring_router.router)
    app.include_router(notifications_router.router)

    if os.path.isdir(_STATIC_DIR):
        app.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")

        @app.get("/", include_in_schema=False)
        def serve_index():
            return FileResponse(os.path.join(_STATIC_DIR, "index.html"))

    return app


app = create_app()

"""Portal configuration loader with DPAPI and environment secret resolution."""

from dataclasses import dataclass, field
import json
import os
import secrets
from typing import List, Optional

from .dpapi import protect_bytes, unprotect_bytes


@dataclass(frozen=True)
class EnvironmentConfig:
    company_name: str
    domain: str
    domain_fqdn: str
    host: str
    port: int


@dataclass(frozen=True)
class DatabaseConfig:
    host: str
    port: int
    database_name: str
    username: str
    password_env_var: str
    password_dpapi_file: str
    connect_timeout_seconds: int
    statement_timeout_ms: int


@dataclass(frozen=True)
class AuthConfig:
    require_auth: bool
    allowed_ad_groups: List[str]
    allowed_users: List[str]
    denied_users: List[str]
    session_secret_env_var: str
    session_secret_dpapi_file: str
    session_ttl_minutes: int
    cookie_name: str
    cookie_secure: bool
    max_failed_logins: int
    lockout_window_seconds: int
    policy_admin_groups: List[str] = field(default_factory=lambda: ["Domain Admins"])
    policy_admin_users: List[str] = field(default_factory=list)
    require_policy_admin_auth: bool = True


@dataclass(frozen=True)
class MonitoringConfig:
    stale_threshold_minutes: int


@dataclass(frozen=True)
class NotificationsConfig:
    enabled: bool = False
    mode: str = "test"
    api_token_env_var: str = "PROACTIVE_MON_N8N_API_TOKEN"
    api_token_dpapi_file: str = ""
    claim_timeout_minutes: int = 5
    max_retries: int = 5
    portal_url: str = "http://10.0.0.10:8080/"


@dataclass
class PortalConfig:
    environment: EnvironmentConfig
    database: DatabaseConfig
    auth: AuthConfig
    monitoring: MonitoringConfig
    notifications: NotificationsConfig = field(default_factory=NotificationsConfig)
    _session_secret: Optional[bytes] = field(default=None, repr=False)
    _notify_token: Optional[str] = field(default=None, repr=False)

    def resolve_db_password(self) -> str:
        """Resolve DB password from environment variable or DPAPI file without logging."""
        if self.database.password_env_var:
            env_val = os.environ.get(self.database.password_env_var)
            if env_val:
                return env_val

        dpapi_path = self.database.password_dpapi_file
        if dpapi_path and os.path.isfile(dpapi_path):
            with open(dpapi_path, "rb") as f:
                raw = unprotect_bytes(f.read())
            return raw.decode("utf-8")

        raise RuntimeError(
            "Portal database password is not configured in environment or DPAPI secret file."
        )

    def resolve_session_secret(self) -> bytes:
        """Resolve or lazily generate and DPAPI-protect the session signing key."""
        if self._session_secret is not None:
            return self._session_secret

        if self.auth.session_secret_env_var:
            env_val = os.environ.get(self.auth.session_secret_env_var)
            if env_val:
                self._session_secret = env_val.encode("utf-8")
                return self._session_secret

        dpapi_path = self.auth.session_secret_dpapi_file
        if dpapi_path and os.path.isfile(dpapi_path):
            with open(dpapi_path, "rb") as f:
                self._session_secret = unprotect_bytes(f.read())
                return self._session_secret

        # Generate a fresh 256-bit key and persist via DPAPI if directory is writable
        generated = secrets.token_bytes(32)
        if dpapi_path:
            parent = os.path.dirname(dpapi_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(dpapi_path, "wb") as f:
                f.write(protect_bytes(generated))
        self._session_secret = generated
        return self._session_secret

    def resolve_notify_token(self) -> Optional[str]:
        """Resolve dedicated n8n notification API token from env or DPAPI file without logging."""
        if self._notify_token:
            return self._notify_token

        if self.notifications.api_token_env_var:
            env_val = os.environ.get(self.notifications.api_token_env_var)
            if env_val and env_val.strip():
                self._notify_token = env_val.strip()
                return self._notify_token

        dpapi_path = self.notifications.api_token_dpapi_file
        if dpapi_path and os.path.isfile(dpapi_path):
            with open(dpapi_path, "rb") as f:
                raw = unprotect_bytes(f.read())
            tok = raw.decode("utf-8").strip()
            if tok:
                self._notify_token = tok
                return self._notify_token

        return None


def load_config(config_path: Optional[str] = None) -> PortalConfig:
    """Load portal configuration JSON from explicit path, env var, or default locations."""
    if not config_path:
        config_path = os.environ.get("PROACTIVE_MON_PORTAL_CONFIG")
    if not config_path:
        portal_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        live_path = os.path.join(portal_root, "portal_config.json")
        ex_path = os.path.join(portal_root, "portal_config.example.json")
        config_path = live_path if os.path.isfile(live_path) else ex_path

    with open(config_path, "r", encoding="utf-8-sig") as f:
        data = json.load(f)

    env_d = data.get("Environment", {})
    db_d = data.get("Database", {})
    auth_d = data.get("Auth", {})
    mon_d = data.get("Monitoring", {})
    notif_d = data.get("Notifications", {})

    return PortalConfig(
        environment=EnvironmentConfig(
            company_name=env_d.get("CompanyName", "Proactive IT"),
            domain=env_d.get("Domain", "CORP"),
            domain_fqdn=env_d.get("DomainFQDN", "corp.example.com"),
            host=env_d.get("Host", "0.0.0.0"),
            port=int(env_d.get("Port", 8080)),
        ),
        database=DatabaseConfig(
            host=db_d.get("Host", "127.0.0.1"),
            port=int(db_d.get("Port", 5432)),
            database_name=db_d.get("DatabaseName", "proactive_monitor"),
            username=db_d.get("Username", "itmonitor_portal"),
            password_env_var=db_d.get("PasswordEnvVar", "PROACTIVE_MON_PORTAL_PGPASSWORD"),
            password_dpapi_file=db_d.get("PasswordDpapiFile", ""),
            connect_timeout_seconds=int(db_d.get("ConnectTimeoutSeconds", 5)),
            statement_timeout_ms=int(db_d.get("StatementTimeoutMs", 10000)),
        ),
        auth=AuthConfig(
            require_auth=bool(auth_d.get("RequireAuth", True)),
            allowed_ad_groups=list(auth_d.get("AllowedAdGroups", ["GRP_ITMonitor_Users", "Domain Admins"])),
            allowed_users=list(auth_d.get("AllowedUsers", [])),
            denied_users=list(auth_d.get("DeniedUsers", ["svc_itmonitor", "guest"])),
            session_secret_env_var=auth_d.get("SessionSecretEnvVar", "PROACTIVE_MON_PORTAL_SESSION_SECRET"),
            session_secret_dpapi_file=auth_d.get("SessionSecretDpapiFile", ""),
            session_ttl_minutes=int(auth_d.get("SessionTtlMinutes", 480)),
            cookie_name=auth_d.get("CookieName", "proactive_mon_session"),
            cookie_secure=bool(auth_d.get("CookieSecure", False)),
            max_failed_logins=int(auth_d.get("MaxFailedLogins", 5)),
            lockout_window_seconds=int(auth_d.get("LockoutWindowSeconds", 300)),
            policy_admin_groups=list(auth_d.get("PolicyAdminGroups", ["Domain Admins"])),
            policy_admin_users=list(auth_d.get("PolicyAdminUsers", [])),
            require_policy_admin_auth=bool(auth_d.get("RequirePolicyAdminAuth", True)),
        ),
        monitoring=MonitoringConfig(
            stale_threshold_minutes=int(mon_d.get("StaleThresholdMinutes", 10)),
        ),
        notifications=NotificationsConfig(
            enabled=bool(notif_d.get("Enabled", False)),
            mode=str(notif_d.get("Mode", "test")).strip().lower() or "test",
            api_token_env_var=str(notif_d.get("ApiTokenEnvVar", "PROACTIVE_MON_N8N_API_TOKEN")),
            api_token_dpapi_file=str(notif_d.get("ApiTokenDpapiFile", "")),
            claim_timeout_minutes=int(notif_d.get("ClaimTimeoutMinutes", 5)),
            max_retries=int(notif_d.get("MaxRetries", 5)),
            portal_url=str(notif_d.get("PortalUrl", "http://10.0.0.10:8080/")),
        ),
    )

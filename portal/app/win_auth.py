"""Active Directory (corp.example.com) authentication via Windows LogonUserW and TokenGroups."""

from collections import defaultdict
import ctypes
import ctypes.wintypes as wintypes
from dataclasses import dataclass
import re
import sys
import threading
import time
from typing import Dict, List, Optional, Protocol, Tuple

from .config import PortalConfig


_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_LOGON32_LOGON_NETWORK = 3
_LOGON32_PROVIDER_DEFAULT = 0
_TOKEN_GROUPS = 2
_SE_GROUP_ENABLED = 0x00000004
_SE_GROUP_USE_FOR_DENY_ONLY = 0x00000010


class AuthError(Exception):
    """Base authentication/authorization failure."""

    def __init__(self, message: str, status_code: int = 401) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    username: str
    domain: str
    groups: List[str]


class AuthProvider(Protocol):
    def authenticate(self, raw_username: str, password: str, client_ip: str) -> AuthenticatedPrincipal:
        ...


class LoginRateLimiter:
    """Thread-safe sliding-window rate limiter to prevent AD account lockouts."""

    def __init__(self, max_failures: int, window_seconds: int) -> None:
        self._max_failures = max_failures
        self._window_seconds = window_seconds
        self._lock = threading.Lock()
        self._failures: Dict[Tuple[str, str], List[float]] = defaultdict(list)

    def check_allowed(self, client_ip: str, username: str) -> None:
        now = time.monotonic()
        cutoff = now - self._window_seconds
        key = (client_ip, username.lower())
        with self._lock:
            recent = [t for t in self._failures[key] if t > cutoff]
            self._failures[key] = recent
            if len(recent) >= self._max_failures:
                raise AuthError(
                    "Too many failed login attempts. Please wait before retrying.",
                    status_code=429,
                )

    def record_failure(self, client_ip: str, username: str) -> None:
        now = time.monotonic()
        cutoff = now - self._window_seconds
        key = (client_ip, username.lower())
        with self._lock:
            recent = [t for t in self._failures[key] if t > cutoff]
            recent.append(now)
            self._failures[key] = recent

    def clear(self, client_ip: str, username: str) -> None:
        with self._lock:
            self._failures.pop((client_ip, username.lower()), None)


class _SidAndAttributes(ctypes.Structure):
    _fields_ = [
        ("Sid", ctypes.c_void_p),
        ("Attributes", wintypes.DWORD),
    ]


class _TokenGroupsHeader(ctypes.Structure):
    _fields_ = [
        ("GroupCount", wintypes.DWORD),
        ("Groups", _SidAndAttributes * 1),
    ]


def normalize_ad_username(raw_username: str, expected_domain: str, expected_fqdn: str) -> str:
    """Validate and normalize corp.example.com username formats (user, CORP\\user, user@corp.example.com)."""
    cleaned = (raw_username or "").strip()
    if not cleaned:
        raise AuthError("Username is required.", status_code=400)

    if "\\" in cleaned:
        dom, user = cleaned.split("\\", 1)
        if dom.lower() not in (expected_domain.lower(), expected_fqdn.lower()):
            raise AuthError("Invalid domain specified.", status_code=401)
        cleaned = user
    elif "@" in cleaned:
        user, dom = cleaned.split("@", 1)
        if dom.lower() not in (expected_domain.lower(), expected_fqdn.lower()):
            raise AuthError("Invalid domain suffix specified.", status_code=401)
        cleaned = user

    if not _USERNAME_RE.match(cleaned):
        raise AuthError("Invalid username format.", status_code=400)
    return cleaned


def _extract_token_groups(token: wintypes.HANDLE) -> List[str]:
    """Read enabled security groups from an authenticated Windows logon token."""
    advapi32 = ctypes.windll.advapi32
    needed = wintypes.DWORD(0)
    advapi32.GetTokenInformation(token, _TOKEN_GROUPS, None, 0, ctypes.byref(needed))
    if needed.value == 0:
        return []

    buf = ctypes.create_string_buffer(needed.value)
    if not advapi32.GetTokenInformation(token, _TOKEN_GROUPS, buf, needed.value, ctypes.byref(needed)):
        raise OSError(f"GetTokenInformation failed with WinError {ctypes.GetLastError()}")

    header = ctypes.cast(buf, ctypes.POINTER(_TokenGroupsHeader)).contents
    groups_offset = _TokenGroupsHeader.Groups.offset
    entry_size = ctypes.sizeof(_SidAndAttributes)

    groups: List[str] = []
    for idx in range(header.GroupCount):
        sa = _SidAndAttributes.from_buffer(buf, groups_offset + idx * entry_size)
        if (sa.Attributes & _SE_GROUP_USE_FOR_DENY_ONLY) != 0:
            continue
        if (sa.Attributes & _SE_GROUP_ENABLED) == 0:
            continue

        name_len = wintypes.DWORD(0)
        dom_len = wintypes.DWORD(0)
        sid_use = wintypes.DWORD(0)
        advapi32.LookupAccountSidW(
            None, ctypes.c_void_p(sa.Sid), None, ctypes.byref(name_len), None, ctypes.byref(dom_len), ctypes.byref(sid_use)
        )
        if name_len.value == 0:
            continue

        name_buf = ctypes.create_unicode_buffer(name_len.value)
        dom_buf = ctypes.create_unicode_buffer(dom_len.value if dom_len.value > 0 else 1)
        if advapi32.LookupAccountSidW(
            None,
            ctypes.c_void_p(sa.Sid),
            name_buf,
            ctypes.byref(name_len),
            dom_buf,
            ctypes.byref(dom_len),
            ctypes.byref(sid_use),
        ):
            grp_name = name_buf.value
            dom_name = dom_buf.value
            if grp_name:
                groups.append(f"{dom_name}\\{grp_name}" if dom_name else grp_name)
    return groups


def _windows_logon_and_groups(username: str, domain: str, password: str) -> List[str]:
    if sys.platform != "win32":
        raise RuntimeError("Windows AD authentication is only available on Windows.")

    advapi32 = ctypes.windll.advapi32
    kernel32 = ctypes.windll.kernel32
    token = wintypes.HANDLE()
    ok = advapi32.LogonUserW(
        username,
        domain,
        password,
        _LOGON32_LOGON_NETWORK,
        _LOGON32_PROVIDER_DEFAULT,
        ctypes.byref(token),
    )
    if not ok:
        raise AuthError("Invalid username or password.", status_code=401)
    try:
        return _extract_token_groups(token)
    finally:
        kernel32.CloseHandle(token)


class WindowsAdAuthProvider:
    """Authenticates corp.example.com users and verifies IT authorization without Domain Admin creds."""

    def __init__(self, config: PortalConfig, logon_fn=_windows_logon_and_groups) -> None:
        self._config = config
        self._logon_fn = logon_fn
        self._limiter = LoginRateLimiter(
            max_failures=config.auth.max_failed_logins,
            window_seconds=config.auth.lockout_window_seconds,
        )

    def authorize_principal(self, username: str, raw_groups: List[str]) -> List[str]:
        """Check whether user is permitted and not in DeniedUsers."""
        denied = {u.lower() for u in self._config.auth.denied_users}
        if username.lower() in denied:
            raise AuthError("This account is not permitted to access the portal.", status_code=403)

        allowed_users = {u.lower() for u in self._config.auth.allowed_users}
        allowed_groups = {g.lower() for g in self._config.auth.allowed_ad_groups}

        matched_groups: List[str] = []
        for g in raw_groups:
            short = g.split("\\", 1)[-1].lower()
            if g.lower() in allowed_groups or short in allowed_groups:
                matched_groups.append(g)

        if username.lower() not in allowed_users and not matched_groups:
            raise AuthError("User is not authorized for IT monitoring access.", status_code=403)
        return matched_groups

    def authenticate(self, raw_username: str, password: str, client_ip: str) -> AuthenticatedPrincipal:
        username = normalize_ad_username(
            raw_username,
            self._config.environment.domain,
            self._config.environment.domain_fqdn,
        )
        if not password:
            raise AuthError("Password is required.", status_code=400)

        denied = {u.lower() for u in self._config.auth.denied_users}
        if username.lower() in denied:
            raise AuthError("This account is not permitted to access the portal.", status_code=403)

        self._limiter.check_allowed(client_ip, username)
        try:
            raw_groups = self._logon_fn(username, self._config.environment.domain, password)
        except AuthError:
            self._limiter.record_failure(client_ip, username)
            raise

        self._limiter.clear(client_ip, username)
        matched_groups = self.authorize_principal(username, raw_groups)
        return AuthenticatedPrincipal(
            username=username,
            domain=self._config.environment.domain,
            groups=matched_groups,
        )

"""Parameterized PostgreSQL connection pool for proactive_monitor."""

from contextlib import contextmanager
from typing import Iterator, Optional
import psycopg2
from psycopg2 import pool
from psycopg2.extras import RealDictCursor

from .config import PortalConfig


class DatabaseManager:
    """Manages a bounded psycopg2 connection pool with statement and connect timeouts."""

    def __init__(self, config: PortalConfig) -> None:
        self._config = config
        self._pool: Optional[pool.ThreadedConnectionPool] = None

    def _get_pool(self) -> pool.ThreadedConnectionPool:
        if self._pool is None or self._pool.closed:
            db = self._config.database
            password = self._config.resolve_db_password()
            self._pool = pool.ThreadedConnectionPool(
                minconn=1,
                maxconn=8,
                host=db.host,
                port=db.port,
                dbname=db.database_name,
                user=db.username,
                password=password,
                connect_timeout=db.connect_timeout_seconds,
                options=f"-c statement_timeout={db.statement_timeout_ms}",
                cursor_factory=RealDictCursor,
            )
        return self._pool

    @contextmanager
    def connection(self) -> Iterator[psycopg2.extensions.connection]:
        """Yield a healthy DB connection and automatically rollback/discard on errors."""
        pg_pool = self._get_pool()
        conn = pg_pool.getconn()
        discard = False
        try:
            if conn.closed:
                pg_pool.putconn(conn, close=True)
                conn = pg_pool.getconn()
            yield conn
            if not conn.closed:
                conn.commit()
        except Exception:
            if not conn.closed:
                try:
                    conn.rollback()
                except Exception:
                    discard = True
            else:
                discard = True
            raise
        finally:
            try:
                pg_pool.putconn(conn, close=discard)
            except Exception:
                pass

    def close(self) -> None:
        if self._pool is not None and not self._pool.closed:
            self._pool.closeall()
            self._pool = None

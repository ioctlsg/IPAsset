from contextlib import contextmanager

import psycopg2
import psycopg2.extras
from psycopg2.pool import ThreadedConnectionPool

from .config import settings

_pool: ThreadedConnectionPool | None = None


def init_pool(minconn: int = 1, maxconn: int = 10) -> None:
    global _pool
    if _pool is None:
        _pool = ThreadedConnectionPool(minconn, maxconn, settings.DATABASE_URL)


def query(sql: str, params=None, one: bool = False):
    conn = _pool.getconn()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(sql, params or ())
            rows = cur.fetchall()
        conn.commit()
        return (rows[0] if rows else None) if one else rows
    except Exception:
        conn.rollback()
        raise
    finally:
        _pool.putconn(conn)


def execute(sql: str, params=None, returning: str | None = None):
    conn = _pool.getconn()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params or ())
            result = None
            if returning:
                row = cur.fetchone()
                result = row[0] if row else None
        conn.commit()
        return result
    except Exception:
        conn.rollback()
        raise
    finally:
        _pool.putconn(conn)


@contextmanager
def transaction():
    """One connection, one commit — for writes that must land together.

    query()/execute() commit per statement, which is wrong for remove_assets():
    a snapshot that commits without its DELETE leaves a phantom history row,
    and a DELETE without its snapshot destroys the record. Yields the raw
    connection so the caller can drive one cursor across several statements.
    """
    conn = _pool.getconn()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        _pool.putconn(conn)

"""DB 연결 — svc_auth(로그인·세션 함수)와 svc_api(업무 조회, 앱 사용자 기준 RLS)를 따로 둔다.

- psycopg 3 는 인자를 **서버 측 바인드 파라미터**($1)로 보낸다. 토큰은 항상 인자로만 넘겨
  pg_stat_activity·서버 로그에 SQL 원문으로 나타나지 않게 한다(2-1 에서 찾은 노출 경로).
- 요청 하나 = 트랜잭션 하나. 앱 사용자 신원은 `set_config('app.session', 토큰, true)`(트랜잭션 로컬)로만 —
  커밋·롤백과 함께 사라지므로 풀에 돌려준 연결에 신원이 남지 않는다. 돌려줄 때 한 번 더 확인한다.
- DB 오류의 메시지·DETAIL 은 응답·로그에 넣지 않는다(main.py 의 처리기가 SQLSTATE 만 남긴다).
"""
from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from .config import Settings, pgpass_password


def _conninfo(s: Settings, user: str) -> str:
    return psycopg.conninfo.make_conninfo(
        host=s.db_host, port=s.db_port, dbname=s.db_name, user=user,
        password=pgpass_password(s.pgpass_file, user),
        sslmode=s.db_sslmode, sslrootcert=s.db_sslrootcert,
        application_name="security_db_api", connect_timeout=5,
    )


def _reset(conn: psycopg.Connection) -> None:
    """풀에 돌아온 연결: 트랜잭션 로컬 신원이 정말 사라졌는지 확인(남아 있으면 연결을 버린다)."""
    with conn.cursor() as cur:
        cur.execute("SELECT coalesce(current_setting('app.session', true), '')")
        if cur.fetchone()[0] != "":
            raise RuntimeError("앱 신원이 남은 연결")
    conn.rollback()


class Database:
    def __init__(self, settings: Settings):
        self.settings = settings
        common = dict(min_size=settings.pool_min, max_size=settings.pool_max, timeout=10,
                      kwargs={"autocommit": False}, check=ConnectionPool.check_connection,
                      reset=_reset, open=False)
        self.auth = ConnectionPool(_conninfo(settings, settings.auth_role), name="auth", **common)
        self.api = ConnectionPool(_conninfo(settings, settings.api_role), name="api", **common)

    def open(self) -> None:
        self.auth.open(wait=False)
        self.api.open(wait=False)

    def close(self) -> None:
        self.auth.close()
        self.api.close()

    @contextmanager
    def auth_tx(self) -> Iterator[psycopg.Cursor]:
        """svc_auth 트랜잭션. 로그인 흐름 함수만 부른다(토큰은 함수 인자)."""
        with self.auth.connection() as conn:
            with conn.transaction():
                with conn.cursor(row_factory=dict_row) as cur:
                    yield cur

    @contextmanager
    def api_tx(self, token: str | None) -> Iterator[psycopg.Cursor]:
        """svc_api 트랜잭션. 토큰을 트랜잭션 로컬 설정으로 넘기면 DB 가 사용자를 찾아 RLS 를 적용한다."""
        with self.api.connection() as conn:
            with conn.transaction():
                with conn.cursor(row_factory=dict_row) as cur:
                    cur.execute("SELECT set_config('app.session', %s, true)", (token or "",))
                    yield cur

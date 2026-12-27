"""헬스체크·바깥 감시가 엉뚱한 DB 를 보고 거짓 알림을 보내지 않게 막는다(2-3 C).

맥에서 접속 설정 없이 돌리면 libpq 기본값(localhost:5432)으로 붙는데, 거기는 잠가 둔 옛 Homebrew DB 라
점검이 FAIL 을 내고 알림까지 간다(2-2B 때 실제로 일어남). 그래서 점검·알림 전에:
  1) PGHOST·PGPORT 가 둘 다 없으면 바로 거부한다. launchd(plist)·컨테이너(compose·run_job.sh)는 늘 넣어 준다.
  2) 붙은 DB 가 default_transaction_read_only=on 이면(잠가 둔 옛 DB 의 표시) 거부한다.
접속 자체가 안 되는 것은 거부 사유가 아니다 — 그건 점검이 FAIL 로 알려야 하는 진짜 장애다.
"""
from __future__ import annotations

import os


def refusal(dbname: str | None = None, user: str | None = None) -> str | None:
    """거부 사유(문자열) 또는 None(진행)."""
    if not os.environ.get("PGHOST") and not os.environ.get("PGPORT"):
        return ("접속 설정(PGHOST·PGPORT)이 없습니다 — 기본값 5432 는 잠가 둔 옛 DB 라 거짓 알림이 납니다. "
                "운영은 PGHOST=localhost PGPORT=5434 (RUN_ORDER 참고)")
    try:
        import psycopg2
        conn = psycopg2.connect(dbname=dbname or os.environ.get("PGDATABASE", "security_db"), user=user,
                                connect_timeout=5, options="-c statement_timeout=5000")
    except Exception:
        return None
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT current_setting('default_transaction_read_only')")
            ro = cur.fetchone()[0]
    except Exception:
        return None
    finally:
        conn.close()
    if ro == "on":
        return (f"붙은 DB({os.environ.get('PGHOST', '')}:{os.environ.get('PGPORT', '')})가 읽기 전용으로 잠긴 옛 DB 입니다 — "
                "운영은 5434")
    return None

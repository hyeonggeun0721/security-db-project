#!/usr/bin/env python3
"""
login_watch.py — 로그인 이상·관리자 로그인 알림 (2-6B V059, 3-3A V066). 스케줄러 컨테이너에서 run_job.sh loginwatch 로 5분마다(role svc_loginwatch).

  알리는 것(사용자 결정): 15분 안에 전체 로그인 실패(아이디·비밀번호·2단계 코드)가 20회를 넘을 때, 관리자 계정이 잠길 때,
  관리자가 2단계까지 마치고 로그인할 때마다 한 번(복구 코드·2단계 새 등록은 다르게 적음). 로그인 뒤 최대 5분쯤 늦게 도착한다.
  로그인을 막지는 않는다(계정별 5회 잠금은 2-2A 그대로).

  결과를 받지 않고 버린 확인 시도(V065)를 실패로 정리하는 일도 이 함수가 한다.
  판단은 DB 함수 fn_login_alert_claim() 하나가 한다 — 같은 상황은 한 번만, 끝났다는 알림은 없음, 늦게 돌아도 '지금부터
  15분 전'까지만 보므로 지난 일을 새 일처럼 보내지 않는다. 이 스크립트는 받은 목록을 보내고 fn_login_alert_mark 로 표시한다.
  본문은 DB 가 만든 요약(건수·계정 수·사용자 번호)뿐 — 아이디 원문·비밀번호·토큰·주소 없음.
  어느 채널로도 못 보냈으면 exit 1(15분 안이면 다음 실행이 다시 보낸다).

사용:  python scripts/login_watch.py [--dry-run]
       (컨테이너)  docker compose exec -u app scheduler /app/scripts/run_job.sh loginwatch
끄기: deploy/worker/crontab 의 loginwatch 줄을 '#' 으로 막고 이미지 재빌드 → scheduler 재시작, healthcheck.py JOB_PERIODS 에서도 뺀다.
"""
import argparse
import json
import os
import sys
from pathlib import Path

import psycopg2

sys.path.insert(0, str(Path(__file__).resolve().parent))
from alert_notifier import notify  # noqa: E402

DB_NAME = os.environ.get("PGDATABASE", "security_db")
DB_USER = os.environ.get("LOGINWATCH_DB_USER") or None
TITLE = {"burst": "🚨 security_db 로그인 실패 몰림", "admin_locked": "🔒 security_db 관리자 계정 잠김",
         "admin_login": "🔑 security_db 관리자 로그인", "admin_login_recovery": "⚠️ security_db 관리자 로그인 — 복구 코드",
         "admin_login_enroll": "⚠️ security_db 관리자 로그인 — 2단계 새로 등록"}


def connect():
    return psycopg2.connect(dbname=DB_NAME, user=DB_USER)


def run(conn, dry_run=False, send=None):
    """→ (claim 결과, [(alert_id, channels)]). send 를 주지 않으면 이 모듈의 notify 를 **부를 때** 찾는다(시험이 바꿔 끼울 수 있게)."""
    send = send or notify
    with conn.cursor() as cur:
        if dry_run:
            cur.execute("SAVEPOINT dry")
        cur.execute("SELECT fn_login_alert_claim()")
        d = cur.fetchone()[0]
        if dry_run:
            cur.execute("ROLLBACK TO SAVEPOINT dry")
    conn.commit()
    sent = []
    for a in d["send"]:
        if dry_run:
            print(f"(dry-run) 보내지 않음: {a['summary']}")
            continue
        # 관리자 로그인은 시각과 사용자 번호만(사용자 결정) — 기록 번호가 든 ref_key 도 붙이지 않는다
        subtitle = None if a["kind"].startswith("admin_login") else a["ref_key"]
        # 색(3-4A): 평소 관리자 로그인만 파랑. 복구 코드·2단계 새 등록·잠김·실패 몰림은 빨강
        level = "info" if a["kind"] == "admin_login" else "alert"
        channels = send(TITLE.get(a["kind"], "security_db 로그인 이상"), a["summary"], subtitle=subtitle, level=level)
        with conn.cursor() as cur:
            cur.execute("SELECT fn_login_alert_mark(%s, %s)", (a["alert_id"], channels))
        conn.commit()
        sent.append((a["alert_id"], channels))
    return d, sent


def main(argv=None):
    ap = argparse.ArgumentParser(description="로그인 이상 알림")
    ap.add_argument("--dry-run", action="store_true", help="기록·발송 없이 결과만 출력")
    a = ap.parse_args(argv)
    conn = connect()
    try:
        d, sent = run(conn, a.dry_run)
    finally:
        conn.close()
    print(f"loginwatch 최근 실패 {d['failures']}회, 몰림 {'예' if d['burst_active'] else '아니오'}, 새 상황 {d['new']}건, "
          f"보낼 것 {len(d['send'])}건 " + json.dumps([c for _, c in sent], ensure_ascii=False))
    if any(not c for _, c in sent):
        print("loginwatch 어느 채널로도 보내지 못한 알림 있음 — 실패로 끝낸다(15분 안이면 다음 실행이 다시 보낸다)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

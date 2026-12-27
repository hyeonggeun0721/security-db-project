#!/usr/bin/env python3
"""
deadline_job.py — 처리 기한 잡 (2-4, V055). 스케줄러 컨테이너에서 run_job.sh 로 돈다(role svc_deadline).

  refresh  위험 수용이 끝난 취약점을 다시 열고(새 회차는 만료 시각부터), 열린 취약점의 기한을 다시 확인(줄어들기만).
           — DB 함수 fn_deadline_refresh() 하나. 여러 번 돌려도 결과가 같다.
  digest   refresh 를 한 뒤, 오늘(KST) 요약을 한 번만 보낸다 — 기한 초과 건수, 24시간 안에 다가온 건수, 급한 순서 몇 건.
           해당 건이 없으면 보내지 않는다. 이미 보냈으면(alert_log DEADLINE_DIGEST, ref_key='digest:<날짜>') 다시 보내지 않는다.
           어느 채널로도 못 보냈으면 exit 1 — 그 기록은 다시 맡을 수 있어 다음 실행(밀린 잡 재시도)이 보낸다.
           맥이 꺼져 있다가 늦게 돌아도(밀린 잡 자동 실행) 그날 1건뿐이다.

알림 본문에는 자산 이름·취약점 식별자·이벤트 번호만 넣는다(IP·비밀값 없음). 발송은 alert_notifier.notify (Discord 등).
role 은 함수 3개 EXECUTE 만 가진다(fn_deadline_refresh, fn_deadline_digest_claim, fn_deadline_digest_mark).

사용:  python scripts/deadline_job.py refresh
       python scripts/deadline_job.py digest [--limit 5] [--dry-run]
       (컨테이너)  docker compose exec -u app scheduler /app/scripts/run_job.sh deadline_digest
끄기: deploy/worker/crontab 의 deadline_refresh·deadline_digest 줄을 '#' 으로 막고 이미지 재빌드 → scheduler 재시작.
"""
import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path

import psycopg2

sys.path.insert(0, str(Path(__file__).resolve().parent))
from alert_notifier import notify  # noqa: E402

DB_NAME = os.environ.get("PGDATABASE", "security_db")
DB_USER = os.environ.get("DEADLINE_DB_USER") or None
KST = dt.timezone(dt.timedelta(hours=9))
SEV_KO = {"CRITICAL": "긴급", "HIGH": "높음", "MEDIUM": "보통", "LOW": "낮음"}


def connect():
    return psycopg2.connect(dbname=DB_NAME, user=DB_USER)


def refresh(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT fn_deadline_refresh()")
        out = cur.fetchone()[0]
    conn.commit()
    return out


def _when(due_iso, overdue):
    due = dt.datetime.fromisoformat(due_iso).astimezone(KST)
    return ("초과 — " if overdue else "") + due.strftime("%m-%d %H:%M")


def format_digest(d):
    """요약 → (제목, 본문). 본문 줄 수는 top 개수 + 1."""
    c = d["counts"]
    title = "⏰ security_db 처리 기한 요약"
    lines = [d["summary"]]
    for t in d["top"]:
        kind = "이벤트" if t["kind"] == "EVENT" else "취약점"
        ref = t["ref"] if t["kind"] == "EVENT" else f"{t['ref']} @ {t['asset_name']}"
        lines.append(f"· [{kind}] {ref} ({SEV_KO.get(t['severity'], t['severity'])}) 기한 {_when(t['due'], t['overdue'])}")
    if int(c["event_overdue"]) + int(c["vuln_overdue"]) == 0:
        title += " — 임박"
    return title, "\n".join(lines)


def digest(conn, limit, dry_run=False):
    with conn.cursor() as cur:
        if dry_run:
            cur.execute("SAVEPOINT dry")
        cur.execute("SELECT fn_deadline_digest_claim(%s)", (limit,))
        d = cur.fetchone()[0]
        if dry_run:
            cur.execute("ROLLBACK TO SAVEPOINT dry")
    conn.commit()
    if d["status"] != "claimed":
        return d, []
    title, body = format_digest(d)
    if dry_run:
        print(f"(dry-run) 보내지 않음\n{title}\n{body}")
        return d, []
    channels = notify(title, body, subtitle=d["ref_key"])
    with conn.cursor() as cur:
        cur.execute("SELECT fn_deadline_digest_mark(%s, %s)", (d["alert_id"], channels))
    conn.commit()
    return d, channels


def main(argv=None):
    ap = argparse.ArgumentParser(description="처리 기한 잡")
    ap.add_argument("mode", choices=("refresh", "digest"))
    ap.add_argument("--limit", type=int, default=5, help="요약에 넣을 급한 건 수(기본 5)")
    ap.add_argument("--dry-run", action="store_true", help="digest: 기록·발송 없이 본문만 출력")
    a = ap.parse_args(argv)
    conn = connect()
    try:
        r = refresh(conn) if not a.dry_run else {"skipped": "dry-run"}
        print(f"refresh {json.dumps(r, ensure_ascii=False)}")
        if a.mode == "digest":
            d, channels = digest(conn, a.limit, a.dry_run)
            if d["status"] == "claimed":
                print(f"digest {d['ref_key']} 발송 채널: {', '.join(channels) or '(없음)'} — {d['summary']}")
                if not channels and not a.dry_run:
                    print("digest 어느 채널로도 보내지 못함 — 실패로 끝낸다(다음 실행·밀린 잡 재시도가 다시 보낸다)")
                    return 1
            else:
                print(f"digest {d['ref_key']} {d['status']} — 보내지 않음")
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

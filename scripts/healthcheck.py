#!/usr/bin/env python3
"""
healthcheck.py — security_db 운영 헬스체크 + 실패 알림 (launchd 30분 주기)

배경: 2026-11-27 ~ 12-22 pgvector 라이브러리 소실로 백업·합성·매칭·알림 잡이 26일간
"조용히" 실패했다(PROJECT_LOG 0-1 장애 보고서). 이 스크립트는 그런 실패를 자동으로 알린다.

■ 설계 원칙 — DB 가 죽어 있어도 알림이 가야 한다
  - backup / launchd 점검은 DB 없이 판정한다(파일과 launchctl 만 본다).
  - 알림 중복 방지의 1차 판정은 로컬 상태 파일(logs/healthcheck_state.json).
    DB 가 살아 있으면 alert_log(alert_type='HEALTH', V038)에도 기록한다.

■ 점검 항목 (각각 OK / FAIL / SKIP + 사유)
  backup       최신 security_db_*.dump 가 26h 이내·크기>0, backup.log 마지막 실행이
               '백업 종료'로 끝나고 '실패'가 없음
  launchd      com.security-db.* 6종 등록 + 마지막 종료코드 0          (HEALTHCHECK_MODE=launchd, 맥 기본)
  jobs         job_runs(V041)에서 잡마다 마지막 성공이 "주기 × 2 + 10분" 안, 가장 최근 실행이 성공
                                                                      (HEALTHCHECK_MODE=container, 스케줄러 컨테이너)
  wal_archive  pg_stat_archiver: 가장 최근 보관 시도가 실패가 아니고, 보관이 밀려 있지 않음 (container 모드, 1-4)
  extension    SELECT '[1,2,3]'::vector 성공 (DB 접속 실패도 FAIL) — 0-1 장애를 바로 잡는 점검
  fresh_match  임베딩(유사 사례 매칭의 첫 단계)이 안 된 이벤트가 들어온 지 30분 넘게 남아 있지 않음
               (threatlink unload 면 SKIP). 3-1: 합성 생성(synth)을 멈춰 새 이벤트가 없는 것이 정상이 됐다 —
               예전 "최신 matched_at 2h 이내"는 새 이벤트가 없으면 거짓 실패였다. 새 이벤트가 들어왔는데 처리가 멈추면 FAIL
  fresh_epss   nvd_cve_details.epss_model_date 2일 이내
  audit_chain  fn_verify_audit_chain() 결과 0행
  image_scan   이미지 취약점 점검(3-2, 맥 launchd 가 매주)의 마지막 성공이 이미지마다 10일 이내.
               한 번도 안 돌았으면 SKIP(처음 등록 전 거짓 실패 방지). 스케줄러 잡이 아니라서 jobs 표에는 없다

■ 알림 (alert_notifier.notify 재사용)
  같은 점검이 계속 FAIL 이면 하루 1번만. FAIL -> OK 로 돌아오면 '복구됨' 1번.
  이번 실행에서 새로 알릴 항목들을 notify() 한 번으로 묶는다(팝업 폭주 방지).

■ 잠자기(sleep) 유예
  노트북이 잠들면 launchd 주기 잡도 멈췄다가 깨어날 때 밀린 실행을 한다. 그래서 정상 운영이던
  2026-11-12 ~ 11-26 에도 [SIM] 이벤트 간격이 2h 를 넘은 경우가 수십 번 있었다(최대 15h).
  시간 기준 항목(backup 나이, fresh_match)은 깨어난 지 WAKE_GRACE 미만이면
  FAIL 대신 SKIP 한다. 깨어난 시각은 macOS sysctl kern.waketime/boottime 로 얻는다.
  container 모드(1-6)는 맥의 sysctl 이 안 보여 job_runs 의 공백(15분 이상 아무 잡도 안 끝남)으로 재개 시각을 보고,
  유예 60분 동안 jobs 의 '오래됨' 도 SKIP 한다(scripts/catchup.sh 가 밀린 일일 잡을 채우는 시간). 실패·기록 없음은 유예 없음.
  3-4B: 자는 중에 잠깐씩 깨는 날에는 공백이 15분보다 짧아 이 유예가 틀린다. 그래서 짧은 주기(1시간 이하) 잡과
  fresh_match·linux_log 의 '얼마나 지났나'는 **깨어 있던 시간**으로 잰다(scripts/awake_clock.py). 기준 자체는 그대로다.
  하루 이상 주기의 잡은 벽시계 그대로 — catchup.sh 가 채우므로 오래 밀리면 진짜 문제다.

사용:
  python3 scripts/healthcheck.py                 # 점검 + 알림 + 상태파일/로그 기록
  python3 scripts/healthcheck.py --dry-run       # 알림·상태파일·로그 기록 없이 결과만 출력
  python3 scripts/healthcheck.py --backup-dir /tmp/x --state-file /tmp/s.json --log-file /tmp/h.log   # 테스트용 경로
  (테스트는 반드시 --state-file / --log-file 을 임시 경로로 — 운영 상태·로그를 오염시키지 않게)
종료코드: FAIL 이 없으면 0, 하나라도 있으면 1.
환경변수: PGDATABASE (기본 security_db)
"""
import argparse
import datetime as dt
import json
import logging
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from logging.handlers import RotatingFileHandler
from pathlib import Path

import psycopg2

sys.path.insert(0, str(Path(__file__).resolve().parent))
from alert_notifier import notify  # noqa: E402
import awake_clock  # noqa: E402
import db_target_guard  # noqa: E402

PROJ = Path(__file__).resolve().parent.parent
DEFAULT_BACKUP_DIR = PROJ / "db_backups"
DEFAULT_STATE_FILE = PROJ / "logs" / "healthcheck_state.json"
HEALTH_LOG = PROJ / "logs" / "healthcheck.log"
DB_NAME = os.environ.get("PGDATABASE", "security_db")
# 잡 전용 최소권한 role(V039). 없으면 libpq 기본(PGUSER/OS 사용자) — 비밀번호는 PGPASSFILE(secrets/pgpass)
DB_USER = os.environ.get("HEALTHCHECK_DB_USER") or None

JOBS = ("backup", "threatlink", "alertpoll", "epsssync", "auditverify")   # 3-1: synth 는 멈춤(launchd 모드도 보지 않음)
LABEL_PREFIX = "com.security-db."

# launchd(맥, 기본) | container(스케줄러 컨테이너 — launchd 대신 job_runs 로 잡 상태를 본다)
MODE = os.environ.get("HEALTHCHECK_MODE", "launchd").strip().lower()
# container 모드의 잡 → 주기(deploy/worker/crontab 과 같게). 마지막 성공이 주기 × 2 + JOB_GRACE 안이어야 OK
JOB_PERIODS = {
    "alertpoll": dt.timedelta(minutes=2),
    "threatlink": dt.timedelta(minutes=10),
    "healthcheck": dt.timedelta(minutes=30),
    "refresh_risk": dt.timedelta(hours=1),
    "archive_audit": dt.timedelta(days=1),
    "purge_job_runs": dt.timedelta(days=1),
    "purge_auth_events": dt.timedelta(days=1),   # 2-2B
    "purge_linux_log": dt.timedelta(days=1),     # 3-4
    "deadline_refresh": dt.timedelta(hours=1),   # 2-4
    "deadline_digest": dt.timedelta(days=1),     # 2-4 (해당 건이 없어도 exit 0)
    "loginwatch": dt.timedelta(minutes=5),       # 2-6 로그인 이상 알림(해당 없으면 exit 0)
    "backup": dt.timedelta(days=1),
    "auditverify": dt.timedelta(days=1),
    "nvd_sync": dt.timedelta(days=1),
    "epss": dt.timedelta(days=1),
    "nvd_watch": dt.timedelta(days=1),
    # backup 컨테이너(1-4, deploy/backup/crontab)
    "pgbackrest_full": dt.timedelta(days=7),
    "pgbackrest_diff": dt.timedelta(days=1),     # 월~토. 일요일은 full 이라 토→월 48시간 = 주기×2 안
    "pgbackrest_check": dt.timedelta(hours=1),
    "pitr_drill": dt.timedelta(days=7),          # 일 01:20 — 02:00 전체 백업 직전(하루치 WAL 을 재생하는 가장 불리한 상태)
}
# 주간 잡은 새로 만든 뒤 첫 실행 전일 수 있다 — 기록이 없다는 이유만으로 실패로 보지 않는다
FIRST_RUN_PENDING_OK = {"pgbackrest_full", "pitr_drill"}
JOB_GRACE = dt.timedelta(minutes=10)
# 종료 코드로 성공을 판정하지 않는 잡: healthcheck 자신. 점검이 하나라도 FAIL 이면 exit 1 이라, 이걸 "잡 실패"로
# 보면 다음 healthcheck 가 영원히 FAIL 에서 못 벗어난다(1-3 에서 발견). 각 점검은 따로 보고되므로 여기선 "최근에 돌았는가"만 본다.
EXIT_AGNOSTIC_JOBS = {"healthcheck"}

# --- 판정 기준 (근거) ----------------------------------------------------------
# 백업: 매일 03:30 실행 + 지연 여유 2h
BACKUP_MAX_AGE = dt.timedelta(hours=26)
# 백업이 '시작'만 찍히고 '종료'가 없으면 실패로 보되, 시작 후 이 시간 안이면 진행 중으로 본다(평소 5초 내외)
BACKUP_IN_PROGRESS = dt.timedelta(minutes=15)
# threatlink 10분 주기 — 들어온 이벤트(V061 ingested_at)가 30분(3번) 넘게 임베딩 안 된 채 남으면 처리가 멈춘 것.
# 새 이벤트가 없으면(3-1 합성 중지 뒤 보통) 남은 것이 0 이라 OK — 거짓 실패도, 진짜 고장을 가리는 일도 없다.
MATCH_PENDING_MAX = dt.timedelta(minutes=30)
# FIRST 가 EPSS 를 매일 발행, epsssync 매일 05:00 -> 하루 밀림까지 허용
EPSS_MAX_AGE_DAYS = 2
# 이미지 점검은 7일마다(맥 launchd, 매일 깨어나 확인) — 실패해도 3일은 다시 해 볼 시간
IMAGE_SCAN_MAX_AGE = dt.timedelta(days=10)
# 실습 VM 로그 수집(맥 launchd, 5분마다): 세 번 이어서 못 읽으면 고장. VM 이 꺼진 것은 고장이 아니다
LINUX_LOG_ERROR_FOR = dt.timedelta(minutes=15)
LINUX_LOG_SILENT = dt.timedelta(minutes=30)      # 시도 자체가 없음 — 수집기가 돌지 않음
# 깨어난 직후 밀린 잡을 돌릴 시간 — launchd 30분. container 는 catchup.sh(10분 주기)가 밀린 일일 잡을 채우는 시간까지 60분(1-6).
# 유예 중에도 "실패한 실행"·"기록 없음" 은 그대로 FAIL 이고, 유예가 지나면 오래된 항목도 FAIL 로 알린다.
WAKE_GRACE = dt.timedelta(minutes=60 if MODE == "container" else 30)
# container 모드의 '깨어남' 판정: 컨테이너 안에선 맥의 잠자기를 sysctl 로 볼 수 없다 → job_runs 의 공백으로 본다.
# 평소 잡 간격은 2분(alertpoll)·10분(threatlink) — 15분 넘게 아무 잡도 끝나지 않았다가 다시 돌기 시작하면 '재개'.
RESUME_GAP = dt.timedelta(minutes=15)
# 이 주기 이하의 잡은 catchup.sh 가 채우지 않는다(저절로 다시 돈다) → 밀림을 깨어 있던 시간으로 잰다(3-4B)
AWAKE_PERIOD_MAX = dt.timedelta(hours=1)


@dataclass
class CheckResult:
    name: str
    status: str          # OK / FAIL / SKIP
    reason: str


def fmt_td(td):
    mins = int(td.total_seconds() // 60)
    if mins < 60:
        return f"{mins}분"
    h, m = divmod(mins, 60)
    return f"{h}시간 {m}분" if h < 48 else f"{h // 24}일 {h % 24}시간"


def awake_duration(now):
    """마지막 기상(또는 부팅) 이후 경과 시간. macOS 가 아니거나 못 읽으면 None(유예 없음)."""
    if sys.platform != "darwin":
        return None
    try:
        out = subprocess.run(["sysctl", "-n", "kern.waketime", "kern.boottime"],
                             capture_output=True, text=True, timeout=5).stdout
        secs = [int(s) for s in re.findall(r"sec = (\d+)", out)]
        if not secs:
            return None
        return now - dt.datetime.fromtimestamp(max(secs), tz=now.tzinfo)
    except Exception:
        return None


def in_wake_grace(awake_for):
    return awake_for is not None and awake_for < WAKE_GRACE


def resume_from_job_runs(finished, now, gap=RESUME_GAP):
    """
    container 모드의 '깨어난 뒤 경과'(1-6). finished: 최근 잡 종료 시각들(healthcheck 자신 제외).
    가장 최근의 공백(gap 이상) 뒤 첫 실행부터 지금까지를 돌려준다. 공백이 없으면 None(유예 없음).
    지금이 공백 한가운데(마지막 실행이 gap 보다 오래됨)면 None — 잡이 멈춘 상태를 유예로 덮지 않는다.
    """
    ts = sorted(t for t in finished if t <= now)
    if not ts or now - ts[-1] >= gap:
        return None
    for i in range(len(ts) - 1, 0, -1):
        if ts[i] - ts[i - 1] >= gap:
            return now - ts[i]
    return None


def awake_age_fn(now, samples, clock):
    """그 시각부터 지금까지 깨어 있던 시간을 돌려주는 함수. 기록이 없는 구간은 벽시계로 센다."""
    return lambda t: dt.timedelta(seconds=awake_clock.awake_seconds(samples, t.timestamp(), (now.timestamp(), clock[1], clock[2])))


def container_awake_duration(conn, now):
    """job_runs(최근 24시간)로 재개 시각을 본다. 못 읽으면 None(유예 없음 — 실패를 숨기지 않는 쪽)."""
    if conn is None:
        return None
    cur = conn.cursor()
    try:
        cur.execute("SELECT finished_at FROM job_runs "
                    "WHERE job <> 'healthcheck' AND finished_at > %s - interval '24 hours'", (now,))
        return resume_from_job_runs([r[0] for r in cur.fetchall()], now)
    except Exception:
        conn.rollback()
        return None
    finally:
        cur.close()


# --- 1. 백업 (DB 불필요) --------------------------------------------------------
def last_backup_run(log_text):
    """backup.log 마지막 '=== 백업 시작' 이후 줄들. 시작 기록이 없으면 None."""
    lines = log_text.splitlines()
    idx = max((i for i, ln in enumerate(lines) if "=== 백업 시작" in ln), default=None)
    return None if idx is None else lines[idx:]


def check_backup(backup_dir, now, awake_for=None):
    backup_dir = Path(backup_dir)
    problems, stale = [], None

    dumps = list(backup_dir.glob("security_db_*.dump"))
    if not dumps:
        problems.append(f"{backup_dir} 에 security_db_*.dump 없음")
    else:
        latest = max(dumps, key=lambda p: p.stat().st_mtime)
        st = latest.stat()
        if st.st_size == 0:
            problems.append(f"최신 덤프 {latest.name} 크기 0")
        age = now - dt.datetime.fromtimestamp(st.st_mtime, tz=now.tzinfo)
        if age > BACKUP_MAX_AGE:
            stale = f"최신 덤프 {latest.name} {fmt_td(age)} 경과(기준 {fmt_td(BACKUP_MAX_AGE)})"

    log = backup_dir / "backup.log"
    run = last_backup_run(log.read_text(encoding="utf-8", errors="replace")) if log.exists() else None
    if run is None:
        problems.append("backup.log 에 실행 기록 없음")
    else:
        failed = [ln for ln in run if "실패" in ln]
        if failed:
            problems.append(f"마지막 실행 실패: {failed[0].strip()[:160]}")
        elif not any("=== 백업 종료" in ln for ln in run):
            try:
                started = dt.datetime.strptime(run[0][:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=now.tzinfo)
            except ValueError:
                started = None
            if started is None or now - started > BACKUP_IN_PROGRESS:
                problems.append("마지막 실행이 '백업 종료' 없이 끝남")

    if stale:
        if not problems and in_wake_grace(awake_for):
            return CheckResult("backup", "SKIP", f"{stale}, 깨어난 지 {fmt_td(awake_for)} — 밀린 백업 대기")
        problems.append(stale)
    if problems:
        return CheckResult("backup", "FAIL", "; ".join(problems))
    return CheckResult("backup", "OK", f"최신 {latest.name} ({st.st_size:,} bytes, {fmt_td(age)} 전)")


# --- 2. launchd (DB 불필요) -----------------------------------------------------
def launchctl_jobs():
    """{'backup': '0', ...} — 짧은 잡 이름 -> 마지막 종료코드 문자열. 미등록 잡은 키 없음."""
    try:
        out = subprocess.run(["launchctl", "list"], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return {}
    return parse_launchctl(out)


def parse_launchctl(text):
    jobs = {}
    for ln in text.splitlines():
        parts = ln.split()
        if len(parts) == 3 and parts[2].startswith(LABEL_PREFIX):
            jobs[parts[2][len(LABEL_PREFIX):]] = parts[1]
    return jobs


def check_launchd(jobs):
    missing = [j for j in JOBS if j not in jobs]
    bad = [f"{j}=exit {jobs[j]}" for j in JOBS if j in jobs and jobs[j] != "0"]
    if missing or bad:
        parts = ([f"미등록: {', '.join(missing)}"] if missing else []) + \
                ([f"비정상 종료: {', '.join(bad)}"] if bad else [])
        return CheckResult("launchd", "FAIL", "; ".join(parts))
    return CheckResult("launchd", "OK", f"{len(JOBS)}종 등록, 모두 exit 0")


# --- 2'. jobs (container 모드: job_runs) ------------------------------------------
def eval_jobs(latest, last_ok, now, awake_for=None, awake_age=None):
    """
    latest  : {job: (finished_at, exit_code, message)}  가장 최근 실행
    last_ok : {job: finished_at}                       마지막 성공
    → CheckResult('jobs'). 문제: 기록 없음 / 마지막 성공이 주기×2+여유 밖 / 가장 최근 실행 실패
    awake_age: 짧은 주기 잡의 지난 시간을 재는 함수(깨어 있던 시간). 없으면 벽시계.
    깨어난 직후(유예 안)에는 '오래됨' 만 있으면 SKIP — 밀린 잡이 채워질 때까지. 실패·기록 없음은 유예 없이 FAIL.
    """
    problems, stale, slept = [], [], []

    def late(job, period, at, what):
        """기준을 넘었으면 사유, 아니면 None. 잠든 시간 때문에만 넘은 것은 slept 에 적는다."""
        limit, wall = period * 2 + JOB_GRACE, now - at
        if wall <= limit:
            return None
        if awake_age is None or period > AWAKE_PERIOD_MAX:
            return f"{job}: {what} {fmt_td(wall)} 전 (기준 {fmt_td(limit)})"
        age = awake_age(at)
        if age <= limit:
            slept.append(job)
            return None
        return f"{job}: {what} {fmt_td(wall)} 전, 깨어 있던 시간 {fmt_td(age)} (기준 {fmt_td(limit)})"

    for job, period in JOB_PERIODS.items():
        if job not in latest:
            if job not in FIRST_RUN_PENDING_OK:
                problems.append(f"{job}: 실행 기록 없음")
            continue
        fin, rc, msg = latest[job]
        if job in EXIT_AGNOSTIC_JOBS:
            if why := late(job, period, fin, "마지막 실행"):
                stale.append(why)
            continue
        if rc != 0:
            tail = (msg or "").strip().splitlines()[-1:] or [""]
            problems.append(f"{job}: 최근 실행 실패 exit={rc} ({tail[0][:80]})")
            continue
        ok = last_ok.get(job)
        if ok is None:
            stale.append(f"{job}: 마지막 성공 없음 (기준 {fmt_td(period * 2 + JOB_GRACE)})")
        elif why := late(job, period, ok, "마지막 성공"):
            stale.append(why)
    if stale and not problems and in_wake_grace(awake_for):
        return CheckResult("jobs", "SKIP", f"{'; '.join(stale)} — 재개 {fmt_td(awake_for)} 뒤, 밀린 잡 대기")
    problems += stale
    if problems:
        return CheckResult("jobs", "FAIL", "; ".join(problems))
    note = f" (맥이 잠들어 늦어진 것: {', '.join(slept)} — 깨어 있던 시간으로는 기준 안)" if slept else ""
    return CheckResult("jobs", "OK", f"{len(JOB_PERIODS)}개 잡 최근 성공{note}")


def check_jobs(conn, conn_err, now, awake_for=None, awake_age=None):
    if conn is None:
        return CheckResult("jobs", "FAIL", f"DB 접속 실패: {conn_err}")
    cur = conn.cursor()
    try:
        cur.execute("SELECT DISTINCT ON (job) job, finished_at, exit_code, message "
                    "FROM job_runs ORDER BY job, finished_at DESC")
        latest = {j: (f, rc, m) for j, f, rc, m in cur.fetchall()}
        cur.execute("SELECT job, max(finished_at) FROM job_runs WHERE exit_code = 0 GROUP BY job")
        last_ok = dict(cur.fetchall())
    except Exception as e:
        return _db_fail("jobs", conn, e)
    finally:
        cur.close()
    return eval_jobs(latest, last_ok, now, awake_for, awake_age)


# --- 2''. wal_archive (container 모드: pg_stat_archiver, 1-4) ------------------------
ARCHIVE_TIMEOUT = dt.timedelta(minutes=5)       # compose db 의 -c archive_timeout=300 과 같게
ARCHIVE_LAG_LIMIT = ARCHIVE_TIMEOUT * 3


def _wal_seq(name):
    """WAL 파일 이름(타임라인 8 + log 8 + seg 8 hex) → 순번. 타임라인은 무시."""
    return int(name[8:16], 16) * 0x100 + int(name[16:24], 16)


def eval_wal_archive(mode, current_wal, archived_count, last_archived_wal, last_archived_time,
                     failed_count, last_failed_wal, last_failed_time, now):
    """
    - archive_mode 가 on 이 아니면 FAIL (컨테이너 db 는 WAL 보관이 켜져 있어야 함)
    - 가장 최근 시도가 실패(last_failed_time > last_archived_time)면 FAIL
    - 밀림: 현재 WAL 이 마지막 보관본보다 2개 넘게 앞서 있고 마지막 보관이 ARCHIVE_LAG_LIMIT 넘게 전이면 FAIL
    - 쓰기가 없어 WAL 이 안 생긴 경우(현재 = 마지막 보관 + 1 이하)는 오래돼도 OK
    """
    if mode != "on":
        return CheckResult("wal_archive", "FAIL", f"archive_mode={mode} — WAL 보관이 꺼져 있다")
    if last_failed_time and (not last_archived_time or last_failed_time > last_archived_time):
        return CheckResult("wal_archive", "FAIL",
                           f"최근 보관 실패 {last_failed_wal} ({fmt_td(now - last_failed_time)} 전, 누적 실패 {failed_count})")
    if not last_archived_wal:
        if _wal_seq(current_wal) > 2:
            return CheckResult("wal_archive", "FAIL", f"보관 기록 없음(현재 {current_wal})")
        return CheckResult("wal_archive", "OK", "아직 보관할 WAL 없음")
    behind = _wal_seq(current_wal) - _wal_seq(last_archived_wal)
    age = now - last_archived_time
    if behind > 2 and age > ARCHIVE_LAG_LIMIT:
        return CheckResult("wal_archive", "FAIL",
                           f"보관 밀림: 현재 {current_wal}, 마지막 보관 {last_archived_wal}({fmt_td(age)} 전, {behind - 1}개 대기)")
    return CheckResult("wal_archive", "OK",
                       f"마지막 보관 {fmt_td(age)} 전 ({archived_count}개, 실패 누적 {failed_count})")


def check_wal_archive(conn, conn_err, now):
    if conn is None:
        return CheckResult("wal_archive", "FAIL", f"DB 접속 실패: {conn_err}")
    cur = conn.cursor()
    try:
        cur.execute("SELECT current_setting('archive_mode'), pg_walfile_name(pg_current_wal_lsn()), "
                    "archived_count, last_archived_wal, last_archived_time, failed_count, last_failed_wal, last_failed_time "
                    "FROM pg_stat_archiver")
        row = cur.fetchone()
    except Exception as e:
        return _db_fail("wal_archive", conn, e)
    finally:
        cur.close()
    return eval_wal_archive(*row, now)


# --- 3~5. DB 점검 ---------------------------------------------------------------
def _query(conn, sql):
    cur = conn.cursor()
    try:
        cur.execute(sql)
        return cur.fetchone()[0]
    finally:
        cur.close()


def _db_fail(name, conn, err):
    """DB 쿼리 실패 시 FAIL. 다음 점검을 위해 트랜잭션을 되돌린다."""
    if conn is not None:
        conn.rollback()
    first = str(err).strip().splitlines()[0] if str(err).strip() else type(err).__name__
    return CheckResult(name, "FAIL", f"쿼리 실패: {first[:160]}")


def check_extension(conn, conn_err):
    if conn is None:
        return CheckResult("extension", "FAIL", f"DB 접속 실패: {conn_err}")
    try:
        _query(conn, "SELECT '[1,2,3]'::vector")
        return CheckResult("extension", "OK", "vector 타입 동작")
    except Exception as e:
        return _db_fail("extension", conn, e)


def eval_freshness(name, latest, now, max_age, awake_for=None):
    """최신 시각(latest)이 max_age 안인지. 잠자기 직후면 SKIP."""
    if latest is None:
        return CheckResult(name, "FAIL", "기록 없음")
    age = now - latest
    if age <= max_age:
        return CheckResult(name, "OK", f"최신 {fmt_td(age)} 전")
    if in_wake_grace(awake_for):
        return CheckResult(name, "SKIP", f"최신 {fmt_td(age)} 전이지만 깨어난 지 {fmt_td(awake_for)} — 밀린 잡 대기")
    return CheckResult(name, "FAIL", f"최신 {fmt_td(age)} 전 (기준 {fmt_td(max_age)})")


def eval_epss(model_date, today):
    if model_date is None:
        return CheckResult("fresh_epss", "FAIL", "epss_model_date 없음")
    days = (today - model_date).days
    if days <= EPSS_MAX_AGE_DAYS:
        return CheckResult("fresh_epss", "OK", f"epss_model_date={model_date} ({days}일 전)")
    return CheckResult("fresh_epss", "FAIL", f"epss_model_date={model_date} ({days}일 전, 기준 {EPSS_MAX_AGE_DAYS}일)")


def eval_match_pending(n_stale, oldest_age, n_recent, awake_for=None, oldest_awake=None):
    """임베딩 안 된 이벤트: 들어온 지 MATCH_PENDING_MAX 넘은 것(n_stale)이 있으면 FAIL(깨어난 직후면 SKIP)."""
    if n_stale == 0:
        return CheckResult("fresh_match", "OK",
                           f"처리 대기 {n_recent}건(모두 {fmt_td(MATCH_PENDING_MAX)} 안)" if n_recent else "처리 대기 0건")
    if oldest_awake is not None and oldest_awake <= MATCH_PENDING_MAX:
        return CheckResult("fresh_match", "OK", f"처리 대기 {n_stale + n_recent}건 — 맥이 잠들어 늦어짐(깨어 있던 시간 {fmt_td(oldest_awake)})")
    msg = f"임베딩 안 된 이벤트 {n_stale}건이 {fmt_td(oldest_age)} 동안 남음 (기준 {fmt_td(MATCH_PENDING_MAX)})"
    if in_wake_grace(awake_for):
        return CheckResult("fresh_match", "SKIP", f"{msg}이지만 깨어난 지 {fmt_td(awake_for)} — 밀린 잡 대기")
    return CheckResult("fresh_match", "FAIL", msg)


def check_freshness(conn, conn_err, jobs, now, awake_for, awake_age=None):
    out = []
    if "threatlink" not in jobs:
        out.append(CheckResult("fresh_match", "SKIP", "threatlink 잡 unload 상태"))
    elif conn is None:
        out.append(CheckResult("fresh_match", "FAIL", f"DB 접속 실패: {conn_err}"))
    else:
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FILTER (WHERE ingested_at < %s), "
                            "       %s - min(ingested_at) FILTER (WHERE ingested_at < %s), count(*) "
                            "FROM security_events WHERE description IS NOT NULL AND embedding IS NULL",
                            (now - MATCH_PENDING_MAX, now, now - MATCH_PENDING_MAX))
                n_stale, oldest, n_all = cur.fetchone()
            out.append(eval_match_pending(n_stale, oldest, n_all - n_stale, awake_for,
                                          awake_age(now - oldest) if awake_age and n_stale else None))
        except Exception as e:
            out.append(_db_fail("fresh_match", conn, e))
    if conn is None:
        out.append(CheckResult("fresh_epss", "FAIL", f"DB 접속 실패: {conn_err}"))
    else:
        try:
            out.append(eval_epss(_query(conn, "SELECT max(epss_model_date) FROM nvd_cve_details"), now.date()))
        except Exception as e:
            out.append(_db_fail("fresh_epss", conn, e))
    return out


def eval_image_scan(rows, now, awake_for=None):
    """rows: [(이미지, 마지막 성공 점검 시각|None)]. 하나도 없으면 아직 시작 전(SKIP), 일부만 없거나 오래되면 FAIL."""
    if not any(at for _, at in rows):
        return CheckResult("image_scan", "SKIP", "이미지 점검 기록 없음 — 아직 시작 전")
    bad = [f"{name}: " + ("기록 없음" if at is None else f"{fmt_td(now - at)} 전")
           for name, at in rows if at is None or now - at > IMAGE_SCAN_MAX_AGE]
    if not bad:
        oldest = max(now - at for _, at in rows)
        return CheckResult("image_scan", "OK", f"이미지 {len(rows)}개, 가장 오래된 점검 {fmt_td(oldest)} 전")
    msg = f"이미지 점검이 오래됨(기준 {IMAGE_SCAN_MAX_AGE.days}일) — " + ", ".join(bad)
    if in_wake_grace(awake_for):
        return CheckResult("image_scan", "SKIP", f"{msg}. 깨어난 지 {fmt_td(awake_for)} — 밀린 점검 대기")
    return CheckResult("image_scan", "FAIL", msg)


def check_image_scan(conn, conn_err, now, awake_for=None):
    if conn is None:
        return CheckResult("image_scan", "FAIL", f"DB 접속 실패: {conn_err}")
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT t.image_name, max(s.scanned_at) FROM image_scan_targets t "
                        "LEFT JOIN image_scans s USING (image_name) GROUP BY 1 ORDER BY 1")
            return eval_image_scan(cur.fetchall(), now, awake_for)
    except Exception as e:
        return _db_fail("image_scan", conn, e)


def eval_linux_log(rows, now, awake_for=None, awake_age=None):
    """rows: [(서버, 상태, 이유, 그 상태가 된 때, 마지막 시도, 마지막 성공)]. 한 번도 안 돌았거나 VM 이 꺼져 있으면 SKIP(알리지 않음)."""
    bad, off, ok = [], [], []
    age = awake_age or (lambda t: now - t)            # 수집기도 맥이 잠들면 멈춘다 — 판정은 깨어 있던 시간으로
    for host, status, reason, since, attempt, last_ok in rows:
        if status == "NEVER":
            continue
        if attempt is None or age(attempt) > LINUX_LOG_SILENT:
            bad.append(f"{host}: 수집기가 {fmt_td(now - attempt) + ' 동안' if attempt else ''} 돌지 않음")
        elif status == "OFF":
            off.append(host)
        elif status == "ERROR" and age(since) > LINUX_LOG_ERROR_FOR:
            bad.append(f"{host}: 켜져 있는데 {fmt_td(now - since)} 동안 못 읽음({reason})")
        elif status == "ERROR":
            off.append(f"{host}(방금 실패 {reason}, 다시 시도 중)")
        else:
            ok.append(f"{host} {fmt_td(now - last_ok)} 전")
    if bad:
        msg = "; ".join(bad)
        if in_wake_grace(awake_for):
            return CheckResult("linux_log", "SKIP", f"{msg} — 깨어난 지 {fmt_td(awake_for)}, 다음 수집 대기")
        return CheckResult("linux_log", "FAIL", msg)
    if ok:
        return CheckResult("linux_log", "OK", "마지막 수집 " + ", ".join(ok))
    return CheckResult("linux_log", "SKIP", f"VM 꺼짐 또는 대기: {', '.join(off)}" if off else "로그 수집 기록 없음 — 아직 시작 전")


def check_linux_log(conn, conn_err, now, awake_for=None, awake_age=None):
    if conn is None:
        return CheckResult("linux_log", "FAIL", f"DB 접속 실패: {conn_err}")
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT host, status, status_reason, status_since, last_attempt_at, last_ok_at FROM linux_log_state ORDER BY host")
            return eval_linux_log(cur.fetchall(), now, awake_for, awake_age)
    except Exception as e:
        return _db_fail("linux_log", conn, e)


def check_audit_chain(conn, conn_err):
    if conn is None:
        return CheckResult("audit_chain", "FAIL", f"DB 접속 실패: {conn_err}")
    try:
        n = _query(conn, "SELECT count(*) FROM fn_verify_audit_chain()")
    except Exception as e:
        return _db_fail("audit_chain", conn, e)
    if n == 0:
        return CheckResult("audit_chain", "OK", "해시체인 무결")
    return CheckResult("audit_chain", "FAIL", f"해시체인 문제 {n}행")


# --- 중복 방지 상태 전이 -----------------------------------------------------------
def decide(prev, status, today):
    """
    (action, new_state). action: 'FAIL' | 'RECOVERED' | None
      FAIL : 오늘 아직 안 알렸으면 알림. 같은 날 반복 FAIL 은 무시.
      OK   : 직전이 FAIL 이었으면 '복구됨' 한 번.
      SKIP : 판정 보류 — 상태를 바꾸지 않는다.
    """
    prev = prev or {"status": "OK", "last_alert": None}
    if status == "SKIP":
        return None, prev
    if status == "FAIL":
        if prev.get("last_alert") == today:
            return None, {"status": "FAIL", "last_alert": today}
        return "FAIL", {"status": "FAIL", "last_alert": today}
    if prev.get("status") == "FAIL":
        return "RECOVERED", {"status": "OK", "last_alert": None}
    return None, {"status": "OK", "last_alert": None}


def load_state(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        return {}


def save_state(path, state):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)          # 쓰다가 죽어도 기존 상태 파일은 온전


def record_alert_log(conn, name, action, reason, channels, now):
    """alert_log 에 HEALTH 행 기록(V038). 같은 ref_key 면 무시. 신규 기록이면 True."""
    today = now.date().isoformat()
    ref_key = f"{name}:{today}" if action == "FAIL" else f"{name}:recovered:{now:%Y-%m-%dT%H:%M:%S}"
    summary = f"[{name}] {'FAIL' if action == 'FAIL' else '복구됨'} — {reason}"
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO alert_log (alert_type, ref_key, severity, summary, channels, payload) "
            "VALUES ('HEALTH', %s, %s, %s, %s, %s) "
            "ON CONFLICT (alert_type, ref_key) DO NOTHING RETURNING alert_id",
            (ref_key, "HIGH" if action == "FAIL" else "INFO", summary, channels,
             json.dumps({"check": name, "action": action, "reason": reason}, ensure_ascii=False)))
        return cur.fetchone() is not None
    finally:
        cur.close()


def _health_logger(path=HEALTH_LOG):
    path = Path(path)
    lg = logging.getLogger(f"healthcheck:{path}")
    lg.setLevel(logging.INFO)
    lg.propagate = False
    if not lg.handlers:
        path.parent.mkdir(parents=True, exist_ok=True)
        # alert_notifier 와 같은 방식: 5MB 씩 5개까지 회전
        h = RotatingFileHandler(path, maxBytes=5_000_000, backupCount=5, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(message)s"))
        lg.addHandler(h)
    return lg


def run_checks(backup_dir, database, now):
    conn, conn_err = None, None
    try:
        conn = psycopg2.connect(dbname=database, user=DB_USER, connect_timeout=5,
                                options="-c statement_timeout=60000")
    except Exception as e:
        conn_err = str(e).strip().splitlines()[0] if str(e).strip() else type(e).__name__

    awake_age = None
    if MODE == "container":
        awake_age = awake_age_fn(now, awake_clock.load(), awake_clock.read_clock())
        # 스케줄러 컨테이너: crontab 의 잡은 늘 등록돼 있다고 보고(unload 개념 없음), 잡 상태는 job_runs 로 본다.
        # 깨어남은 job_runs 공백으로(1-6) — 맥의 sysctl 은 컨테이너에서 안 보인다
        awake_for = container_awake_duration(conn, now)
        jobs = {j: "0" for j in (*JOBS, *JOB_PERIODS)}
        results = [check_backup(backup_dir, now, awake_for)]
    else:
        awake_for = awake_duration(now)
        jobs = launchctl_jobs()
        results = [check_backup(backup_dir, now, awake_for), check_launchd(jobs)]

    # 각 DB 점검은 자체적으로 예외를 잡아 FAIL 로 바꾼다(한 점검 실패가 나머지를 막지 않음)
    if MODE == "container":
        results.append(check_jobs(conn, conn_err, now, awake_for, awake_age))
        results.append(check_wal_archive(conn, conn_err, now))
    results.append(check_extension(conn, conn_err))
    results.extend(check_freshness(conn, conn_err, jobs, now, awake_for, awake_age))
    results.append(check_audit_chain(conn, conn_err))
    results.append(check_image_scan(conn, conn_err, now, awake_for))
    results.append(check_linux_log(conn, conn_err, now, awake_for, awake_age))
    return results, conn


def main():
    ap = argparse.ArgumentParser(description="security_db 운영 헬스체크 + 실패 알림")
    ap.add_argument("--dry-run", action="store_true", help="알림·상태파일·로그 기록 없이 결과만 출력")
    ap.add_argument("--state-file", default=str(DEFAULT_STATE_FILE))
    ap.add_argument("--backup-dir", default=str(DEFAULT_BACKUP_DIR))
    ap.add_argument("--log-file", default=str(HEALTH_LOG), help="한 줄 요약 로그 경로 (테스트는 임시 경로로)")
    ap.add_argument("--database", default=DB_NAME)
    a = ap.parse_args()

    why = db_target_guard.refusal(a.database, DB_USER)
    if why:
        print(f"거부: {why}", file=sys.stderr)        # 점검·알림·상태 기록 없이 끝낸다
        return 2
    now = dt.datetime.now().astimezone()
    results, conn = run_checks(a.backup_dir, a.database, now)
    try:
        for r in results:
            print(f"  {r.status:<4}  {r.name:<12} {r.reason}")
        fails = [r for r in results if r.status == "FAIL"]

        if a.dry_run:
            print(f"[dry-run] FAIL {len(fails)}건 — 알림/상태 기록 안 함")
            return 1 if fails else 0

        if MODE == "container":
            awake_clock.sample()
        state = load_state(a.state_file)
        today = now.date().isoformat()
        new_fail, recovered = [], []
        for r in results:
            action, state[r.name] = decide(state.get(r.name), r.status, today)
            if action == "FAIL":
                new_fail.append(r)
            elif action == "RECOVERED":
                recovered.append(r)

        channels = []
        if new_fail:
            channels = notify(f"⚠️ security_db 헬스체크 — FAIL {len(new_fail)}건",
                              "\n".join(f"[{r.name}] {r.reason}" for r in new_fail),
                              subtitle=", ".join(r.name for r in new_fail))
        rchannels = []
        if recovered:
            rchannels = notify(f"✅ security_db 헬스체크 — 복구됨 {len(recovered)}건",
                               "\n".join(f"[{r.name}] {r.reason}" for r in recovered),
                               subtitle=", ".join(r.name for r in recovered))
        # 상태 파일이 1차 기록: 알림 직후 저장해야 DB 기록이 실패해도 다음 실행에 중복 알림이 안 간다
        save_state(a.state_file, state)

        db_note = ""
        if (new_fail or recovered) and conn is not None:
            try:
                for r in new_fail:
                    record_alert_log(conn, r.name, "FAIL", r.reason, channels, now)
                for r in recovered:
                    record_alert_log(conn, r.name, "RECOVERED", r.reason, rchannels, now)
                conn.commit()
                db_note = " alert_log=기록"
            except Exception as e:
                conn.rollback()
                db_note = f" alert_log=실패({str(e).strip().splitlines()[0][:80]})"
        elif new_fail or recovered:
            db_note = " alert_log=DB없음(상태파일만)"

        summary = " ".join(f"{r.name}={r.status}" for r in results)
        line = (f"{now:%Y-%m-%d %H:%M:%S}  {'FAIL' if fails else 'OK  '}  {summary}  "
                f"| 알림 FAIL {len(new_fail)} 복구 {len(recovered)}{db_note}")
        if fails:
            line += "  | " + "; ".join(f"{r.name}: {r.reason}" for r in fails)
        _health_logger(a.log_file).info(line)
        print(line)
        return 1 if fails else 0
    finally:
        if conn is not None:
            conn.close()


if __name__ == "__main__":
    sys.exit(main())

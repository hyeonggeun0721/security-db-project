"""
밀린 일일·주간 잡 자동 실행 (1-6) — scripts/catchup.sh · catchup_plan.sql · run_job.sh 잠금.

- 판정(plan)은 스크래치 DB(security_db_pytest)의 job_runs 에 기록을 넣고, 시각을 --now 로 넣어 시험한다.
  crontab 은 저장소의 deploy/worker·deploy/backup crontab 을 그대로 쓴다(예정 시각을 한 곳에서만 관리하는지까지 확인).
- 실행(run)은 run_job.sh 대신 기록만 하는 가짜 실행기(CATCHUP_RUN_JOB)로 순서·1회·미룸을 본다 — 실제 잡·외부 API 없음.
- 잠금은 실제 실행 이미지(워커)에서 flock 으로 시험한다(맥에는 flock 이 없다). 네트워크 없이, DB 접속 전 단계만.
"""
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

import psycopg2
import pytest

from conftest import SCRATCH_DB, _connect, _subprocess_env

ROOT = Path(__file__).resolve().parent.parent
CATCHUP = ROOT / "scripts" / "catchup.sh"
WORKER_CRONTAB = ROOT / "deploy" / "worker" / "crontab"
BACKUP_CRONTAB = ROOT / "deploy" / "backup" / "crontab"
TARGETS = ("archive_audit", "purge_job_runs", "purge_auth_events", "purge_linux_log", "backup", "auditverify", "nvd_sync", "epss", "nvd_watch",
           "deadline_digest", "pgbackrest_full", "pgbackrest_diff", "pitr_drill")

# 2026-12-23 수 / 12-26 토 / 12-27 일 / 12-28 월 (KST)
WED = "2026-12-23"
SAT = "2026-12-26"
SUN = "2026-12-27"
MON = "2026-12-28"


@pytest.fixture
def jr(scratch_db):
    """job_runs 에 시험 기록을 넣는 함수. catchup.sh 는 다른 접속으로 읽으므로 커밋한다 — 시작·끝에 대상 잡 기록을 지운다."""
    conn = _connect(SCRATCH_DB)
    conn.autocommit = True
    cur = conn.cursor()
    cur.execute("DELETE FROM job_runs WHERE job = ANY(%s)", (list(TARGETS),))

    def add(job, started, rc=0, catchup=False, minutes=1):
        msg = ("[catchup] 예정 x\n" if catchup else "") + ("ok" if rc == 0 else "error")
        cur.execute("INSERT INTO job_runs (job, started_at, finished_at, exit_code, host, message) "
                    "VALUES (%s, %s::timestamptz, %s::timestamptz + make_interval(mins => %s), %s, 'pytest', %s)",
                    (job, started, started, minutes, rc, msg))
    yield add
    cur.execute("DELETE FROM job_runs WHERE job = ANY(%s)", (list(TARGETS),))
    conn.close()


def _env(extra=None):
    env = _subprocess_env()
    env["CATCHUP_DB_USER"] = os.environ.get("PGUSER", "postgres")   # 시험 클러스터 superuser(스크래치 DB 만)
    env["TZ"] = "Asia/Seoul"
    env.update(extra or {})
    return env


def plan(crontab, now):
    r = subprocess.run(["bash", str(CATCHUP), "plan", str(crontab), "--now", now],
                       capture_output=True, text=True, env=_env(), timeout=60)
    assert r.returncode == 0, r.stderr
    out = {}
    for line in r.stdout.strip().splitlines():
        job, sched, decision, fails, note = line.split("|")
        assert job not in out, f"{job} 이 두 번 나옴"
        out[job] = (sched, decision, int(fails))
    return out


# --- 예정 시각 계산 --------------------------------------------------------------------
def test_daily_schedule_is_today_after_time_and_yesterday_before(scratch_db):
    p = plan(WORKER_CRONTAB, f"{WED} 06:00+09")
    assert p["backup"][0] == f"{WED} 03:30" and p["nvd_watch"][0] == f"{WED} 05:15"
    p = plan(WORKER_CRONTAB, f"{WED} 03:20+09")                     # 03:30 전 → 전날 예정
    assert p["backup"][0] == "2026-12-22 03:30" and p["archive_audit"][0] == f"{WED} 03:00"


def test_midnight_boundary(scratch_db):
    p = plan(WORKER_CRONTAB, f"{SAT} 00:05+09")
    assert p["backup"][0] == "2026-12-25 03:30"
    p = plan(WORKER_CRONTAB, "2026-12-25 23:59:59+09")
    assert p["backup"][0] == "2026-12-25 03:30"


def test_weekday_schedules_from_backup_crontab(scratch_db):
    p = plan(BACKUP_CRONTAB, f"{WED} 12:00+09")                     # 수요일: full·drill 은 지난 일요일, diff 는 오늘
    assert p["pgbackrest_full"][0] == "2026-12-20 02:00"
    assert p["pitr_drill"][0] == "2026-12-20 01:20"
    assert p["pgbackrest_diff"][0] == f"{WED} 02:00"
    p = plan(BACKUP_CRONTAB, f"{SUN} 01:50+09")                     # 일요일 02:00 전: diff 는 토요일, full 은 지난 주
    assert p["pgbackrest_diff"][0] == f"{SAT} 02:00"
    assert p["pgbackrest_full"][0] == "2026-12-20 02:00"
    assert p["pitr_drill"][0] == f"{SUN} 01:20"


def test_only_this_containers_crontab_jobs(scratch_db):
    assert set(plan(WORKER_CRONTAB, f"{WED} 12:00+09")) == {
        "archive_audit", "purge_job_runs", "purge_auth_events", "purge_linux_log", "backup", "auditverify", "nvd_sync", "epss",
        "nvd_watch", "deadline_digest"}
    assert set(plan(BACKUP_CRONTAB, f"{WED} 12:00+09")) == {"pgbackrest_full", "pgbackrest_diff", "pitr_drill"}


def test_order_backup_first_then_crontab_and_drill_before_full(scratch_db):
    r = subprocess.run(["bash", str(CATCHUP), "plan", str(WORKER_CRONTAB), "--now", f"{WED} 12:00+09"],
                       capture_output=True, text=True, env=_env(), timeout=60)
    assert [ln.split("|")[0] for ln in r.stdout.splitlines()] == [
        "backup", "archive_audit", "purge_job_runs", "purge_auth_events", "purge_linux_log", "auditverify", "nvd_sync", "epss", "nvd_watch",
        "deadline_digest"]
    r = subprocess.run(["bash", str(CATCHUP), "plan", str(BACKUP_CRONTAB), "--now", f"{WED} 12:00+09"],
                       capture_output=True, text=True, env=_env(), timeout=60)
    assert [ln.split("|")[0] for ln in r.stdout.splitlines()] == ["pitr_drill", "pgbackrest_full", "pgbackrest_diff"]


# --- 밀림 판정 ---------------------------------------------------------------------------
def test_missed_when_no_success_since_latest_schedule(jr):
    jr("backup", f"2026-12-22 03:30+09")                             # 어제 것만 성공
    jr("archive_audit", f"{WED} 03:00+09")                           # 오늘 정기 실행 성공
    jr("purge_job_runs", f"{WED} 03:10+09", rc=1)                    # 오늘 정기 실행 실패 → 밀림(재시도 간격 지난 뒤)
    p = plan(WORKER_CRONTAB, f"{WED} 12:00+09")
    assert p["backup"][1] == "due"
    assert p["archive_audit"][1] == "done"
    assert p["purge_job_runs"][1] == "due"


def test_missed_many_times_is_one_run(jr):
    for d in ("2026-12-18", "2026-12-19"):                            # 마지막 성공 이후 4일 놓침
        jr("auditverify", f"{d} 04:00+09")
    p = plan(WORKER_CRONTAB, f"{WED} 12:00+09")
    assert p["auditverify"] == (f"{WED} 04:00", "due", 0)            # 가장 최근 예정 1회분만


def test_fifteen_minutes_after_schedule_left_to_regular_run(jr):
    assert plan(WORKER_CRONTAB, f"{WED} 03:44+09")["backup"][1] == "wait_regular"
    assert plan(WORKER_CRONTAB, f"{WED} 03:46+09")["backup"][1] == "due"
    jr("backup", f"{WED} 03:30+09")                                  # 정기 실행이 돌았으면 done
    assert plan(WORKER_CRONTAB, f"{WED} 03:46+09")["backup"][1] == "done"


def test_full_missed_covers_diff_and_full_success_satisfies_diff(jr):
    jr("pgbackrest_full", "2026-12-20 02:00+09")
    jr("pitr_drill", "2026-12-20 01:20+09")
    p = plan(BACKUP_CRONTAB, f"{MON} 09:00+09")                       # 27일(일) full·drill 놓침, 28일(월) diff 놓침
    assert p["pitr_drill"][1] == "due" and p["pgbackrest_full"][1] == "due"
    assert p["pgbackrest_diff"][1] == "covered_by_full"
    jr("pitr_drill", f"{MON} 09:00+09")
    jr("pgbackrest_full", f"{MON} 09:01+09")                          # 밀린 full 이 월요일 02:00 뒤에 성공
    p = plan(BACKUP_CRONTAB, f"{MON} 09:10+09")
    assert p["pgbackrest_full"][1] == "done" and p["pgbackrest_diff"][1] == "done"


def test_diff_runs_normally_when_full_is_done(jr):
    jr("pgbackrest_full", "2026-12-20 02:00+09")
    jr("pitr_drill", "2026-12-20 01:20+09")
    assert plan(BACKUP_CRONTAB, f"{WED} 09:00+09")["pgbackrest_diff"][1] == "due"


# --- 재시도 한도 -------------------------------------------------------------------------
def test_retry_gap_and_limit(jr):
    jr("epss", f"{WED} 09:00+09", rc=1, catchup=True)
    assert plan(WORKER_CRONTAB, f"{WED} 09:30+09")["epss"][1:] == ("retry_wait", 1)   # 1시간 안
    assert plan(WORKER_CRONTAB, f"{WED} 10:02+09")["epss"][1:] == ("due", 1)
    jr("epss", f"{WED} 10:02+09", rc=1, catchup=True)
    jr("epss", f"{WED} 11:05+09", rc=1, catchup=True)
    assert plan(WORKER_CRONTAB, f"{WED} 15:00+09")["epss"][1:] == ("gave_up", 3)
    # 다음 예정(다음날 05:00)이 오면 새로 센다
    assert plan(WORKER_CRONTAB, "2026-12-24 05:20+09")["epss"][1:] == ("due", 0)


def test_regular_failures_do_not_use_up_retries(jr):
    jr("nvd_sync", f"{WED} 04:30+09", rc=1)                           # 정기 실행 실패 1번
    p = plan(WORKER_CRONTAB, f"{WED} 05:00+09")
    assert p["nvd_sync"][1:] == ("retry_wait", 0)                    # 간격은 지키되 횟수는 안 씀
    assert plan(WORKER_CRONTAB, f"{WED} 06:00+09")["nvd_sync"][1:] == ("due", 0)


# --- 실행(run): 가짜 실행기로 순서·1회·미룸 -----------------------------------------------
def _run(tmp_path, crontab, now, extra=None):
    calls = tmp_path / "calls.txt"
    fake = tmp_path / "fake_run_job.sh"
    fake.write_text(textwrap.dedent(f"""\
        #!/bin/bash
        echo "$1 $RUN_KIND $CATCHUP_SCHED" >> "{calls}"
        """))
    fake.chmod(0o755)
    env = _env({"CATCHUP_RUN_JOB": str(fake), "RUN_JOB_LOCK_DIR": str(tmp_path / "locks"),
                "CATCHUP_TEST_NO_FLOCK": "1", "CATCHUP_NETCHECK_CMD": "true", **(extra or {})})
    r = subprocess.run(["bash", str(CATCHUP), "run", str(crontab), "--now", now],
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    lines = calls.read_text().splitlines() if calls.exists() else []
    return [ln.split()[0] for ln in lines], lines, r.stdout


def test_run_executes_each_missed_job_once_in_order(jr, tmp_path):
    jr("archive_audit", f"{WED} 03:00+09")
    jobs, lines, _ = _run(tmp_path, WORKER_CRONTAB, f"{WED} 12:00+09")
    assert jobs == ["backup", "purge_job_runs", "purge_auth_events", "purge_linux_log", "auditverify", "nvd_sync", "epss", "nvd_watch", "deadline_digest"]
    assert all(ln.split()[1] == "catchup" for ln in lines)          # run_job.sh 에 밀린 실행임을 알린다
    assert lines[0].endswith(f"{WED} 03:30")


def test_run_skips_full_covered_diff(jr, tmp_path):
    jr("pgbackrest_full", "2026-12-20 02:00+09")
    jr("pitr_drill", "2026-12-20 01:20+09")
    jobs, _, out = _run(tmp_path, BACKUP_CRONTAB, f"{MON} 09:00+09")
    assert jobs == ["pitr_drill", "pgbackrest_full"]
    assert "pgbackrest_diff 밀림" in out and "pgbackrest_full 이 대신함" in out


def test_run_defers_external_jobs_without_network(jr, tmp_path):
    jobs, _, out = _run(tmp_path, WORKER_CRONTAB, f"{WED} 12:00+09", {"CATCHUP_NETCHECK_CMD": "false"})
    assert jobs == ["backup", "archive_audit", "purge_job_runs", "purge_auth_events", "purge_linux_log", "auditverify"]
    assert out.count("접속 안 됨") == 4                                            # nvd_sync·epss·nvd_watch·deadline_digest


def test_run_disabled_switch(jr, tmp_path):
    jobs, _, _ = _run(tmp_path, WORKER_CRONTAB, f"{WED} 12:00+09", {"CATCHUP_DISABLED": "1"})
    assert jobs == []


def test_crontab_is_the_only_source_of_times():
    """시각을 코드에 따로 적지 않는다 — 스크립트·SQL 에 crontab 의 시:분 표기가 없어야 한다"""
    for f in (ROOT / "scripts" / "catchup.sh", ROOT / "scripts" / "catchup_plan.sql"):
        text = f.read_text()
        for hhmm in ("03:30", "04:30", "05:15", "02:00", "01:20", "09:00"):
            assert hhmm not in text, f"{f.name} 에 {hhmm}"


def _crontab_jobs():
    """{잡: 하루 이상 주기인가} — 분·시가 모두 숫자로 정해진 줄이 일일·주간 잡이다."""
    out = {}
    for f in (WORKER_CRONTAB, BACKUP_CRONTAB):
        for line in f.read_text().splitlines():
            p = line.split()
            if not line.lstrip().startswith("#") and len(p) >= 7 and p[5].endswith("run_job.sh"):
                out[p[6]] = p[0].isdigit() and p[1].isdigit()
    return out


def test_daily_jobs_are_in_crontab_healthcheck_and_catchup():
    """일일·주간 잡은 세 곳에 모두 있어야 한다. catchup 에만 빠지면 맥이 그 시각에 잠든 날마다 채워지지 않아
    며칠 뒤 헬스체크가 거짓 고장을 알린다(3-4A 의 purge_linux_log 에서 실제로 빠져 있었음)."""
    import healthcheck as hc
    daily = {j for j, d in _crontab_jobs().items() if d}
    watched = {j for j, p in hc.JOB_PERIODS.items() if p >= dt.timedelta(days=1)}
    text = CATCHUP.read_text()
    filled = re.search(r'^TARGETS="([^"]+)"', text, re.M)[1].split()
    assert "purge_linux_log" in daily and "pgbackrest_full" in daily          # 제대로 읽고 있는지
    assert daily == watched == set(filled) == set(TARGETS)
    assert len(filled) == len(set(filled))


def test_unsupported_schedule_is_rejected(tmp_path):
    bad = tmp_path / "crontab"
    bad.write_text("*/5 3 * * * /app/scripts/run_job.sh backup\n")
    r = subprocess.run(["bash", str(CATCHUP), "plan", str(bad)], capture_output=True, text=True, env=_env(), timeout=30)
    assert r.returncode == 65 and "지원하지 않는 일정" in r.stderr


# --- 잠금: 실제 실행 이미지(워커)에서 ---------------------------------------------------------
def _worker_image():
    if shutil.which("docker") is None:
        pytest.fail("docker 가 없다 — 잠금 시험은 워커 이미지에서 돈다(run_tests.sh·CI 모두 Docker 필요)")
    r = subprocess.run(["docker", "compose", "config", "--format", "json"], capture_output=True, text=True,
                       cwd=ROOT, env={**os.environ, "POSTGRES_PASSWORD": os.environ.get("POSTGRES_PASSWORD", "x")})
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)["services"]["scheduler"]["image"]


def _in_worker(script):
    return subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--entrypoint", "bash",
         "-v", f"{ROOT / 'scripts'}:/t:ro", _worker_image(), "-c", script],
        capture_output=True, text=True, timeout=120)


def test_run_job_skips_when_same_job_running():
    r = _in_worker(textwrap.dedent("""\
        mkdir -p /tmp/l && : > /tmp/l/epss.lock
        flock /tmp/l/epss.lock sleep 20 & sleep 1
        RUN_JOB_LOCK_DIR=/tmp/l bash /t/run_job.sh epss; echo "rc=$?"
        """))
    out = r.stdout
    assert "[epss] 이미 실행 중 — 건너뜀 (job_runs 기록 안 함)" in out
    assert "[epss] 시작" not in out                                  # DB 접속·기록 전에 멈춘다
    assert out.splitlines()[1] == "rc=0"                             # 실패가 아니라 건너뜀


def test_run_job_lock_is_per_job_and_released():
    r = _in_worker(textwrap.dedent("""\
        mkdir -p /tmp/l && : > /tmp/l/epss.lock
        flock /tmp/l/epss.lock sleep 20 & HOLDER=$!; sleep 1
        # 다른 잡은 잠금과 무관하게 시작한다(여기선 DB 가 없어 기록 단계에서 실패 — 시작 줄만 본다)
        RUN_JOB_LOCK_DIR=/tmp/l PGCONNECT_TIMEOUT=1 timeout 20 bash /t/run_job.sh refresh_risk | head -1
        # 끝난 잡의 잠금은 풀려 있다(실패로 끝나도)
        flock -n /tmp/l/refresh_risk.lock true && echo "released"
        flock -n /tmp/l/epss.lock true || echo "epss still held"
        """))
    assert "[refresh_risk] 시작" in r.stdout and "released" in r.stdout and "epss still held" in r.stdout


def test_catchup_run_skips_when_previous_check_running():
    r = _in_worker(textwrap.dedent("""\
        mkdir -p /tmp/l && : > /tmp/l/catchup.lock
        flock /tmp/l/catchup.lock sleep 20 & sleep 1
        RUN_JOB_LOCK_DIR=/tmp/l bash /t/catchup.sh run /dev/null 2>&1; echo "rc=$?"
        """))
    assert "앞선 확인이 아직 실행 중 — 건너뜀" in r.stdout and "rc=0" in r.stdout

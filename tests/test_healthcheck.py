"""
scripts/healthcheck.py 판정 로직 단위 테스트.

라이브 DB·launchctl·실제 알림·운영 로그는 건드리지 않는다:
  - 운영 경로(logs/healthcheck.log, logs/healthcheck_state.json)는 autouse 픽스처가 모듈 상수를
    tmp_path 로 바꿔 끼워서 어떤 테스트도 쓸 수 없다. 시나리오 테스트는 --log-file/--state-file 도 임시 경로.
  - 파일 점검(backup)은 tmp_path 의 가짜 덤프/로그로 판정한다.
  - 시간 기준·상태 전이·launchctl 파싱은 순수 함수에 가짜 입력을 넣는다.
  - alert_log 기록(V038 'HEALTH')만 기존 스크래치 DB 픽스처(su)를 쓴다 — 테스트 끝에 rollback.
"""
import datetime as dt
import os
import sys
from pathlib import Path

import psycopg2.errors
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import healthcheck as hc  # noqa: E402

@pytest.fixture(autouse=True)
def _no_production_paths(tmp_path, monkeypatch):
    """운영 로그/상태 파일 경로를 임시 경로로 교체 — 기본값으로 떨어져도 운영 파일은 안전."""
    monkeypatch.setattr(hc, "HEALTH_LOG", tmp_path / "default_healthcheck.log")
    monkeypatch.setattr(hc, "DEFAULT_STATE_FILE", tmp_path / "default_state.json")


KST = dt.timezone(dt.timedelta(hours=9))
NOW = dt.datetime(2026, 12, 22, 15, 0, tzinfo=KST)
CHECK_VIOLATION = "23514"


def _dump(d, name, size, age):
    p = d / name
    p.write_bytes(b"x" * size)
    ts = (NOW - age).timestamp()
    os.utime(p, (ts, ts))
    return p


def _log(d, *lines):
    (d / "backup.log").write_text("\n".join(lines) + "\n", encoding="utf-8")


OK_RUN = ("2026-12-22 03:30:00 === 백업 시작  db=security_db  ->  x.dump ===",
          "2026-12-22 03:30:02 DB 백업 완료  (100 bytes)",
          "2026-12-22 03:30:02 === 백업 종료 ===")


# ---------------------------------------------------------------------------
# 백업 판정: 시간 기준 / 0바이트 / 로그 마지막 실행
# ---------------------------------------------------------------------------
def test_backup_ok_when_recent_and_nonzero(tmp_path):
    _dump(tmp_path, "security_db_a.dump", 100, dt.timedelta(hours=11))
    _log(tmp_path, *OK_RUN)
    assert hc.check_backup(tmp_path, NOW).status == "OK"


def test_backup_fail_when_older_than_26h(tmp_path):
    _dump(tmp_path, "security_db_a.dump", 100, dt.timedelta(hours=27))
    _log(tmp_path, *OK_RUN)
    r = hc.check_backup(tmp_path, NOW)
    assert r.status == "FAIL" and "경과" in r.reason


def test_backup_fail_when_latest_is_zero_bytes(tmp_path):
    """0-1 장애 상황: 최신 파일이 0바이트면 이전 정상 덤프가 있어도 FAIL."""
    _dump(tmp_path, "security_db_old.dump", 100, dt.timedelta(hours=20))
    _dump(tmp_path, "security_db_new.dump", 0, dt.timedelta(hours=1))
    _log(tmp_path, *OK_RUN)
    r = hc.check_backup(tmp_path, NOW)
    assert r.status == "FAIL" and "크기 0" in r.reason


def test_backup_fail_when_last_run_logged_failure(tmp_path):
    _dump(tmp_path, "security_db_a.dump", 100, dt.timedelta(hours=11))
    _log(tmp_path, *OK_RUN,
         "2026-12-22 14:00:00 === 백업 시작  db=security_db  ->  y.dump ===",
         'pg_dump: 오류: 쿼리 실패: ERROR:  could not access file "$libdir/vector"',
         "2026-12-22 14:00:00 !! DB 백업 실패  (pg_dump exit 1, 0 bytes) — 실패본 남기지 않음")
    r = hc.check_backup(tmp_path, NOW)
    assert r.status == "FAIL" and "마지막 실행 실패" in r.reason


def test_backup_missing_end_marker_is_in_progress_then_fail(tmp_path):
    _dump(tmp_path, "security_db_a.dump", 100, dt.timedelta(hours=11))
    _log(tmp_path, *OK_RUN, "2026-12-22 14:55:00 === 백업 시작  db=security_db  ->  y.dump ===")
    assert hc.check_backup(tmp_path, NOW).status == "OK"                       # 5분 전 시작: 진행 중
    later = NOW + dt.timedelta(minutes=30)
    assert hc.check_backup(tmp_path, later).status == "FAIL"                   # 35분째 종료 없음


def test_backup_partial_files_are_ignored(tmp_path):
    """backup_scheduled.sh 가 쓰는 중인 *.dump.partial 은 최신 백업으로 세지 않는다."""
    _dump(tmp_path, "security_db_a.dump", 100, dt.timedelta(hours=11))
    _dump(tmp_path, "security_db_b.dump.partial", 0, dt.timedelta(minutes=1))
    _log(tmp_path, *OK_RUN)
    assert hc.check_backup(tmp_path, NOW).status == "OK"


def test_backup_stale_is_skipped_right_after_wake(tmp_path):
    _dump(tmp_path, "security_db_a.dump", 100, dt.timedelta(hours=40))
    _log(tmp_path, *OK_RUN)
    assert hc.check_backup(tmp_path, NOW, awake_for=dt.timedelta(minutes=5)).status == "SKIP"
    assert hc.check_backup(tmp_path, NOW, awake_for=dt.timedelta(hours=2)).status == "FAIL"


def test_backup_zero_bytes_not_skipped_by_wake_grace(tmp_path):
    """잠자기 유예는 '나이'에만 적용 — 0바이트/실패 로그는 깨어난 직후라도 FAIL."""
    _dump(tmp_path, "security_db_a.dump", 0, dt.timedelta(hours=40))
    _log(tmp_path, *OK_RUN)
    assert hc.check_backup(tmp_path, NOW, awake_for=dt.timedelta(minutes=5)).status == "FAIL"


# ---------------------------------------------------------------------------
# 신선도 / EPSS / launchctl
# ---------------------------------------------------------------------------
def test_freshness_thresholds():
    two_h = dt.timedelta(hours=2)
    assert hc.eval_freshness("x", NOW - dt.timedelta(minutes=119), NOW, two_h).status == "OK"
    assert hc.eval_freshness("x", NOW - dt.timedelta(minutes=121), NOW, two_h).status == "FAIL"
    assert hc.eval_freshness("x", None, NOW, two_h).status == "FAIL"
    stale = NOW - dt.timedelta(hours=10)
    assert hc.eval_freshness("x", stale, NOW, two_h, dt.timedelta(minutes=10)).status == "SKIP"
    assert hc.eval_freshness("x", stale, NOW, two_h, dt.timedelta(minutes=31)).status == "FAIL"


def test_match_pending_no_false_fail_and_no_hidden_breakdown():
    """3-1: 새 이벤트가 없으면 OK(합성 중지 뒤 거짓 실패 없음). 들어온 지 30분 넘게 임베딩 안 된 것이 있으면 FAIL."""
    assert hc.eval_match_pending(0, None, 0).status == "OK"                       # 새 이벤트 없음
    assert hc.eval_match_pending(0, None, 3).status == "OK"                       # 막 들어온 것만(30분 안)
    r = hc.eval_match_pending(2, dt.timedelta(hours=3), 0)
    assert r.status == "FAIL" and "2건" in r.reason                               # 처리가 멈춤
    assert hc.eval_match_pending(2, dt.timedelta(hours=3), 0, dt.timedelta(minutes=10)).status == "SKIP"   # 깨어난 직후
    assert "synth" not in hc.JOBS and "synth" not in hc.JOB_PERIODS
    assert not hasattr(hc, "SIM_MAX_AGE")


def test_epss_threshold():
    today = NOW.date()
    assert hc.eval_epss(today - dt.timedelta(days=2), today).status == "OK"
    assert hc.eval_epss(today - dt.timedelta(days=3), today).status == "FAIL"
    assert hc.eval_epss(None, today).status == "FAIL"


def test_launchctl_parse_and_check():
    text = "PID\tStatus\tLabel\n" + "\n".join(
        f"-\t{'1' if j == 'threatlink' else '0'}\tcom.security-db.{j}" for j in hc.JOBS if j != "epsssync"
    ) + "\n123\t0\tcom.apple.something\n-\t0\tcom.security-db.healthcheck\n"
    jobs = hc.parse_launchctl(text)
    assert "something" not in jobs and jobs["threatlink"] == "1"
    r = hc.check_launchd(jobs)
    assert r.status == "FAIL" and "epsssync" in r.reason and "threatlink=exit 1" in r.reason
    assert hc.check_launchd({j: "0" for j in hc.JOBS}).status == "OK"


def test_freshness_skipped_when_threatlink_unloaded():
    jobs = {j: "0" for j in hc.JOBS if j != "threatlink"}
    res = {r.name: r for r in hc.check_freshness(None, "down", jobs, NOW, None)}
    assert "fresh_sim" not in res and res["fresh_match"].status == "SKIP"
    assert res["fresh_epss"].status == "FAIL"          # DB 접속 실패는 FAIL
    res = {r.name: r for r in hc.check_freshness(None, "down", {j: "0" for j in hc.JOBS}, NOW, None)}
    assert res["fresh_match"].status == "FAIL"         # threatlink 가 있는데 DB 를 못 보면 FAIL


def test_extension_fail_without_db_and_on_vector_error():
    assert hc.check_extension(None, "connection refused").status == "FAIL"

    class BrokenConn:                                   # 0-1 장애: vector 라이브러리 없음
        def cursor(self):
            return self

        def execute(self, sql):
            raise RuntimeError('could not access file "$libdir/vector": No such file or directory')

        def close(self):
            pass

        def rollback(self):
            pass

    r = hc.check_extension(BrokenConn(), None)
    assert r.status == "FAIL" and "$libdir/vector" in r.reason


# ---------------------------------------------------------------------------
# 중복 방지 상태 전이
# ---------------------------------------------------------------------------
def test_decide_state_transitions():
    d1, d2 = "2026-12-22", "2026-12-23"
    a, s = hc.decide(None, "FAIL", d1)
    assert a == "FAIL"
    a, s = hc.decide(s, "FAIL", d1)
    assert a is None, "같은 날 반복 FAIL 은 알리지 않는다"
    a, s = hc.decide(s, "SKIP", d1)
    assert a is None and s["status"] == "FAIL", "SKIP 은 상태를 바꾸지 않는다"
    a, s = hc.decide(s, "FAIL", d2)
    assert a == "FAIL", "다음 날에도 FAIL 이면 하루 1번 다시 알린다"
    a, s = hc.decide(s, "OK", d2)
    assert a == "RECOVERED"
    a, s = hc.decide(s, "OK", d2)
    assert a is None, "복구 알림은 한 번만"
    assert hc.decide(None, "OK", d1)[0] is None


def test_state_file_roundtrip(tmp_path):
    p = tmp_path / "sub" / "state.json"
    assert hc.load_state(p) == {}
    hc.save_state(p, {"backup": {"status": "FAIL", "last_alert": "2026-12-22"}})
    assert hc.load_state(p)["backup"]["status"] == "FAIL"
    p.write_text("{broken", encoding="utf-8")
    assert hc.load_state(p) == {}, "깨진 상태 파일은 빈 상태로 보고 계속 동작"


# ---------------------------------------------------------------------------
# alert_log 기록 (V038) — 스크래치 DB
# ---------------------------------------------------------------------------
def test_v038_alert_log_accepts_health_and_dedups(su):
    assert hc.record_alert_log(su, "backup", "FAIL", "test", ["macos"], NOW) is True
    assert hc.record_alert_log(su, "backup", "FAIL", "test again", ["macos"], NOW) is False
    assert hc.record_alert_log(su, "backup", "RECOVERED", "ok", [], NOW) is True
    cur = su.cursor()
    cur.execute("SELECT ref_key, severity FROM alert_log WHERE alert_type='HEALTH' ORDER BY alert_id")
    assert cur.fetchall() == [("backup:2026-12-22", "HIGH"),
                              ("backup:recovered:2026-12-22T15:00:00", "INFO")]


def test_v038_alert_log_still_rejects_unknown_type(su):
    cur = su.cursor()
    with pytest.raises(psycopg2.errors.CheckViolation) as ei:
        cur.execute("INSERT INTO alert_log (alert_type, ref_key, summary) VALUES ('BOGUS', 'x', 's')")
    assert ei.value.pgcode == CHECK_VIOLATION


# ---------------------------------------------------------------------------
# 시나리오 (0-2 수동 시나리오를 자동화): 2회 연속 FAIL -> 알림 1번, OK 전환 -> 복구 1번
#   main() 을 임시 --state-file / --log-file 로 돌리고, 점검 결과와 notify 는 가짜로 바꾼다.
# ---------------------------------------------------------------------------
def test_scenario_dedup_and_recovery_uses_temp_paths(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(hc, "notify", lambda title, msg, **kw: sent.append(title) or ["test"])
    status = {"backup": "FAIL"}
    monkeypatch.setattr(hc, "run_checks", lambda backup_dir, database, now: (
        [hc.CheckResult("backup", status["backup"], "가짜"), hc.CheckResult("launchd", "OK", "가짜")], None))
    log, state = tmp_path / "hc.log", tmp_path / "state.json"
    argv = ["healthcheck.py", "--state-file", str(state), "--log-file", str(log)]
    monkeypatch.setattr(sys, "argv", argv)

    assert hc.main() == 1 and hc.main() == 1
    assert len(sent) == 1 and "FAIL 1건" in sent[0], "같은 날 2회 FAIL 이면 알림은 1번"
    status["backup"] = "OK"
    assert hc.main() == 0 and hc.main() == 0
    assert len(sent) == 2 and "복구됨" in sent[1], "복구 알림은 1번"

    lines = log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4 and "alert_log=DB없음(상태파일만)" in lines[0]
    assert not hc.HEALTH_LOG.exists(), "기본(운영) 로그 경로에는 쓰지 않아야 한다"


def test_dry_run_writes_no_state_or_log(tmp_path, monkeypatch):
    monkeypatch.setattr(hc, "notify", lambda *a, **kw: pytest.fail("dry-run 인데 notify 호출"))
    monkeypatch.setattr(hc, "run_checks", lambda backup_dir, database, now: (
        [hc.CheckResult("backup", "FAIL", "가짜")], None))
    log, state = tmp_path / "hc.log", tmp_path / "state.json"
    monkeypatch.setattr(sys, "argv", ["healthcheck.py", "--dry-run", "--state-file", str(state), "--log-file", str(log)])
    assert hc.main() == 1
    assert not log.exists() and not state.exists()


# ---------------------------------------------------------------------------
# container 모드 jobs 점검 (1-3, job_runs)
# ---------------------------------------------------------------------------
def _all_ok(now, age=dt.timedelta(minutes=1)):
    latest = {j: (now - age, 0, "ok") for j in hc.JOB_PERIODS}
    return latest, {j: now - age for j in hc.JOB_PERIODS}


def test_jobs_ok_when_every_job_recently_succeeded():
    latest, last_ok = _all_ok(NOW)
    assert hc.eval_jobs(latest, last_ok, NOW).status == "OK"


def test_jobs_fail_when_job_never_ran():
    latest, last_ok = _all_ok(NOW)
    del latest["epss"], last_ok["epss"]
    r = hc.eval_jobs(latest, last_ok, NOW)
    assert r.status == "FAIL" and "epss: 실행 기록 없음" in r.reason


def test_jobs_fail_when_latest_run_failed_even_if_recent_success_exists():
    latest, last_ok = _all_ok(NOW)
    latest["alertpoll"] = (NOW, 1, "Traceback\npsycopg2.errors.InsufficientPrivilege: permission denied")
    r = hc.eval_jobs(latest, last_ok, NOW)
    assert r.status == "FAIL" and "alertpoll: 최근 실행 실패 exit=1" in r.reason and "permission denied" in r.reason


def test_jobs_period_x2_plus_grace_boundary():
    latest, last_ok = _all_ok(NOW)
    limit = hc.JOB_PERIODS["threatlink"] * 2 + hc.JOB_GRACE          # 10분 × 2 + 10분 = 30분
    last_ok["threatlink"] = NOW - limit + dt.timedelta(seconds=1)
    assert hc.eval_jobs(latest, last_ok, NOW).status == "OK"
    last_ok["threatlink"] = NOW - limit - dt.timedelta(seconds=1)
    r = hc.eval_jobs(latest, last_ok, NOW)
    assert r.status == "FAIL" and r.reason.startswith("threatlink: 마지막 성공")


def test_job_periods_match_worker_and_backup_crontabs():
    """healthcheck 의 주기 표와 두 crontab(scheduler: deploy/worker, backup: deploy/backup)의 잡 목록이 어긋나지 않게"""
    root = Path(__file__).resolve().parent.parent / "deploy"
    jobs = set()
    for crontab in (root / "worker" / "crontab", root / "backup" / "crontab"):
        for line in crontab.read_text().splitlines():
            if "run_job.sh" in line and not line.lstrip().startswith("#"):
                jobs.add(line.split("run_job.sh")[1].split()[0])
    assert jobs == set(hc.JOB_PERIODS)


def test_healthcheck_job_own_exit_code_does_not_self_perpetuate():
    """healthcheck 는 점검 FAIL 이면 exit 1 — 그걸 잡 실패로 보면 영원히 FAIL(1-3 발견). 최근에 돌았는지만 본다."""
    latest, last_ok = _all_ok(NOW)
    latest["healthcheck"] = (NOW - dt.timedelta(minutes=5), 1, "FAIL  backup=OK jobs=FAIL ...")
    del last_ok["healthcheck"]
    assert hc.eval_jobs(latest, last_ok, NOW).status == "OK"
    latest["healthcheck"] = (NOW - dt.timedelta(hours=2), 1, "...")
    r = hc.eval_jobs(latest, last_ok, NOW)
    assert r.status == "FAIL" and r.reason.startswith("healthcheck: 마지막 실행")



def test_weekly_jobs_before_first_run_do_not_fail():
    latest, last_ok = _all_ok(NOW)
    for j in hc.FIRST_RUN_PENDING_OK:
        del latest[j], last_ok[j]
    assert hc.eval_jobs(latest, last_ok, NOW).status == "OK"
    del latest["pgbackrest_check"], last_ok["pgbackrest_check"]       # 매시 잡은 기록 없으면 FAIL
    assert hc.eval_jobs(latest, last_ok, NOW).status == "FAIL"


# ---------------------------------------------------------------------------
# wal_archive (1-4, pg_stat_archiver)
# ---------------------------------------------------------------------------
W = "0000000100000000000000{:02X}".format


def _wal(**kw):
    base = dict(mode="on", current_wal=W(0x10), archived_count=15, last_archived_wal=W(0x0F),
                last_archived_time=NOW - dt.timedelta(minutes=3), failed_count=0,
                last_failed_wal=None, last_failed_time=None, now=NOW)
    base.update(kw)
    return hc.eval_wal_archive(**base)


def test_wal_archive_ok_when_recent():
    assert _wal().status == "OK"


def test_wal_archive_idle_db_is_not_a_failure():
    """쓰기가 없어 WAL 이 안 생기면 마지막 보관이 오래돼도 OK (현재 = 마지막 보관 + 1)"""
    assert _wal(last_archived_time=NOW - dt.timedelta(days=2)).status == "OK"


def test_wal_archive_fails_when_latest_attempt_failed():
    r = _wal(failed_count=3, last_failed_wal=W(0x10), last_failed_time=NOW - dt.timedelta(minutes=1))
    assert r.status == "FAIL" and "최근 보관 실패" in r.reason
    # 실패 뒤 다시 성공했으면 OK
    assert _wal(failed_count=3, last_failed_wal=W(0x0E),
                last_failed_time=NOW - dt.timedelta(minutes=10)).status == "OK"


def test_wal_archive_fails_when_backlog_grows():
    r = _wal(current_wal=W(0x20), last_archived_time=NOW - dt.timedelta(minutes=20))
    assert r.status == "FAIL" and "보관 밀림" in r.reason
    # 밀렸어도 방금 보관했으면(따라잡는 중) OK
    assert _wal(current_wal=W(0x20), last_archived_time=NOW - dt.timedelta(minutes=2)).status == "OK"


def test_wal_archive_fails_when_archive_mode_off_or_never_archived():
    assert _wal(mode="off").status == "FAIL"
    assert _wal(archived_count=0, last_archived_wal=None, last_archived_time=None).status == "FAIL"
    assert _wal(current_wal=W(0x01), archived_count=0, last_archived_wal=None,
                last_archived_time=None).status == "OK"


# ---------------------------------------------------------------------------
# container 모드 재개 유예 (1-6) — job_runs 공백으로 '깨어남'을 보고, 밀린 잡이 채워질 때까지만 SKIP
# ---------------------------------------------------------------------------
def _every(start, end, step):
    out, t = [], start
    while t <= end:
        out.append(t)
        t += step
    return out


def test_resume_none_when_jobs_ran_continuously():
    runs = _every(NOW - dt.timedelta(hours=6), NOW - dt.timedelta(minutes=1), dt.timedelta(minutes=2))
    assert hc.resume_from_job_runs(runs, NOW) is None


def test_resume_after_gap():
    before = _every(NOW - dt.timedelta(hours=12), NOW - dt.timedelta(hours=9), dt.timedelta(minutes=2))
    after = _every(NOW - dt.timedelta(minutes=20), NOW - dt.timedelta(minutes=1), dt.timedelta(minutes=2))
    assert hc.resume_from_job_runs(before + after, NOW) == dt.timedelta(minutes=20)


def test_resume_none_while_still_in_gap():
    """지금도 아무 잡이 안 돈다면(멈춘 상태) 유예하지 않는다 — 멈춤을 숨기지 않게"""
    runs = _every(NOW - dt.timedelta(hours=6), NOW - dt.timedelta(minutes=30), dt.timedelta(minutes=2))
    assert hc.resume_from_job_runs(runs, NOW) is None


def test_jobs_stale_skipped_only_within_grace(monkeypatch):
    monkeypatch.setattr(hc, "WAKE_GRACE", dt.timedelta(minutes=60))
    latest, last_ok = _all_ok(NOW)
    last_ok["refresh_risk"] = NOW - dt.timedelta(hours=10)
    r = hc.eval_jobs(latest, last_ok, NOW, awake_for=dt.timedelta(minutes=20))
    assert r.status == "SKIP" and "refresh_risk" in r.reason
    r = hc.eval_jobs(latest, last_ok, NOW, awake_for=dt.timedelta(minutes=61))   # 유예 지나면 반드시 FAIL
    assert r.status == "FAIL" and r.reason.startswith("refresh_risk: 마지막 성공")
    assert hc.eval_jobs(latest, last_ok, NOW).status == "FAIL"                   # 재개 정보 없으면 유예 없음


def test_jobs_failure_not_hidden_by_grace(monkeypatch):
    monkeypatch.setattr(hc, "WAKE_GRACE", dt.timedelta(minutes=60))
    latest, last_ok = _all_ok(NOW)
    last_ok["refresh_risk"] = NOW - dt.timedelta(hours=10)
    latest["backup"] = (NOW - dt.timedelta(minutes=5), 1, "[catchup] 예정 x\npg_dump: error")
    r = hc.eval_jobs(latest, last_ok, NOW, awake_for=dt.timedelta(minutes=5))
    assert r.status == "FAIL" and "backup: 최근 실행 실패 exit=1" in r.reason and "refresh_risk" in r.reason
    latest, last_ok = _all_ok(NOW)
    del latest["epss"], last_ok["epss"]
    r = hc.eval_jobs(latest, last_ok, NOW, awake_for=dt.timedelta(minutes=5))
    assert r.status == "FAIL" and "epss: 실행 기록 없음" in r.reason

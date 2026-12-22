"""
scripts/healthcheck.py 판정 로직 단위 테스트.

라이브 DB·launchctl·실제 알림은 건드리지 않는다:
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
    assert hc.eval_freshness("fresh_sim", NOW - dt.timedelta(minutes=119), NOW, two_h).status == "OK"
    assert hc.eval_freshness("fresh_sim", NOW - dt.timedelta(minutes=121), NOW, two_h).status == "FAIL"
    assert hc.eval_freshness("fresh_sim", None, NOW, two_h).status == "FAIL"
    stale = NOW - dt.timedelta(hours=10)
    assert hc.eval_freshness("fresh_sim", stale, NOW, two_h, dt.timedelta(minutes=10)).status == "SKIP"
    assert hc.eval_freshness("fresh_sim", stale, NOW, two_h, dt.timedelta(minutes=31)).status == "FAIL"


def test_epss_threshold():
    today = NOW.date()
    assert hc.eval_epss(today - dt.timedelta(days=2), today).status == "OK"
    assert hc.eval_epss(today - dt.timedelta(days=3), today).status == "FAIL"
    assert hc.eval_epss(None, today).status == "FAIL"


def test_launchctl_parse_and_check():
    text = "PID\tStatus\tLabel\n" + "\n".join(
        f"-\t{'1' if j == 'synth' else '0'}\tcom.security-db.{j}" for j in hc.JOBS if j != "epsssync"
    ) + "\n123\t0\tcom.apple.something\n-\t0\tcom.security-db.healthcheck\n"
    jobs = hc.parse_launchctl(text)
    assert "something" not in jobs and jobs["synth"] == "1"
    r = hc.check_launchd(jobs)
    assert r.status == "FAIL" and "epsssync" in r.reason and "synth=exit 1" in r.reason
    assert hc.check_launchd({j: "0" for j in hc.JOBS}).status == "OK"


def test_freshness_skipped_when_synth_unloaded():
    jobs = {j: "0" for j in hc.JOBS if j != "synth"}
    res = {r.name: r for r in hc.check_freshness(None, "down", jobs, NOW, None)}
    assert res["fresh_sim"].status == "SKIP" and res["fresh_match"].status == "SKIP"
    assert res["fresh_epss"].status == "FAIL"          # DB 접속 실패는 FAIL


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

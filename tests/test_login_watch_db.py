"""
2-6B 로그인 이상 알림(V059) — 스크래치 DB(su, 시험마다 롤백). 실제 Discord 로 보내지 않는다(잡 스크립트 시험은 notify 를 바꿔 끼움).

사용자 결정: 15분 안에 전체 로그인 실패 20회 초과, 또는 관리자 계정 잠김 → 알림. 로그인은 막지 않는다.
지시서: 같은 상황은 한 번만, 끝났다는 알림 없음, 아이디 원문·비밀번호·토큰 없음, 늦게 돌아도 지난 일을 새 일처럼 보내지 않음.
"""
import hashlib
import json
import secrets
import sys
from pathlib import Path

import psycopg2
import pytest

from test_auth_db import new_user

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))


def _fail(cur, n, *, ago="1 minute", uid=None, kind="LOGIN_FAIL"):
    """실패 n회. uid 가 없으면 '없는 아이디'(login_hmac 만)."""
    for _ in range(n):
        cur.execute("INSERT INTO auth_events (occurred_at, event_type, user_id, login_hmac, client_addr) "
                    "VALUES (now() - %s::interval, %s, %s, %s, '10.9.9.9')",
                    (ago, kind, uid, None if uid else hashlib.sha256(secrets.token_bytes(8)).digest()))


def _lock(cur, uid, ago="1 minute"):
    cur.execute("INSERT INTO auth_events (occurred_at, event_type, user_id) VALUES (now() - %s::interval, 'LOCKED', %s) "
                "RETURNING event_id", (ago, uid))
    return cur.fetchone()[0]


def _claim(cur):
    cur.execute("SAVEPOINT c")
    cur.execute("SET LOCAL ROLE svc_loginwatch")
    cur.execute("SELECT fn_login_alert_claim()")
    d = cur.fetchone()[0]
    cur.execute("RELEASE SAVEPOINT c")
    cur.execute("RESET ROLE")
    return d


def _mark(cur, alert_id, channels=("discord",)):
    cur.execute("SET LOCAL ROLE svc_loginwatch")
    cur.execute("SELECT fn_login_alert_mark(%s, %s)", (alert_id, list(channels)))
    cur.execute("RESET ROLE")


@pytest.fixture
def cur(su):
    c = su.cursor()
    # 이 시험만의 상태: 다른 시험이 남긴 실패·잠김·알림을 치운다(롤백되므로 다른 시험에 영향 없음).
    # auth_events 는 추가만 — 정리 함수와 같은 표시(auth_events.maintenance)를 이 트랜잭션에만 켠다
    c.execute("SET LOCAL auth_events.maintenance = 'on'")
    c.execute("DELETE FROM auth_events WHERE event_type IN ('LOGIN_FAIL', 'MFA_FAIL', 'LOCKED', 'MFA_OK', 'MFA_ENROLL', 'RECOVERY_USED')")
    c.execute("DELETE FROM alert_log WHERE alert_type IN ('LOGIN_ANOMALY', 'ADMIN_LOGIN')")
    c.execute("UPDATE login_alert_state SET active = false, since = NULL")
    return c


def test_threshold_is_more_than_20_in_15_minutes(cur):
    _fail(cur, 20)
    d = _claim(cur)
    assert d["failures"] == 20 and d["new"] == 0 and d["send"] == []
    _fail(cur, 1, kind="MFA_FAIL")                             # 2단계 코드 실패도 로그인 실패로 센다
    d = _claim(cur)
    assert d["failures"] == 21 and d["new"] == 1 and len(d["send"]) == 1 and d["send"][0]["kind"] == "burst"
    assert "로그인 실패 21회" in d["send"][0]["summary"] and "2단계 코드 실패 1회" in d["send"][0]["summary"]


def test_burst_alerts_once_per_episode_and_no_end_alert(cur):
    _fail(cur, 25)
    d1 = _claim(cur)
    assert d1["new"] == 1
    _mark(cur, d1["send"][0]["alert_id"])
    _fail(cur, 30)                                              # 계속 몰림 → 같은 상황, 다시 알리지 않음
    for _ in range(3):
        d = _claim(cur)
        assert d["new"] == 0 and d["send"] == [] and d["burst_active"] is True
    # 끝남(15분 안 실패가 기준 이하 — 그 기록이 15분 밖으로 나간 것과 같음): 알림 없이 표시만 내림
    cur.execute("DELETE FROM auth_events WHERE event_type = 'LOGIN_FAIL'")
    _fail(cur, 55, ago="20 minutes")
    d = _claim(cur)
    assert d["new"] == 0 and d["send"] == [] and d["burst_active"] is False
    cur.execute("SELECT count(*) FROM alert_log WHERE alert_type = 'LOGIN_ANOMALY'")
    assert cur.fetchone()[0] == 1
    # 다시 몰리면 새 상황 → 1번 더
    _fail(cur, 21)
    d = _claim(cur)
    assert d["new"] == 1 and len(d["send"]) == 1


def test_old_failures_are_not_new_after_wake(cur):
    # 맥이 자다 깨어 늦게 돈 경우: 16분 전 실패 100회는 지금 일로 보지 않는다
    _fail(cur, 100, ago="16 minutes")
    d = _claim(cur)
    assert d["failures"] == 0 and d["new"] == 0 and d["send"] == []
    # 만들어 두고 못 보낸 알림도 15분이 지나면 다시 보내지 않는다
    _fail(cur, 21)
    d = _claim(cur)
    assert len(d["send"]) == 1
    cur.execute("UPDATE alert_log SET created_at = now() - interval '16 minutes' WHERE alert_type = 'LOGIN_ANOMALY'")
    assert _claim(cur)["send"] == []


def test_unsent_alert_is_retried_within_window(cur):
    _fail(cur, 21)
    d1 = _claim(cur)
    d2 = _claim(cur)                                            # 못 보냈으면(mark 안 함) 다음 실행이 같은 것을 다시
    assert d2["new"] == 0 and [a["alert_id"] for a in d2["send"]] == [a["alert_id"] for a in d1["send"]]
    _mark(cur, d1["send"][0]["alert_id"], ())                   # 채널 없음 = 아직 못 보냄
    assert len(_claim(cur)["send"]) == 1
    _mark(cur, d1["send"][0]["alert_id"])
    assert _claim(cur)["send"] == []


def test_admin_lock_alerts_once_per_hour_and_not_for_others(cur):
    admin, analyst = new_user(cur, "ADMIN"), new_user(cur, "ANALYST")
    _lock(cur, analyst)
    assert _claim(cur)["new"] == 0                              # 관리자가 아니면 알리지 않음(몰림 기준으로만)
    first = _lock(cur, admin, ago="50 minutes")                 # 15분 밖 — 지난 일
    assert _claim(cur)["new"] == 0
    _lock(cur, admin, ago="2 minutes")                          # 50분 전에도 잠겼다 → 같은 상황(1시간 안)
    assert _claim(cur)["new"] == 0
    cur.execute("DELETE FROM auth_events WHERE event_id = %s", (first,))
    d = _claim(cur)                                             # 앞 1시간에 잠김 없음 → 새 상황
    assert d["new"] == 1 and d["send"][0]["kind"] == "admin_locked"
    s = d["send"][0]["summary"]
    assert f"#{admin}" in s and "잠겼습니다" in s
    assert _claim(cur)["new"] == 0                              # 다시 돌아도 같은 잠김은 한 번
    admin2 = new_user(cur, "ADMIN")
    _lock(cur, admin2)
    assert _claim(cur)["new"] == 1                              # 다른 관리자는 다른 상황


def test_alert_text_has_no_login_name_secret_or_address(cur):
    admin = new_user(cur, "ADMIN", login="secretadminname")
    _fail(cur, 21, uid=admin)
    _lock(cur, admin)
    d = _claim(cur)
    assert d["new"] == 2
    cur.execute("SELECT summary, payload FROM alert_log WHERE alert_type = 'LOGIN_ANOMALY'")
    for summary, payload in cur.fetchall():
        text = summary + json.dumps(payload, ensure_ascii=False)
        assert "secretadminname" not in text and "10.9.9.9" not in text and "argon2" not in text
        assert set(payload) <= {"kind", "failures", "accounts", "unknown_login", "mfa_failures", "window_minutes", "user_id"}


# ---------------------------------------------------------------------------
# V066 관리자 로그인 알림
# ---------------------------------------------------------------------------
def _ev(cur, uid, kind, ago="1 minute"):
    cur.execute("INSERT INTO auth_events (occurred_at, event_type, user_id, client_addr) VALUES (now() - %s::interval, %s, %s, '10.9.9.9')",
                (ago, kind, uid))


def test_each_completed_admin_login_alerts_once(cur):
    admin, analyst = new_user(cur, "ADMIN", login="secretadminname"), new_user(cur, "ANALYST")
    _ev(cur, admin, "LOGIN_OK")                                 # 비밀번호만 맞음 — 아직 로그인이 아님
    _ev(cur, admin, "MFA_FAIL")
    _ev(cur, analyst, "MFA_OK")                                 # 관리자가 아님
    assert _claim(cur)["send"] == []
    for kind in ("MFA_OK", "RECOVERY_USED", "MFA_ENROLL"):
        _ev(cur, admin, kind)
    d = _claim(cur)
    assert d["new"] == 3 and [a["kind"] for a in d["send"]] == ["admin_login", "admin_login_recovery", "admin_login_enroll"]
    texts = [a["summary"] for a in d["send"]]
    assert "복구 코드" in texts[1] and "새로 등록" in texts[2] and all(f"#{admin}" in s for s in texts)
    cur.execute("SELECT to_char((now() - interval '1 minute') AT TIME ZONE 'Asia/Seoul', 'MM-DD HH24:MI')")
    assert cur.fetchone()[0] in texts[0]
    cur.execute("SELECT string_agg(summary || payload::text || ref_key, ' ') FROM alert_log WHERE alert_type = 'ADMIN_LOGIN'")
    blob = cur.fetchone()[0]
    assert "secretadminname" not in blob and "10.9.9.9" not in blob
    again = _claim(cur)                                         # 아직 못 보냄 → 같은 것을 다시 줄 뿐 새로 만들지 않음
    assert again["new"] == 0 and len(again["send"]) == 3
    for a in d["send"]:
        _mark(cur, a["alert_id"])
    assert _claim(cur) | {"failures": 0} == again | {"failures": 0, "send": []}
    _ev(cur, admin, "MFA_OK", ago="10 seconds")                 # 다음 로그인은 따로
    assert _claim(cur)["new"] == 1


def test_admin_login_committed_late_is_still_reported_but_old_ones_are_not(cur):
    admin = new_user(cur, "ADMIN")
    _ev(cur, admin, "MFA_OK", ago="35 minutes")                 # 늦게 커밋된 로그인(세션은 30분이면 죽음)
    _ev(cur, admin, "MFA_OK", ago="41 minutes")
    d = _claim(cur)
    assert d["new"] == 1 and len(d["send"]) == 1


def test_loginwatch_settles_abandoned_attempts(cur):
    from authkit import PROOF, call
    uid = new_user(cur, "ADMIN")
    cur.execute("SELECT login_name FROM app_users WHERE user_id = %s", (uid,))
    name = cur.fetchone()[0]
    for _ in range(5):
        call(cur, "SELECT fn_auth_login_begin(%s, %s, NULL, NULL)", (name, PROOF))
    cur.execute("UPDATE app_auth_attempts SET begun_at = begun_at - interval '61 seconds' WHERE user_id = %s", (uid,))
    d = _claim(cur)
    assert d["failures"] == 5 and [a["kind"] for a in d["send"]] == ["admin_locked"], "같은 실행에서 잠김까지 알린다"


def test_svc_loginwatch_is_minimal(cur):
    cur.execute("SELECT rolsuper, rolbypassrls, rolcanlogin FROM pg_roles WHERE rolname = 'svc_loginwatch'")
    assert cur.fetchone() == (False, False, True)
    for st in ("SELECT count(*) FROM auth_events", "SELECT count(*) FROM alert_log", "SELECT login_name FROM app_users",
               "UPDATE login_alert_state SET active = false", "INSERT INTO alert_log (alert_type, ref_key, summary) "
               "VALUES ('HEALTH', 'x', 'x')", "SELECT fn_deadline_refresh()", "SELECT * FROM app_sessions"):
        cur.execute("SAVEPOINT r")
        cur.execute("SET LOCAL ROLE svc_loginwatch")
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            cur.execute(st)
        cur.execute("ROLLBACK TO SAVEPOINT r")
    for role in ("svc_api", "svc_auth", "svc_alertpoll"):
        cur.execute("SAVEPOINT r")
        cur.execute(f"SET LOCAL ROLE {role}")
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            cur.execute("SELECT fn_login_alert_claim()")
        cur.execute("ROLLBACK TO SAVEPOINT r")
    # mark 는 로그인 이상 알림만 바꾼다
    cur.execute("INSERT INTO alert_log (alert_type, ref_key, summary) VALUES ('HEALTH', 'h:x', 'x') RETURNING alert_id")
    hid = cur.fetchone()[0]
    _mark(cur, hid)
    cur.execute("SELECT channels FROM alert_log WHERE alert_id = %s", (hid,))
    assert cur.fetchone()[0] == []


# ---------------------------------------------------------------------------
# 잡 스크립트 — 가짜 notify(실제 Discord 없음), 커밋하는 연결이라 스크래치 DB 를 직접 정리
# ---------------------------------------------------------------------------
@pytest.fixture
def job(scratch_db, monkeypatch):
    import login_watch
    from conftest import SCRATCH_DB, _connect
    sent, ok = [], {"v": ["fake"]}

    def fake_notify(title, message, subtitle=None, url=None, level=None):
        sent.append((title, message, subtitle))
        return ok["v"]

    def connect():
        c = _connect(SCRATCH_DB)
        with c.cursor() as cur:
            cur.execute("SET ROLE svc_loginwatch")
        c.commit()
        return c

    admin = _connect(SCRATCH_DB)
    admin.autocommit = True

    def clean():
        with admin.cursor() as cur:
            cur.execute("SET auth_events.maintenance = 'on'")
            cur.execute("DELETE FROM auth_events WHERE event_type IN ('LOGIN_FAIL', 'MFA_FAIL', 'LOCKED', 'MFA_OK', 'MFA_ENROLL', 'RECOVERY_USED')")
            cur.execute("DELETE FROM alert_log WHERE alert_type IN ('LOGIN_ANOMALY', 'ADMIN_LOGIN')")
            cur.execute("UPDATE login_alert_state SET active = false, since = NULL")
    clean()
    monkeypatch.setattr(login_watch, "notify", fake_notify)
    monkeypatch.setattr(login_watch, "connect", connect)
    yield login_watch, sent, ok, admin
    clean()
    admin.close()


def test_login_watch_job_sends_once_and_fails_when_undelivered(job, capsys):
    mod, sent, ok, admin = job
    assert mod.main([]) == 0 and sent == []                     # 아무 일 없음 → 보내지 않음
    with admin.cursor() as cur:
        _fail(cur, 22)
    ok["v"] = []                                                # 어느 채널로도 못 보냄 → exit 1, 다음 실행이 다시
    assert mod.main([]) == 1 and len(sent) == 1
    ok["v"] = ["fake"]
    assert mod.main([]) == 0 and len(sent) == 2 and sent[0][1] == sent[1][1]
    assert mod.main([]) == 0 and len(sent) == 2                 # 보낸 뒤에는 같은 상황을 다시 보내지 않음
    assert "로그인 실패 몰림" in sent[0][0] and "22회" in sent[0][1]
    assert mod.main(["--dry-run"]) == 0 and len(sent) == 2
    out = capsys.readouterr().out
    assert "10.9.9.9" not in out


def test_admin_login_job_message_has_only_time_and_user_number(job):
    mod, sent, _, admin = job
    with admin.cursor() as cur:
        uid = new_user(cur, "ADMIN")
        _ev(cur, uid, "MFA_OK")
        _ev(cur, uid, "RECOVERY_USED")
    assert mod.main([]) == 0 and len(sent) == 2
    assert "관리자 로그인" in sent[0][0] and "복구 코드" in sent[1][0]
    assert all(s[2] is None and "10.9.9.9" not in s[1] and f"#{uid}" in s[1] for s in sent)
    assert mod.main([]) == 0 and len(sent) == 2

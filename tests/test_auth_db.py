"""
2-2A 로그인 DB (V048 부서 role 차단, V049 app_users 조회 제한, V050 세션·2단계·잠금·인증 기록, V051 사용자 관리) — 스크래치 DB 에서만.

모든 시험은 su(슈퍼유저) 트랜잭션 안에서 사용자를 만들고, SET LOCAL ROLE svc_auth / svc_api 로 함수를 부른 뒤 rollback 한다.
트랜잭션 안에서는 now() 가 고정이라 시간 경과는 세션·잠금 시각을 superuser 로 과거로 옮겨 흉내 낸다.
"""
import hashlib
import secrets
from contextlib import contextmanager

import psycopg2
import psycopg2.errors
import pytest

PHC = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2g"   # 형식만 맞춘 가짜
PHC2 = "$argon2id$v=19$m=65536,t=3,p=4$b3RoZXJzYWx0c2FsdA$b3RoZXJoYXNob3RoZXJoYXNoaGFzaA"
CIPHER = b"\x01" * 60                                   # 암호문 자리(형식만)
DEPT = "개발팀"
OTHER_DEPT = "인프라팀"


# ---------------------------------------------------------------------------
# 도우미
# ---------------------------------------------------------------------------
@contextmanager
def as_role(cur, role, token=None):
    cur.execute(f"SET LOCAL ROLE {role}")
    cur.execute("SELECT set_config('app.session', %s, true)", (token or "",))
    try:
        yield
    finally:
        cur.execute("RESET ROLE")
        cur.execute("SELECT set_config('app.session', '', true)")


def raises(cur, role, sql, args, exc, token=None):
    """role(+토큰) 으로 sql 을 실행하면 exc 가 나야 한다. 세이브포인트로 트랜잭션을 살려 둔다."""
    cur.execute("SAVEPOINT e")
    cur.execute(f"SET LOCAL ROLE {role}")
    cur.execute("SELECT set_config('app.session', %s, true)", (token or "",))
    with pytest.raises(exc):
        cur.execute(sql, args)
    cur.execute("ROLLBACK TO SAVEPOINT e")


def new_user(cur, role, dept=None, *, login=None, must_change=False, active=True):
    login = login or f"a_{role.lower()}_{secrets.token_hex(4)}"
    cur.execute("INSERT INTO app_users (login_name, display_name, password_hash, role, department, "
                "must_change_password, is_active) VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING user_id",
                (login, "시험 " + role, PHC, role, dept, must_change, active))
    return cur.fetchone()[0]


def login(cur, uid, addr="10.0.0.1"):
    tok = secrets.token_urlsafe(32)
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT fn_auth_login_succeeded(%s, %s, %s, 'pytest')", (uid, tok, addr))
    return tok


def whoami(cur, tok):
    with as_role(cur, "svc_api", tok):
        cur.execute("SELECT user_id, role FROM fn_app_session_user()")
        return cur.fetchone()


def enroll_mfa(cur, tok, step=1000, codes=None):
    """등록 시작 + 첫 코드 확인. (새 토큰, 복구 코드 원문) 을 돌려준다."""
    codes = codes or [secrets.token_hex(5) for _ in range(10)]
    new = secrets.token_urlsafe(32)
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT fn_auth_mfa_begin(%s, %s, NULL)", (tok, CIPHER))
        cur.execute("SELECT fn_auth_mfa_complete(%s, %s, %s, %s, NULL)", (tok, step, new, codes))
        assert cur.fetchone()[0] is not None
    return new, codes


def mfa_complete(cur, tok, step):
    new = secrets.token_urlsafe(32)
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT fn_auth_mfa_complete(%s, %s, %s, NULL, NULL)", (tok, step, new))
        sid = cur.fetchone()[0]
    return new if sid is not None else None


def admin_session(cur):
    """2단계까지 마친 ADMIN 세션 토큰."""
    uid = new_user(cur, "ADMIN")
    tok, _ = enroll_mfa(cur, login(cur, uid))
    return uid, tok


def age_session(cur, tok, created_ago, used_ago):
    cur.execute("UPDATE app_sessions SET created_at = now() - %s::interval, last_used_at = now() - %s::interval, "
                "expires_at = now() - %s::interval + interval '8 hours' WHERE token_hash = %s",
                (created_ago, used_ago, created_ago, hashlib.sha256(tok.encode()).digest()))
    assert cur.rowcount == 1


def failures(cur, uid, n, addr="10.0.0.9"):
    out = None
    with as_role(cur, "svc_auth"):
        for _ in range(n):
            cur.execute("SELECT fn_auth_login_failed(%s, NULL, %s)", (uid, addr))
            out = cur.fetchone()[0]
    return out


def events(cur, uid, types=None):
    cur.execute("SELECT event_type FROM auth_events WHERE user_id = %s ORDER BY event_id", (uid,))
    got = [r[0] for r in cur.fetchall()]
    return [t for t in got if types is None or t in types]


# ---------------------------------------------------------------------------
# V048 부서 role
# ---------------------------------------------------------------------------
def test_v048_dept_roles_cannot_login(su):
    cur = su.cursor()
    cur.execute("SELECT rolname, rolcanlogin FROM pg_roles WHERE rolname IN ('dept_infra', 'dept_dev', 'dept_sales')")
    rows = dict(cur.fetchall())
    assert rows == {"dept_infra": False, "dept_dev": False, "dept_sales": False}


def test_v048_department_setting_no_longer_widens_scope(su):
    cur = su.cursor()
    cur.execute("SET LOCAL ROLE dept_dev")
    cur.execute("SELECT count(*) FROM security_events")
    own_events = cur.fetchone()[0]
    cur.execute("SELECT count(*) FROM assets")
    own_assets = cur.fetchone()[0]
    for dept in (OTHER_DEPT, "영업팀", ""):
        cur.execute("SELECT set_config('app.department', %s, true)", (dept,))
        cur.execute("SELECT count(*) FROM security_events")
        assert cur.fetchone()[0] == own_events, f"app.department={dept!r} 로 이벤트 범위가 바뀜"
        cur.execute("SELECT count(*) FROM assets")
        assert cur.fetchone()[0] == own_assets
        cur.execute("SELECT DISTINCT department::text FROM assets")
        assert {r[0] for r in cur.fetchall()} <= {DEPT}
        cur.execute("SELECT fn_current_dept()")
        assert cur.fetchone()[0] == DEPT


# ---------------------------------------------------------------------------
# V049 app_users 조회 제한
# ---------------------------------------------------------------------------
def test_v049_app_users_hidden_without_session(su):
    cur = su.cursor()
    new_user(cur, "ANALYST")
    with as_role(cur, "svc_api", "not-a-session-token-xxxxxxxxxxxxxxxxxxxxxxxxxxxxx"):
        cur.execute("SELECT count(*) FROM app_users")
        assert cur.fetchone()[0] == 0
    with as_role(cur, "svc_api"):
        cur.execute("SELECT count(*) FROM app_users")
        assert cur.fetchone()[0] == 0


def test_v049_dept_user_sees_only_self_staff_see_all(su):
    cur = su.cursor()
    dept_uid = new_user(cur, "DEPT_USER", DEPT)
    mgr_uid = new_user(cur, "MANAGER")
    cur.execute("SELECT count(*) FROM app_users")
    total = cur.fetchone()[0]
    with as_role(cur, "svc_api", login(cur, dept_uid)):
        cur.execute("SELECT user_id FROM app_users")
        assert [r[0] for r in cur.fetchall()] == [dept_uid]
    with as_role(cur, "svc_api", login(cur, mgr_uid)):
        cur.execute("SELECT count(*) FROM app_users")
        assert cur.fetchone()[0] == total
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT count(*) FROM app_users")
        assert cur.fetchone()[0] == total


# ---------------------------------------------------------------------------
# V050 세션: 미사용 30분 · 최대 8시간 · 갱신
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("created_ago,used_ago,alive", [
    ("1 hour", "29 minutes", True),
    ("1 hour", "31 minutes", False),
    ("7 hours 59 minutes", "1 minute", True),
    ("8 hours 1 minute", "1 minute", False),
])
def test_v050_idle_30min_and_max_8h(su, created_ago, used_ago, alive):
    cur = su.cursor()
    uid = new_user(cur, "MANAGER")
    tok = login(cur, uid)
    age_session(cur, tok, created_ago, used_ago)
    got = whoami(cur, tok)
    assert (got is not None) is alive
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT fn_auth_touch(%s)", (tok,))
        assert cur.fetchone()[0] is alive
        cur.execute("SELECT count(*) FROM fn_auth_session_state(%s)", (tok,))
        assert cur.fetchone()[0] == (1 if alive else 0)


def test_v050_session_longer_than_8h_rejected(su):
    cur = su.cursor()
    uid = new_user(cur, "MANAGER")
    cur.execute("SAVEPOINT e")
    with pytest.raises(psycopg2.errors.CheckViolation):
        cur.execute("INSERT INTO app_sessions (token_hash, user_id, expires_at) VALUES (%s, %s, now() + interval '9 hours')",
                    (hashlib.sha256(b"long").digest(), uid))
    cur.execute("ROLLBACK TO SAVEPOINT e")


def test_v050_touch_writes_at_most_once_a_minute(su):
    cur = su.cursor()
    uid = new_user(cur, "MANAGER")
    tok = login(cur, uid)
    th = hashlib.sha256(tok.encode()).digest()
    age_session(cur, tok, "1 hour", "40 seconds")
    cur.execute("SELECT last_used_at FROM app_sessions WHERE token_hash = %s", (th,))
    before = cur.fetchone()[0]
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT fn_auth_touch(%s)", (tok,))
    cur.execute("SELECT last_used_at = %s FROM app_sessions WHERE token_hash = %s", (before, th))
    assert cur.fetchone()[0], "1분 안에는 갱신하지 않아야 함"
    age_session(cur, tok, "1 hour", "2 minutes")
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT fn_auth_touch(%s)", (tok,))
    cur.execute("SELECT last_used_at = now() FROM app_sessions WHERE token_hash = %s", (th,))
    assert cur.fetchone()[0]


def test_v050_short_token_refused(su):
    cur = su.cursor()
    uid = new_user(cur, "MANAGER")
    raises(cur, "svc_auth", "SELECT fn_auth_login_succeeded(%s, %s, NULL, NULL)", (uid, "short"),
           psycopg2.errors.InvalidParameterValue)


def test_v050_logout_kills_token_immediately(su):
    cur = su.cursor()
    uid = new_user(cur, "MANAGER")
    tok = login(cur, uid)
    assert whoami(cur, tok) == (uid, "MANAGER")
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT fn_auth_logout(%s, NULL)", (tok,))
        assert cur.fetchone()[0] is True
        cur.execute("SELECT fn_auth_touch(%s)", (tok,))
        assert cur.fetchone()[0] is False
        cur.execute("SELECT fn_auth_logout(%s, NULL)", (tok,))       # 두 번째는 아무 일 없음
        assert cur.fetchone()[0] is False
    assert whoami(cur, tok) is None
    assert events(cur, uid) == ["LOGIN_OK", "LOGOUT"]


def test_v050_session_rows_store_only_hash(su):
    cur = su.cursor()
    uid = new_user(cur, "MANAGER")
    tok = login(cur, uid)
    cur.execute("SELECT count(*) FROM app_sessions s WHERE s.user_id = %s AND "
                "(s.token_hash = %s OR position(%s in s::text) > 0)", (uid, tok.encode(), tok))
    assert cur.fetchone()[0] == 0
    cur.execute("SELECT count(*) FROM auth_events e WHERE position(%s in e::text) > 0", (tok,))
    assert cur.fetchone()[0] == 0


# ---------------------------------------------------------------------------
# V050 로그인 실패 · 잠금
# ---------------------------------------------------------------------------
def test_v050_unknown_login_stored_only_as_hmac(su):
    cur = su.cursor()
    typed = "Secret-Password-typed-in-name-box!"
    hmac_value = hashlib.sha256(b"pretend-hmac").digest()
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT count(*) FROM fn_auth_lookup(%s)", (typed,))
        assert cur.fetchone()[0] == 0
        cur.execute("SELECT fn_auth_login_failed(NULL, %s, '10.0.0.7')", (hmac_value,))
        assert cur.fetchone()[0] is None
    cur.execute("SELECT user_id, login_hmac, detail FROM auth_events WHERE login_hmac = %s", (hmac_value,))
    row = cur.fetchone()
    assert row[0] is None and bytes(row[1]) == hmac_value and row[2] == {"unknown_login": True}
    cur.execute("SELECT count(*) FROM auth_events e WHERE position(%s in e::text) > 0", (typed,))
    assert cur.fetchone()[0] == 0


def test_v050_five_failures_lock_15min_and_revoke_sessions(su):
    cur = su.cursor()
    uid = new_user(cur, "MANAGER")
    live = login(cur, uid)
    assert failures(cur, uid, 4) is None
    locked = failures(cur, uid, 1)
    assert locked is not None
    cur.execute("SELECT %s::timestamptz = now() + interval '15 minutes'", (locked,))
    assert cur.fetchone()[0]
    assert whoami(cur, live) is None, "잠기면 기존 세션도 끊겨야 함"
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT locked_until IS NOT NULL FROM fn_auth_lookup((SELECT login_name FROM app_users WHERE user_id = %s))",
                    (uid,))
        assert cur.fetchone()[0]
    raises(cur, "svc_auth", "SELECT fn_auth_login_succeeded(%s, %s, NULL, NULL)", (uid, secrets.token_urlsafe(32)),
           psycopg2.errors.InsufficientPrivilege)
    # 잠긴 동안 더 틀려도 잠금이 늘지 않는다
    assert failures(cur, uid, 3) == locked
    assert events(cur, uid, {"LOGIN_FAIL", "LOCKED"}) == ["LOGIN_FAIL"] * 5 + ["LOCKED"] + ["LOGIN_FAIL"] * 3


def test_v050_lock_expires_after_15min_and_success_resets_count(su):
    cur = su.cursor()
    uid = new_user(cur, "MANAGER")
    failures(cur, uid, 5)
    cur.execute("UPDATE app_login_state SET locked_until = now() - interval '1 second' WHERE user_id = %s", (uid,))
    tok = login(cur, uid)                                   # 저절로 풀림
    assert whoami(cur, tok) == (uid, "MANAGER")
    cur.execute("SELECT failed_count, locked_until FROM app_login_state WHERE user_id = %s", (uid,))
    assert cur.fetchone() == (0, None)
    assert failures(cur, uid, 4) is None                    # 성공 뒤 다시 0부터


def test_v050_failures_outside_15min_window_start_over(su):
    cur = su.cursor()
    uid = new_user(cur, "MANAGER")
    failures(cur, uid, 4)
    cur.execute("UPDATE app_login_state SET window_started_at = now() - interval '16 minutes' WHERE user_id = %s", (uid,))
    assert failures(cur, uid, 4) is None
    cur.execute("SELECT failed_count FROM app_login_state WHERE user_id = %s", (uid,))
    assert cur.fetchone()[0] == 4


def test_v050_address_failures_recorded_not_locked(su):
    cur = su.cursor()
    addr = "10.77.0.1"
    uids = [new_user(cur, "MANAGER") for _ in range(4)]
    for u in uids:
        failures(cur, u, 3, addr=addr)                      # 같은 주소에서 12번
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT fn_auth_addr_failures(%s)", (addr,))
        assert cur.fetchone()[0] == 12
    tok = login(cur, uids[0], addr=addr)                    # 주소 잠금 없음(사용자 결정)
    assert whoami(cur, tok) is not None


def test_v050_inactive_user_cannot_get_session(su):
    cur = su.cursor()
    uid = new_user(cur, "MANAGER", active=False)
    raises(cur, "svc_auth", "SELECT fn_auth_login_succeeded(%s, %s, NULL, NULL)", (uid, secrets.token_urlsafe(32)),
           psycopg2.errors.InsufficientPrivilege)


# ---------------------------------------------------------------------------
# V050 2단계 인증
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("role", ["ADMIN", "ANALYST"])
def test_v050_required_roles_blocked_until_mfa(su, role):
    cur = su.cursor()
    uid = new_user(cur, role)
    tok = login(cur, uid)
    assert whoami(cur, tok) is None
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT mfa_required, mfa_enabled, mfa_verified FROM fn_auth_session_state(%s)", (tok,))
        assert cur.fetchone() == (True, False, False)
    new, _ = enroll_mfa(cur, tok)
    assert whoami(cur, new) == (uid, role)
    assert whoami(cur, tok) is None, "2단계 완료 때 세션을 새로 발급하고 옛 토큰은 끊어야 함(세션 고정 방지)"


def test_v050_optional_mfa_becomes_required_once_enabled(su):
    cur = su.cursor()
    uid = new_user(cur, "MANAGER")
    tok = login(cur, uid)
    assert whoami(cur, tok) == (uid, "MANAGER")             # 안 켰으면 바로 업무 가능
    enroll_mfa(cur, tok)
    tok2 = login(cur, uid)
    assert whoami(cur, tok2) is None, "켠 뒤부터는 필수"
    assert mfa_complete(cur, tok2, 2000) is not None


def test_v050_dept_user_optional_mfa(su):
    cur = su.cursor()
    uid = new_user(cur, "DEPT_USER", DEPT)
    tok = login(cur, uid)
    assert whoami(cur, tok) == (uid, "DEPT_USER")


def test_v050_totp_step_reuse_refused(su):
    cur = su.cursor()
    uid = new_user(cur, "ANALYST")
    enroll_mfa(cur, login(cur, uid), step=5000)
    for reused in (5000, 4999):                              # 같은 코드, 이전 코드
        tok = login(cur, uid)
        assert mfa_complete(cur, tok, reused) is None
        assert whoami(cur, tok) is None
    tok = login(cur, uid)
    new = mfa_complete(cur, tok, 5001)
    assert new and whoami(cur, new) == (uid, "ANALYST")
    tok = login(cur, uid)
    assert mfa_complete(cur, tok, 5001) is None
    assert events(cur, uid, {"MFA_FAIL"}) == ["MFA_FAIL"] * 3


def test_v050_mfa_failures_count_toward_lock(su):
    cur = su.cursor()
    uid = new_user(cur, "ANALYST")
    enroll_mfa(cur, login(cur, uid))
    tok = login(cur, uid)
    locked = None
    with as_role(cur, "svc_auth"):
        for _ in range(5):
            cur.execute("SELECT fn_auth_mfa_failed(%s, NULL)", (tok,))
            locked = cur.fetchone()[0]
    assert locked is not None
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT fn_auth_touch(%s)", (tok,))
        assert cur.fetchone()[0] is False, "잠기면 2단계 대기 세션도 끊김"


def test_v050_recovery_codes_hashed_and_single_use(su):
    cur = su.cursor()
    uid = new_user(cur, "ADMIN")
    _, codes = enroll_mfa(cur, login(cur, uid))
    cur.execute("SELECT count(*) FROM app_user_recovery_codes WHERE user_id = %s", (uid,))
    assert cur.fetchone()[0] == len(codes)
    cur.execute("SELECT count(*) FROM app_user_recovery_codes c WHERE c.user_id = %s AND position(%s in c::text) > 0",
                (uid, codes[0]))
    assert cur.fetchone()[0] == 0, "원문이 저장되면 안 됨"

    def use(code):
        tok = login(cur, uid)
        new = secrets.token_urlsafe(32)
        with as_role(cur, "svc_auth"):
            cur.execute("SELECT fn_auth_recovery_complete(%s, %s, %s, NULL)", (tok, code, new))
            ok = cur.fetchone()[0] is not None
        return ok, tok, new

    ok, old, new = use(codes[0])
    assert ok and whoami(cur, new) == (uid, "ADMIN") and whoami(cur, old) is None
    ok, _, _ = use(codes[0])
    assert not ok, "같은 복구 코드는 한 번만"
    ok, _, _ = use("wrong-code")
    assert not ok
    assert events(cur, uid, {"RECOVERY_USED", "MFA_FAIL"}) == ["RECOVERY_USED", "MFA_FAIL", "MFA_FAIL"]


def test_v050_enroll_requires_recovery_codes_and_cannot_overwrite(su):
    cur = su.cursor()
    uid = new_user(cur, "ANALYST")
    tok = login(cur, uid)
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT fn_auth_mfa_begin(%s, %s, NULL)", (tok, CIPHER))
    raises(cur, "svc_auth", "SELECT fn_auth_mfa_complete(%s, 1, %s, %s, NULL)", (tok, secrets.token_urlsafe(32), ["a"] * 3),
           psycopg2.errors.InvalidParameterValue)
    new, _ = enroll_mfa(cur, tok)
    raises(cur, "svc_auth", "SELECT fn_auth_mfa_begin(%s, %s, NULL)", (new, CIPHER), psycopg2.errors.UniqueViolation)


def test_v050_pending_mfa_session_cannot_change_password(su):
    cur = su.cursor()
    uid = new_user(cur, "ANALYST")
    tok = login(cur, uid)
    raises(cur, "svc_auth", "SELECT fn_auth_change_password(%s, %s, %s, NULL)", (tok, PHC2, secrets.token_urlsafe(32)),
           psycopg2.errors.InsufficientPrivilege)


# ---------------------------------------------------------------------------
# V050 비밀번호 변경 · 내 세션
# ---------------------------------------------------------------------------
def test_v050_must_change_password_blocks_business_until_changed(su):
    cur = su.cursor()
    uid = new_user(cur, "MANAGER", must_change=True)
    tok = login(cur, uid)
    other = login(cur, uid)
    assert whoami(cur, tok) is None
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT must_change_password FROM fn_auth_session_state(%s)", (tok,))
        assert cur.fetchone()[0] is True
    new = secrets.token_urlsafe(32)
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT fn_auth_change_password(%s, %s, %s, NULL)", (tok, PHC2, new))
    assert whoami(cur, new) == (uid, "MANAGER")
    assert whoami(cur, tok) is None and whoami(cur, other) is None, "비밀번호를 바꾸면 다른 세션은 전부 끊김"
    cur.execute("SELECT password_hash = %s, must_change_password FROM app_users WHERE user_id = %s", (PHC2, uid))
    assert cur.fetchone() == (True, False)


def test_v050_my_sessions_only_own_and_revoke(su):
    cur = su.cursor()
    me = new_user(cur, "MANAGER")
    other = new_user(cur, "MANAGER")
    t1, t2 = login(cur, me), login(cur, me)
    o1 = login(cur, other)
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT session_id, is_current FROM fn_auth_my_sessions(%s)", (t1,))
        rows = cur.fetchall()
        assert len(rows) == 2 and sum(1 for _, c in rows if c) == 1
        cur.execute("SELECT session_id FROM fn_auth_session_state(%s)", (o1,))
        other_sid = cur.fetchone()[0]
        cur.execute("SELECT fn_auth_revoke_my_session(%s, %s, NULL)", (t1, other_sid))
        assert cur.fetchone()[0] is False, "남의 세션은 끊을 수 없음"
        cur.execute("SELECT session_id FROM fn_auth_session_state(%s)", (t2,))
        sid2 = cur.fetchone()[0]
        cur.execute("SELECT fn_auth_revoke_my_session(%s, %s, NULL)", (t1, sid2))
        assert cur.fetchone()[0] is True
    assert whoami(cur, t2) is None and whoami(cur, o1) is not None and whoami(cur, t1) is not None


# ---------------------------------------------------------------------------
# V050 권한 · 인증 기록
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("stmt", [
    "SELECT count(*) FROM app_sessions",
    "SELECT count(*) FROM app_user_mfa",
    "SELECT count(*) FROM app_user_recovery_codes",
    "SELECT count(*) FROM app_login_state",
    "SELECT count(*) FROM auth_events",
    "INSERT INTO auth_events (event_type) VALUES ('LOGIN_OK')",
    "UPDATE app_login_state SET locked_until = NULL",
])
@pytest.mark.parametrize("role", ["svc_auth", "svc_api", "security_admin", "security_analyst"])
def test_v050_auth_tables_only_through_functions(su, role, stmt):
    raises(su.cursor(), role, stmt, None, psycopg2.errors.InsufficientPrivilege)


@pytest.mark.parametrize("fn", [
    "fn_auth_login_succeeded(1, 'x', NULL, NULL)", "fn_auth_lookup('x')", "fn_auth_mfa_state('x')",
    "fn_auth_touch('x')", "fn_purge_auth_events()", "fn_auth_issue_session(1, 'x', now(), NULL, NULL, NULL)",
    "fn_auth_register_failure(1, 'LOGIN_FAIL', NULL, NULL)",
])
def test_v050_svc_api_cannot_call_login_functions(su, fn):
    raises(su.cursor(), "svc_api", f"SELECT {fn}", None, psycopg2.errors.InsufficientPrivilege)


@pytest.mark.parametrize("fn", ["fn_auth_issue_session(1, 'x', now(), NULL, NULL, NULL)",
                                "fn_auth_register_failure(1, 'LOGIN_FAIL', NULL, NULL)", "fn_purge_auth_events()"])
def test_v050_svc_auth_cannot_call_internal_helpers(su, fn):
    raises(su.cursor(), "svc_auth", f"SELECT {fn}", None, psycopg2.errors.InsufficientPrivilege)


@pytest.mark.parametrize("stmt", ["UPDATE auth_events SET detail = NULL", "DELETE FROM auth_events", "TRUNCATE auth_events"])
def test_v050_auth_events_append_only_even_for_owner(su, stmt):
    cur = su.cursor()
    login(cur, new_user(cur, "MANAGER"))
    cur.execute("SAVEPOINT e")
    with pytest.raises(psycopg2.errors.InsufficientPrivilege):
        cur.execute(stmt)
    cur.execute("ROLLBACK TO SAVEPOINT e")


def test_v050_purge_keeps_one_year(su):
    cur = su.cursor()
    uid = new_user(cur, "MANAGER")
    cur.execute("INSERT INTO auth_events (occurred_at, event_type, user_id) VALUES "
                "(now() - interval '366 days', 'LOGIN_OK', %s), (now() - interval '364 days', 'LOGIN_OK', %s)", (uid, uid))
    tok = login(cur, uid)
    cur.execute("UPDATE app_sessions SET revoked_at = now() - interval '31 days', created_at = now() - interval '31 days 1 hour', "
                "last_used_at = now() - interval '31 days 1 hour', expires_at = now() - interval '31 days' "
                "WHERE token_hash = %s", (hashlib.sha256(tok.encode()).digest(),))
    with as_role(cur, "svc_maintenance"):
        cur.execute("SELECT fn_purge_auth_events()")
        assert cur.fetchone()[0] >= 2
    cur.execute("SELECT count(*) FROM auth_events WHERE user_id = %s AND occurred_at < now() - interval '365 days'", (uid,))
    assert cur.fetchone()[0] == 0
    cur.execute("SELECT count(*) FROM auth_events WHERE user_id = %s AND occurred_at < now() - interval '300 days'", (uid,))
    assert cur.fetchone()[0] == 1
    cur.execute("SELECT count(*) FROM app_sessions WHERE user_id = %s", (uid,))
    assert cur.fetchone()[0] == 0
    # 정리 뒤에도 보호는 그대로
    cur.execute("SAVEPOINT e")
    with pytest.raises(psycopg2.errors.InsufficientPrivilege):
        cur.execute("DELETE FROM auth_events")
    cur.execute("ROLLBACK TO SAVEPOINT e")


# ---------------------------------------------------------------------------
# V051 사용자 관리
# ---------------------------------------------------------------------------
ADMIN_CALLS = [
    ("SELECT fn_admin_create_user('x_new_user', 'x', %s, 'MANAGER', NULL, NULL)", (PHC,)),
    ("SELECT fn_admin_update_user(1, 'x', NULL, NULL)", None),
    ("SELECT fn_admin_set_active(1, false)", None),
    ("SELECT fn_admin_reset_password(1, %s)", (PHC,)),
    ("SELECT fn_admin_reset_mfa(1)", None),
    ("SELECT fn_admin_unlock(1)", None),
    ("SELECT * FROM fn_admin_user_status()", None),
]


@pytest.mark.parametrize("sql,args", ADMIN_CALLS)
@pytest.mark.parametrize("who", ["none", "MANAGER", "ANALYST", "DEPT_USER", "ADMIN_NO_MFA", "ADMIN_IDLE"])
def test_v051_admin_functions_require_valid_admin_session(su, who, sql, args):
    cur = su.cursor()
    tok = None
    if who == "none":
        tok = None
    elif who == "ADMIN_NO_MFA":
        tok = login(cur, new_user(cur, "ADMIN"))
    elif who == "ADMIN_IDLE":
        _, tok = admin_session(cur)
        age_session(cur, tok, "2 hours", "31 minutes")
    elif who == "ANALYST":
        tok, _ = enroll_mfa(cur, login(cur, new_user(cur, "ANALYST")))
    else:
        tok = login(cur, new_user(cur, who, DEPT if who == "DEPT_USER" else None))
    raises(cur, "svc_api", sql, args, psycopg2.errors.InsufficientPrivilege, token=tok)


@pytest.mark.parametrize("role", ["svc_auth", "security_admin", "dept_dev"])
def test_v051_admin_functions_only_for_svc_api(su, role):
    cur = su.cursor()
    cur.execute("SELECT has_function_privilege(%s, 'fn_admin_create_user(text, text, text, text, text, integer)', 'EXECUTE')",
                (role,))
    assert cur.fetchone()[0] is False


def test_v051_create_user_audited_with_actor(su):
    cur = su.cursor()
    admin, tok = admin_session(cur)
    login_name = f"new_{secrets.token_hex(4)}"
    with as_role(cur, "svc_api", tok):
        cur.execute("SELECT fn_admin_create_user(%s, '새 사용자', %s, 'DEPT_USER', %s, NULL)", (login_name, PHC, DEPT))
        uid = cur.fetchone()[0]
    cur.execute("SELECT role, department::text, must_change_password FROM app_users WHERE user_id = %s", (uid,))
    assert cur.fetchone() == ("DEPT_USER", DEPT, True)
    cur.execute("SELECT actor_user_id FROM auth_events WHERE user_id = %s AND event_type = 'USER_CREATE'", (uid,))
    assert cur.fetchone()[0] == admin
    cur.execute("SELECT app_user_id, position(%s in new_data::text) FROM audit_log "
                "WHERE table_name = 'app_users' AND row_pk = %s AND operation = 'INSERT'", (PHC, str(uid)))
    app_user_id, pos = cur.fetchone()
    assert app_user_id == admin and pos == 0, "감사 로그에 관리자 번호, 비밀번호 해시는 없음"
    # 부서 없는 DEPT_USER 는 만들 수 없다
    raises(cur, "svc_api", "SELECT fn_admin_create_user('nodept_user', 'x', %s, 'DEPT_USER', NULL, NULL)", (PHC,),
           psycopg2.errors.CheckViolation, token=tok)


def test_v051_role_or_department_change_revokes_sessions(su):
    cur = su.cursor()
    _, tok = admin_session(cur)
    uid = new_user(cur, "DEPT_USER", DEPT)
    u1 = login(cur, uid)
    with as_role(cur, "svc_api", tok):
        cur.execute("SELECT fn_admin_update_user(%s, '이름만 바꿈', NULL, NULL)", (uid,))
    assert whoami(cur, u1) == (uid, "DEPT_USER"), "이름만 바꾸면 세션 유지"
    with as_role(cur, "svc_api", tok):
        cur.execute("SELECT fn_admin_update_user(%s, NULL, NULL, %s)", (uid, OTHER_DEPT))
    assert whoami(cur, u1) is None, "부서가 바뀌면 세션 폐기"
    u2 = login(cur, uid)
    with as_role(cur, "svc_api", tok):
        cur.execute("SELECT fn_admin_update_user(%s, NULL, 'MANAGER', NULL, true)", (uid,))
    assert whoami(cur, u2) is None, "역할이 바뀌면 세션 폐기"
    cur.execute("SELECT role, department FROM app_users WHERE user_id = %s", (uid,))
    assert cur.fetchone() == ("MANAGER", None)


def test_v051_last_admin_cannot_be_demoted_or_deactivated(su):
    cur = su.cursor()
    cur.execute("UPDATE app_users SET is_active = false WHERE role = 'ADMIN'")      # 이 트랜잭션 안에서만
    admin, tok = admin_session(cur)
    raises(cur, "svc_api", "SELECT fn_admin_update_user(%s, NULL, 'ANALYST', NULL)", (admin,),
           psycopg2.errors.CheckViolation, token=tok)
    raises(cur, "svc_api", "SELECT fn_admin_set_active(%s, false)", (admin,), psycopg2.errors.CheckViolation, token=tok)
    second, _ = admin_session(cur)
    with as_role(cur, "svc_api", tok):
        cur.execute("SELECT fn_admin_set_active(%s, false)", (second,))      # 다른 관리자가 남으면 됨
    raises(cur, "svc_api", "SELECT fn_admin_set_active(%s, false)", (admin,), psycopg2.errors.CheckViolation, token=tok)
    with as_role(cur, "svc_api", tok):
        cur.execute("SELECT fn_admin_set_active(%s, true)", (second,))
        cur.execute("SELECT fn_admin_update_user(%s, NULL, 'ANALYST', NULL)", (admin,))   # 이제 강등 가능
    assert whoami(cur, tok) is None, "스스로 강등하면 자기 세션도 폐기"


def test_v051_deactivate_reset_password_reset_mfa_unlock(su):
    cur = su.cursor()
    _, tok = admin_session(cur)
    uid = new_user(cur, "ANALYST")
    utok, _ = enroll_mfa(cur, login(cur, uid))
    failures(cur, uid, 5)
    cur.execute("SELECT locked_until IS NOT NULL FROM app_login_state WHERE user_id = %s", (uid,))
    assert cur.fetchone()[0]
    with as_role(cur, "svc_api", tok):
        cur.execute("SELECT locked_until IS NOT NULL, mfa_enabled, recovery_codes_left FROM fn_admin_user_status() "
                    "WHERE user_id = %s", (uid,))
        assert cur.fetchone() == (True, True, 10)
        cur.execute("SELECT fn_admin_unlock(%s)", (uid,))
    utok = login(cur, uid)                                    # 풀렸으니 로그인 가능
    with as_role(cur, "svc_api", tok):
        cur.execute("SELECT fn_admin_reset_mfa(%s)", (uid,))
    cur.execute("SELECT (SELECT count(*) FROM app_user_mfa WHERE user_id = %s), "
                "(SELECT count(*) FROM app_user_recovery_codes WHERE user_id = %s)", (uid, uid))
    assert cur.fetchone() == (0, 0)
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT fn_auth_touch(%s)", (utok,))
        assert cur.fetchone()[0] is False, "2단계 초기화 → 세션 폐기"
    utok = login(cur, uid)
    with as_role(cur, "svc_api", tok):
        cur.execute("SELECT fn_admin_reset_password(%s, %s)", (uid, PHC2))
    cur.execute("SELECT must_change_password, password_hash = %s FROM app_users WHERE user_id = %s", (PHC2, uid))
    assert cur.fetchone() == (True, True)
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT fn_auth_touch(%s)", (utok,))
        assert cur.fetchone()[0] is False
    utok = login(cur, uid)
    with as_role(cur, "svc_api", tok):
        cur.execute("SELECT fn_admin_set_active(%s, false)", (uid,))
    with as_role(cur, "svc_auth"):
        cur.execute("SELECT fn_auth_touch(%s)", (utok,))
        assert cur.fetchone()[0] is False
    raises(cur, "svc_auth", "SELECT fn_auth_login_succeeded(%s, %s, NULL, NULL)", (uid, secrets.token_urlsafe(32)),
           psycopg2.errors.InsufficientPrivilege)
    assert events(cur, uid, {"UNLOCK", "MFA_RESET", "PASSWORD_RESET", "USER_DEACTIVATE"}) == \
        ["UNLOCK", "MFA_RESET", "PASSWORD_RESET", "USER_DEACTIVATE"]

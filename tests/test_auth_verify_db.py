"""
3-3A(V065) — svc_auth 비밀번호**만** 가진 사람이 할 수 없는 것. 실제로 커밋하는 연결에서, svc_auth 로 직접 함수를 부른다.

지시서의 목표 다섯 가지를 '막혀야 한다' 형태로 확인한다:
  1) 비밀번호를 모르면 어떤 계정으로도 세션을 못 만든다   2) 비밀번호를 알아도 2단계가 켜진 계정은 완료 못 한다
  3) 확인값·해시를 읽을 수 없다   4) 남의 비밀번호 변경·재확인을 통과할 수 없다   5) 마구 시도하면 잠기고 기록에 남는다
트랜잭션을 마음대로 되돌리거나 오래 열어 두어도 같아야 한다.
"""
import hashlib
import secrets
import threading
import time
import uuid

import psycopg2
import pytest

from authkit import CIPHER, PHC, PHC2, PROOF, PROOF2, SECRET, SECRET_SHA, WRONG, totp
from conftest import _connect

E = psycopg2.errors


@pytest.fixture(scope="module")
def db(lock_scratch_db):
    return lock_scratch_db


@pytest.fixture
def root(db):
    c = _connect(db)
    c.autocommit = True
    with c.cursor() as cur:
        yield cur
    c.close()


class Auth:
    """svc_auth 연결. 문장 하나 = 트랜잭션 하나(autocommit). tx 가 필요하면 conn.autocommit 을 끈다."""

    def __init__(self, db):
        self.conn = _connect(db)
        self.conn.autocommit = True
        self.cur = self.conn.cursor()
        self.cur.execute("SET ROLE svc_auth")

    def one(self, sql, *args):
        self.cur.execute("SELECT " + sql, args)
        return self.cur.fetchone()[0]

    def begin(self, login, proof=PROOF):
        return self.one("fn_auth_login_begin(%s, %s, NULL, '10.1.1.1')", login, proof)

    def finish(self, attempt):
        tok = secrets.token_urlsafe(32)
        return tok if self.one("fn_auth_login_finish(%s, %s, 'pytest')", attempt, tok) is not None else None

    def login(self, login, proof=PROOF):
        return self.finish(self.begin(login, proof))

    def mfa(self, tok, code=None, secret=SECRET):
        new = secrets.token_urlsafe(32)
        a = self.one("fn_auth_mfa_code_begin(%s, %s, %s, NULL)", tok, secret, totp() if code is None else code)
        return new if self.one("fn_auth_mfa_complete(%s, %s, %s, NULL)", tok, a, new) is not None else None


@pytest.fixture
def auth(db):
    a = Auth(db)
    yield a
    a.conn.close()


def mk(root, role="MANAGER", *, mfa=False, ready=True):
    login = f"v_{secrets.token_hex(5)}"
    root.execute("INSERT INTO app_users (login_name, display_name, password_hash, role) VALUES (%s, '시험', %s, %s) RETURNING user_id",
                 (login, PHC, role))
    uid = root.fetchone()[0]
    if mfa:
        root.execute("INSERT INTO app_user_mfa (user_id, secret_ciphertext, secret_sha256, enabled_at) VALUES (%s, %s, %s, now())",
                     (uid, CIPHER, SECRET_SHA if ready else None))
        root.execute("INSERT INTO app_user_recovery_codes (user_id, code_hash) SELECT %s, sha256(convert_to(c, 'UTF8')) FROM unnest(%s) c",
                     (uid, [code(login, i) for i in range(10)]))
    return uid, login


def code(login, i):
    """이 사용자의 i번째 복구 코드(시험용)."""
    return f"{login}-{i}"


def n_sessions(root, uid):
    root.execute("SELECT count(*) FROM app_sessions WHERE user_id = %s", (uid,))
    return root.fetchone()[0]


def is_locked(root, uid):
    root.execute("SELECT count(*) FROM app_login_state WHERE user_id = %s AND locked_until > clock_timestamp() + interval '14 minutes'", (uid,))
    return root.fetchone()[0] == 1


def n_events(root, uid, kind):
    root.execute("SELECT count(*) FROM auth_events WHERE user_id = %s AND event_type = %s", (uid, kind))
    return root.fetchone()[0]


def age_attempts(root, uid):
    root.execute("UPDATE app_auth_attempts SET begun_at = begun_at - interval '61 seconds' WHERE user_id = %s", (uid,))


def early_in_step():
    """30초 경계에서 흔들리지 않게: 이 시간 단계가 5초 넘게 남았을 때 돌아온다."""
    left = 30 - time.time() % 30
    if left < 5:
        time.sleep(left + 0.2)


# ---------------------------------------------------------------------------
# 목표 1 — 비밀번호를 모르면 세션을 만들 수 없다
# ---------------------------------------------------------------------------
def test_svc_auth_can_call_only_these_functions(root):
    """svc_auth 가 부를 수 있는 자체 함수 전부. 늘어나면 '말만 믿는 함수'가 아닌지 보고 고친다."""
    root.execute("""SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE n.nspname = 'public' AND p.prosecdef AND p.prorettype <> 'trigger'::regtype
                      AND has_function_privilege('svc_auth', p.oid, 'EXECUTE')
                      AND NOT has_function_privilege('svc_dashboard', p.oid, 'EXECUTE')""")
    assert {r[0] for r in root.fetchall()} == {
        "fn_auth_password_params", "fn_auth_login_begin", "fn_auth_login_finish", "fn_auth_password_begin", "fn_auth_reauth_finish",
        "fn_auth_change_password", "fn_auth_session_locked", "fn_auth_mfa_state", "fn_auth_mfa_begin", "fn_auth_mfa_code_begin",
        "fn_auth_mfa_complete", "fn_auth_recovery_begin", "fn_auth_recovery_complete",
        "fn_auth_touch", "fn_auth_session_state", "fn_auth_logout", "fn_auth_my_sessions", "fn_auth_revoke_my_session",
        "fn_auth_addr_failures"}


def test_no_session_without_the_password(root, auth):
    uid, login = mk(root)
    stored = PHC.rsplit("$", 1)[1].encode()
    for bad in (WRONG, b"", None, hashlib.sha256(PROOF).digest(), PROOF + b"x"):      # 저장값(sha256)을 그대로 보내도 안 됨
        assert auth.login(login, bad) is None
        root.execute("UPDATE app_login_state SET failed_count = 0 WHERE user_id = %s", (uid,))
    assert auth.login(login, stored) is None
    with pytest.raises(E.InsufficientPrivilege):
        auth.finish(str(uuid.uuid4()))                                                 # 없는 시도 번호
    assert n_sessions(root, uid) == 0
    assert auth.login(login) is not None


def test_result_only_after_the_attempt_is_committed(root, auth):
    """같은 트랜잭션·세이브포인트 안에서 결과를 볼 수 있으면, 보고 되돌려서 기록 없이 계속 맞혀 볼 수 있다."""
    uid, login = mk(root)
    auth.conn.autocommit = False
    for sp in (False, True):
        a = auth.begin(login)
        if sp:
            auth.cur.execute("SAVEPOINT x")
        with pytest.raises(E.InvalidTransactionState):
            auth.finish(a)
        auth.conn.rollback()
        auth.cur.execute("SET ROLE svc_auth")
        auth.conn.commit()
    assert n_sessions(root, uid) == 0


def test_rolling_back_results_does_not_give_free_guesses(root, auth):
    uid, login = mk(root)
    for _ in range(5):
        a = auth.begin(login, WRONG)
        auth.conn.autocommit = False
        assert auth.finish(a) is None
        auth.conn.rollback()                                    # 실패 기록까지 되돌린다
        auth.conn.autocommit = True
        auth.cur.execute("SET ROLE svc_auth")
    root.execute("SELECT count(*) FROM app_auth_attempts WHERE user_id = %s", (uid,))
    assert root.fetchone()[0] == 5, "되돌려도 시도는 남아 한도에 들어간다"
    assert auth.login(login) is None, "6번째는 맞는 비밀번호라도 거부"
    age_attempts(root, uid)
    root.execute("SELECT fn_auth_settle_attempts()")
    assert is_locked(root, uid) and n_events(root, uid, "LOGIN_FAIL") == 6 and n_events(root, uid, "LOCKED") == 1


def test_frozen_snapshot_and_old_transaction_do_not_bypass_lock(root, auth, db):
    uid, login = mk(root)
    # REPEATABLE READ·SERIALIZABLE 은 옛 모습을 보고 시도 수를 덜 셀 수 있으므로 받지 않는다
    a = auth.begin(login)
    auth.conn.autocommit = False
    for level in ("REPEATABLE READ", "SERIALIZABLE"):
        for call in (lambda: auth.begin(login), lambda: auth.finish(a)):
            auth.cur.execute(f"SET TRANSACTION ISOLATION LEVEL {level}")
            auth.cur.execute("SET LOCAL ROLE svc_auth")
            with pytest.raises(E.InvalidTransactionState):
                call()
            auth.conn.rollback()
    # 오래 열어 둔 트랜잭션(now() 가 멈춤): 그 안에서 5번째 실패를 내도 잠금은 실제 시각부터 15분
    other = Auth(db)
    other.conn.autocommit = False
    other.cur.execute("SET LOCAL ROLE svc_auth")
    other.one("now()")
    time.sleep(1.2)
    auth.conn.autocommit = True
    auth.cur.execute("SET ROLE svc_auth")
    for _ in range(4):
        assert auth.login(login, WRONG) is None
    b = auth.begin(login, WRONG)
    assert other.finish(b) is None
    other.conn.commit()
    root.execute("SELECT locked_until - occurred_at FROM app_login_state l JOIN auth_events e USING (user_id) "
                 "WHERE user_id = %s AND event_type = 'LOCKED'", (uid,))
    assert abs(root.fetchone()[0].total_seconds() - 900) < 1
    assert is_locked(root, uid) and auth.login(login) is None
    other.conn.close()


def test_parallel_attempts_share_one_limit(root, db):
    """동시에 20번 시작해도 결과를 볼 수 있는 것은 5번까지(각자 다른 연결)."""
    uid, login = mk(root)
    conns = [Auth(db) for _ in range(10)]
    ids, lock, barrier = [], threading.Lock(), threading.Barrier(10)

    def work(a):
        barrier.wait()
        for _ in range(2):
            x = a.begin(login, WRONG)
            with lock:
                ids.append(x)
    ts = [threading.Thread(target=work, args=(a,)) for a in conns]
    [t.start() for t in ts]
    [t.join() for t in ts]
    root.execute("SELECT count(*) FILTER (WHERE NOT refused), count(*) FROM app_auth_attempts WHERE user_id = %s", (uid,))
    assert root.fetchone() == (5, 20)
    assert conns[0].login(login) is None
    for a in conns:
        a.conn.close()


def test_attempt_is_single_use_expires_and_is_bound_to_credential(root, auth, db):
    uid, login = mk(root)
    a = auth.begin(login)
    assert auth.finish(a) is not None
    with pytest.raises(E.InsufficientPrivilege):
        auth.finish(a)
    # 동시에 두 번 → 하나만
    a, other, got = auth.begin(login), Auth(db), []

    def fin(c):
        try:
            got.append(c.finish(a))
        except E.InsufficientPrivilege:
            got.append(None)
    ts = [threading.Thread(target=fin, args=(c,)) for c in (auth, other)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sum(x is not None for x in got) == 1
    other.conn.close()
    # 60초가 지난 시도, 그 사이 비밀번호가 바뀐 시도, 그 사이 비활성이 된 시도
    a = auth.begin(login)
    age_attempts(root, uid)
    assert auth.finish(a) is None
    a = auth.begin(login)
    root.execute("UPDATE app_users SET password_hash = %s WHERE user_id = %s", (PHC2, uid))
    assert auth.finish(a) is None
    a = auth.begin(login, PROOF2)
    root.execute("UPDATE app_users SET is_active = false WHERE user_id = %s", (uid,))
    assert auth.finish(a) is None


# ---------------------------------------------------------------------------
# 목표 2 — 비밀번호를 알아도 2단계가 켜진 계정은 완료 못 한다
# ---------------------------------------------------------------------------
def test_mfa_needs_the_real_secret_and_code(root, auth):
    early_in_step()
    uid, login = mk(root, "ANALYST", mfa=True)
    tok = auth.login(login)
    mine = b"attacker-secret-1234"
    for secret, c in ((mine, totp(mine)), (SECRET, "x" + totp()[1:]), (None, totp()), (SECRET_SHA, totp(SECRET_SHA))):
        assert auth.mfa(tok, c, secret) is None
    assert n_events(root, uid, "MFA_FAIL") == 4
    with pytest.raises(E.UniqueViolation):                      # 내 비밀키로 다시 등록하기
        auth.one("fn_auth_mfa_begin(%s, %s, %s, NULL)", tok, CIPHER, hashlib.sha256(mine).digest())
    new = auth.mfa(tok)
    assert new is not None
    root.execute("SELECT count(*) FROM app_sessions WHERE user_id = %s AND mfa_verified_at IS NOT NULL", (uid,))
    assert root.fetchone()[0] == 1


def test_known_password_cannot_reset_the_mfa_failure_count(root, auth):
    """2단계 대기 세션에서 맞는 비밀번호로 재확인해 실패 횟수를 지우는 길이 없어야 한다."""
    uid, login = mk(root, "ANALYST", mfa=True)
    tok = auth.login(login)
    for i in range(5):
        assert auth.mfa(tok, f"x{i}0000") is None
        if i < 4:
            with pytest.raises(E.InsufficientPrivilege):
                auth.one("fn_auth_password_begin(%s, %s, NULL)", tok, PROOF)
            tok = auth.login(login)                             # 다시 로그인해도 횟수는 그대로
    assert is_locked(root, uid)


def test_account_without_verifier_cannot_pass_mfa_but_recovery_works(root, auth):
    """V065 를 적용하고 확인값을 아직 채우지 않은 계정: 통과가 아니라 거부가 기본."""
    early_in_step()
    uid, login = mk(root, "ADMIN", mfa=True, ready=False)
    tok = auth.login(login)
    assert auth.one("(SELECT ready FROM fn_auth_mfa_state(%s))", tok) is False
    assert auth.mfa(tok) is None and auth.mfa(tok, secret=None) is None
    new = secrets.token_urlsafe(32)
    a = auth.one("fn_auth_recovery_begin(%s, %s, NULL)", tok, code(login, 0))
    assert auth.one("fn_auth_recovery_complete(%s, %s, %s)", tok, a, new) is not None


def test_same_code_in_two_sessions_passes_once(root, auth, db):
    early_in_step()
    uid, login = mk(root, "ANALYST", mfa=True)
    t1, t2, other, got = auth.login(login), auth.login(login), Auth(db), []
    a1, a2 = (auth.one("fn_auth_mfa_code_begin(%s, %s, %s, NULL)", t, SECRET, totp()) for t in (t1, t2))
    ts = [threading.Thread(target=lambda c=c, t=t, a=a: got.append(
        c.one("fn_auth_mfa_complete(%s, %s, %s, NULL)", t, a, secrets.token_urlsafe(32)))) for c, t, a in ((auth, t1, a1), (other, t2, a2))]
    [t.start() for t in ts]
    [t.join() for t in ts]
    other.conn.close()
    assert sorted(x is not None for x in got) == [False, True]


def test_recovery_code_is_single_use_across_sessions(root, auth):
    uid, login = mk(root, "ANALYST", mfa=True)
    toks = [auth.login(login), auth.login(login)]
    ids = [auth.one("fn_auth_recovery_begin(%s, %s, NULL)", t, code(login, 3)) for t in toks]
    got = [auth.one("fn_auth_recovery_complete(%s, %s, %s)", t, a, secrets.token_urlsafe(32)) for t, a in zip(toks, ids)]
    assert got[0] is not None and got[1] is None
    # 남의 복구 코드는 쓸 수 없다
    _, login2 = mk(root, "ANALYST", mfa=True)
    t = auth.login(login2)
    a = auth.one("fn_auth_recovery_begin(%s, %s, NULL)", t, code(login, 4))
    assert auth.one("fn_auth_recovery_complete(%s, %s, %s)", t, a, secrets.token_urlsafe(32)) is None


def test_totp_matches_rfc6238_and_window_is_one_step(root):
    want = {59: "94287082", 1111111109: "07081804", 1111111111: "14050471", 1234567890: "89005924",
            2000000000: "69279037", 20000000000: "65353130"}
    for t, want8 in want.items():
        root.execute("SELECT fn_auth_totp_at(%s, %s, 8), fn_auth_totp_at(%s, %s)", (SECRET, t // 30, SECRET, t // 30))
        assert root.fetchone() == (want8, want8[2:])
    early_in_step()
    now = int(time.time() // 30)
    for d in range(-3, 4):
        root.execute("SELECT fn_auth_totp_step(%s, %s)", (SECRET, totp(step=now + d)))
        assert root.fetchone()[0] == (now + d if abs(d) <= 1 else -1), d


# ---------------------------------------------------------------------------
# 목표 3 — 확인값·해시를 읽을 수 없다
# ---------------------------------------------------------------------------
def test_no_service_role_can_read_verifiers(root):
    """확인값이 든 열을 읽을 수 있는 role 전부 — 백업 role(전체 읽기)만."""
    root.execute("""SELECT DISTINCT r.rolname FROM pg_roles r, (VALUES ('app_users', 'password_hash'), ('app_user_mfa', 'secret_sha256'),
                        ('app_user_recovery_codes', 'code_hash'), ('app_auth_attempts', 'matched'), ('app_auth_secret', 'fake_salt_key')) c(t, col)
                    WHERE NOT r.rolsuper AND r.rolname !~ '^pg_' AND has_column_privilege(r.oid, c.t, c.col, 'SELECT')""")
    assert {r[0] for r in root.fetchall()} <= {"svc_backup"}
    root.execute("SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace, unnest(ARRAY['svc_auth', 'svc_api']) r "
                 "WHERE n.nspname = 'secdb_crypto' AND has_function_privilege(r, p.oid, 'EXECUTE')")
    assert root.fetchone()[0] == 0


def test_password_params_hide_whether_the_account_exists(root, auth):
    uid, login = mk(root)

    def params(name):
        auth.cur.execute("SELECT * FROM fn_auth_password_params(%s)", (name,))
        rows = auth.cur.fetchall()
        assert len(rows) == 1
        return bytes(rows[0][0]), rows[0][1:]
    real, ghost = params(login), params("ghost_user_x")
    assert real[0] == b"saltsaltsaltsalt" and real == params(login.upper())
    assert len(ghost[0]) == 16 and ghost == params("Ghost_User_X"), "없는 아이디도 늘 같은 소금값"
    assert ghost[1] == real[1] == (65536, 3, 4, 32) and params("ghost_user_y")[0] != ghost[0]
    # 시작 단계도 있는 아이디·없는 아이디·맞음·틀림을 구별해 주지 않는다(모두 시도 번호만)
    for name, proof in ((login, PROOF), (login, WRONG), ("ghost_user_x", WRONG)):
        assert uuid.UUID(auth.begin(name, proof))


# ---------------------------------------------------------------------------
# 목표 4 — 남의 비밀번호 변경·재확인을 통과할 수 없다
# ---------------------------------------------------------------------------
def test_session_alone_cannot_change_password_or_reauth(root, auth):
    uid, login = mk(root)
    tok = auth.login(login)                                     # 훔친 세션이라고 치자 — 비밀번호는 모른다

    def pw(t, proof):
        return auth.one("fn_auth_password_begin(%s, %s, NULL)", t, proof)

    def change(t, a):
        return auth.one("fn_auth_change_password(%s, %s, %s, %s)", t, a, PHC2, secrets.token_urlsafe(32))
    assert auth.one("fn_auth_reauth_finish(%s, %s)", tok, pw(tok, WRONG)) is False
    assert change(tok, pw(tok, WRONG)) is None
    # 내 계정에서 맞힌 시도를 남의 세션에 쓰기, 로그인 시도를 비밀번호 확인에 쓰기
    _, mine = mk(root)
    mytok = auth.login(mine)
    for a in (pw(mytok, PROOF), auth.begin(login, PROOF)):
        for call in (lambda: change(tok, a), lambda: auth.one("fn_auth_reauth_finish(%s, %s)", tok, a)):
            with pytest.raises(E.InsufficientPrivilege):
                call()
    root.execute("SELECT password_hash = %s, (SELECT count(*) FROM app_sessions WHERE user_id = u.user_id AND reauth_at IS NOT NULL) "
                 "FROM app_users u WHERE user_id = %s", (PHC, uid))
    assert root.fetchone() == (True, 0)
    # 형식이 틀린 새 해시는 확인 전에 거부되고, 오류에 행 내용이 없다
    with pytest.raises(E.InvalidParameterValue) as e:
        auth.one("fn_auth_change_password(%s, %s, %s, %s)", tok, str(uuid.uuid4()), PHC.replace("-sha256", ""), secrets.token_urlsafe(32))
    assert "argon2" not in str(e.value)


# ---------------------------------------------------------------------------
# 목표 5 — 잠금과 기록
# ---------------------------------------------------------------------------
def test_guessing_locks_and_is_recorded(root, auth):
    uid, login = mk(root)
    for _ in range(5):
        assert auth.login(login, secrets.token_bytes(32)) is None
    assert is_locked(root, uid) and n_events(root, uid, "LOGIN_FAIL") == 5 and n_events(root, uid, "LOCKED") == 1
    assert auth.login(login) is None
    root.execute("SELECT client_addr::text FROM auth_events WHERE user_id = %s AND event_type = 'LOCKED'", (uid,))
    assert root.fetchone()[0].startswith("10.1.1.1")


def test_abandoned_attempts_are_recorded_as_failures(root, auth):
    """결과를 안 받아 가도 실패로 남는다 — 있는 아이디도, 없는 아이디도."""
    uid, login = mk(root)
    mac = secrets.token_bytes(32)
    for _ in range(5):
        auth.begin(login, PROOF)                                # 맞는 비밀번호라도 결과를 안 받으면 실패
    auth.one("fn_auth_login_begin('ghost_abandon', NULL, %s, NULL)", mac)
    root.execute("SELECT fn_auth_settle_attempts()")
    assert n_events(root, uid, "LOGIN_FAIL") == 0, "60초 전에는 그대로"
    age_attempts(root, uid)
    root.execute("UPDATE app_auth_attempts SET begun_at = begun_at - interval '61 seconds' WHERE user_id IS NULL")
    root.execute("SELECT fn_auth_settle_attempts()")
    assert is_locked(root, uid) and n_events(root, uid, "LOGIN_FAIL") == 5
    root.execute("SELECT count(*) FROM auth_events WHERE login_hmac = %s", (mac,))
    assert root.fetchone()[0] == 1


# ---------------------------------------------------------------------------
# 저장 형식
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("bad", ["$argon2id$v=19$m=65536,t=3,p=4$" + "A" * 22 + "$" + "A" * 43,          # 옛 형식(결과값 그대로)
                                 "$argon2id-sha256$v=19$m=8,t=1,p=1$" + "A" * 22 + "$" + "A" * 43])      # 약한 조건
def test_only_the_new_hash_format_is_accepted(root, bad):
    uid, _ = mk(root)
    with pytest.raises(E.CheckViolation):
        root.execute("UPDATE app_users SET password_hash = %s WHERE user_id = %s", (bad, uid))

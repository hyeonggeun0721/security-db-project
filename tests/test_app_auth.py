"""
2-1 사용자·권한 DB (V045 사용자·세션, V046 세션 → 사용자 + svc_api RLS, V047 감사 로그 보강) — 스크래치 DB 에서만.

대부분은 su(슈퍼유저) 트랜잭션 안에서 사용자·세션을 만들고 SET LOCAL ROLE svc_api + set_config('app.session', 토큰, true)
로 조회한 뒤 rollback 한다. 연결 재사용·동시 쓰기 시험만 커밋한다(스크래치 DB 는 세션 끝에 통째로 지워진다).
"""
import hashlib
import secrets
import threading
import time

import psycopg2
import psycopg2.errors
import pytest

from conftest import SCRATCH_DB, _connect

PHC = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2g"   # 형식만 맞춘 가짜
DEPT = "개발팀"
OTHER_DEPT = "인프라팀"
TABLES = ("assets", "security_events", "responses", "asset_vulnerabilities")


# ---------------------------------------------------------------------------
# 도우미
# ---------------------------------------------------------------------------
def make_user(cur, role, dept=None, *, mfa=True, active=True, expires="1 hour", revoked=False, login=None):
    """사용자 + 세션 1개를 만들고 (user_id, 토큰 원문) 을 돌려준다. 토큰은 DB 에 해시로만 들어간다."""
    login = login or f"t_{role.lower()}_{secrets.token_hex(4)}"
    cur.execute("INSERT INTO app_users (login_name, display_name, password_hash, role, department, is_active) "
                "VALUES (%s, %s, %s, %s, %s, %s) RETURNING user_id",
                (login, "시험 " + role, PHC, role, dept, active))
    uid = cur.fetchone()[0]
    token = secrets.token_urlsafe(32)
    cur.execute("INSERT INTO app_sessions (token_hash, user_id, created_at, expires_at, revoked_at, mfa_verified_at) "
                "VALUES (%s, %s, now() - interval '2 hours', now() + %s::interval, "
                "CASE WHEN %s THEN now() END, CASE WHEN %s THEN now() END)",
                (hashlib.sha256(token.encode()).digest(), uid, expires, revoked, mfa))
    return uid, token


def api_counts(cur, token):
    """svc_api + 토큰으로 4개 테이블 건수. 끝나면 superuser 로 돌아온다(같은 트랜잭션)."""
    cur.execute("SET LOCAL ROLE svc_api")
    cur.execute("SELECT set_config('app.session', %s, true)", (token or "",))
    out = {}
    for t in TABLES:
        cur.execute(f"SELECT count(*) FROM {t}")
        out[t] = cur.fetchone()[0]
    cur.execute("SELECT fn_app_user_id(), fn_app_role(), fn_app_department()")
    out["who"] = cur.fetchone()
    cur.execute("SELECT set_config('app.session', '', true)")
    cur.execute("RESET ROLE")
    return out


def expected_counts(cur, dept=None):
    """superuser 로 계산한 기대 건수(dept=None 이면 전체)."""
    f = "" if dept is None else " WHERE a.department = %(d)s"
    q = {
        "assets": f"SELECT count(*) FROM assets a{f}",
        "security_events": f"SELECT count(*) FROM security_events e JOIN assets a USING (asset_id){f}",
        "responses": f"SELECT count(*) FROM responses r JOIN security_events e USING (event_id) JOIN assets a USING (asset_id){f}",
        "asset_vulnerabilities": f"SELECT count(*) FROM asset_vulnerabilities v JOIN assets a USING (asset_id){f}",
    }
    out = {}
    for t, sql_ in q.items():
        cur.execute(sql_, {"d": dept})
        out[t] = cur.fetchone()[0]
    return out


def zero():
    return {t: 0 for t in TABLES}


# ---------------------------------------------------------------------------
# role · 테이블
# ---------------------------------------------------------------------------
def test_v045_service_roles_cannot_log_in_and_are_plain(su):
    cur = su.cursor()
    cur.execute("SELECT r.rolname, r.rolcanlogin, r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb, "
                "a.rolpassword IS NULL, (SELECT count(*) FROM pg_auth_members m WHERE m.member = r.oid) "
                "FROM pg_roles r JOIN pg_authid a ON a.oid = r.oid WHERE r.rolname IN ('svc_api','svc_auth') ORDER BY 1")
    assert cur.fetchall() == [("svc_api", True, False, False, False, False, True, 0),
                              ("svc_auth", True, False, False, False, False, True, 0)]
    cur.execute("SELECT count(*) FROM pg_class WHERE relowner IN (SELECT oid FROM pg_roles WHERE rolname IN ('svc_api','svc_auth'))")
    assert cur.fetchone()[0] == 0                                         # 어떤 테이블의 소유자도 아님


def test_v045_secret_bearing_role_settings_keep_sql_and_detail_out_of_server_log(su):
    cur = su.cursor()
    cur.execute("SELECT r.rolname, s.setconfig FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole "
                "WHERE r.rolname IN ('svc_api','svc_auth') AND s.setdatabase = 0")
    for _, cfg in cur.fetchall():
        for want in ("log_min_error_statement=panic", "log_error_verbosity=terse", "log_parameter_max_length=0",
                     "log_parameter_max_length_on_error=0", "log_statement=none", "log_min_duration_statement=-1"):
            assert want in cfg


@pytest.mark.parametrize("stmt, err", [
    ("INSERT INTO app_users (login_name, display_name, password_hash, role) VALUES ('x_dept', 'x', %(phc)s, 'DEPT_USER')",
     psycopg2.errors.CheckViolation),                                     # DEPT_USER 는 부서 필수
    ("INSERT INTO app_users (login_name, display_name, password_hash, role, department) "
     "VALUES ('x_nodept', 'x', %(phc)s, 'DEPT_USER', '없는부서')", psycopg2.errors.ForeignKeyViolation),
    ("INSERT INTO app_users (login_name, display_name, password_hash, role) VALUES ('x_plain', 'x', 'hunter2-plaintext', 'ADMIN')",
     psycopg2.errors.CheckViolation),                                     # 평문은 형식 CHECK 로 거부
    ("INSERT INTO app_users (login_name, display_name, password_hash, role) VALUES ('x_role', 'x', %(phc)s, 'ROOT')",
     psycopg2.errors.CheckViolation),
])
def test_v045_app_users_constraints(su, stmt, err):
    with pytest.raises(err):
        su.cursor().execute(stmt, {"phc": PHC})


def test_v045_login_name_unique_case_insensitive_and_one_account_per_staff(su):
    cur = su.cursor()
    cur.execute("INSERT INTO app_users (login_name, display_name, password_hash, role, staff_id) "
                "VALUES ('Kim.Analyst', 'k', %s, 'ANALYST', (SELECT min(staff_id) FROM staff))", (PHC,))
    cur.execute("SAVEPOINT s")
    with pytest.raises(psycopg2.errors.UniqueViolation):
        cur.execute("INSERT INTO app_users (login_name, display_name, password_hash, role) "
                    "VALUES ('kim.analyst', 'k2', %s, 'ANALYST')", (PHC,))
    cur.execute("ROLLBACK TO SAVEPOINT s")
    with pytest.raises(psycopg2.errors.UniqueViolation):
        cur.execute("INSERT INTO app_users (login_name, display_name, password_hash, role, staff_id) "
                    "VALUES ('other.one', 'o', %s, 'MANAGER', (SELECT min(staff_id) FROM staff))", (PHC,))


def test_v045_sessions_store_only_sha256(su):
    cur = su.cursor()
    cur.execute("SELECT string_agg(attname || ':' || format_type(atttypid, atttypmod), ',' ORDER BY attnum) "
                "FROM pg_attribute WHERE attrelid = 'app_sessions'::regclass AND attnum > 0 AND NOT attisdropped "
                "AND attname <> 'user_agent'")                            # V050: 브라우저 표시용(200자 제한, 함수만 씀)
    cols = cur.fetchone()[0]
    assert "text" not in cols and "character" not in cols                # 토큰 원문을 담을 문자열 컬럼이 없다
    uid, _ = make_user(cur, "MANAGER")
    with pytest.raises(psycopg2.errors.CheckViolation):
        cur.execute("INSERT INTO app_sessions (token_hash, user_id, expires_at) VALUES ('\\x01', %s, now() + interval '1h')", (uid,))


# ---------------------------------------------------------------------------
# 역할별로 보이는 행
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("role", ["ADMIN", "ANALYST", "MANAGER"])
def test_v046_staff_roles_see_everything(su, role):
    cur = su.cursor()
    uid, token = make_user(cur, role)
    got = api_counts(cur, token)
    assert {t: got[t] for t in TABLES} == expected_counts(cur)
    assert got["who"] == (uid, role, None)
    assert all(got[t] > 0 for t in TABLES)


def test_v046_dept_user_sees_only_own_department(su):
    cur = su.cursor()
    uid, token = make_user(cur, "DEPT_USER", DEPT)
    got = api_counts(cur, token)
    want = expected_counts(cur, DEPT)
    assert {t: got[t] for t in TABLES} == want and want["security_events"] > 0
    assert got["who"] == (uid, "DEPT_USER", DEPT)
    # 다른 부서 데이터 0건 (행 단위로 확인)
    cur.execute("SET LOCAL ROLE svc_api")
    cur.execute("SELECT set_config('app.session', %s, true)", (token,))
    cur.execute("SELECT count(*) FROM assets WHERE department <> %s", (DEPT,))
    assert cur.fetchone()[0] == 0
    cur.execute("SELECT array_agg(DISTINCT asset_id) FROM security_events")
    ev_assets = cur.fetchone()[0]
    cur.execute("SELECT array_agg(DISTINCT e.asset_id) FROM responses r JOIN security_events e USING (event_id)")
    resp_assets = cur.fetchone()[0] or []
    cur.execute("SELECT array_agg(DISTINCT asset_id) FROM asset_vulnerabilities")
    av_assets = cur.fetchone()[0] or []
    cur.execute("RESET ROLE")
    cur.execute("SELECT array_agg(asset_id) FROM assets WHERE department = %s", (DEPT,))
    own = set(cur.fetchone()[0])
    assert set(ev_assets) <= own and set(resp_assets) <= own and set(av_assets) <= own


def test_v046_asset_ip_hidden_from_dept_user(su):
    cur = su.cursor()
    _, dept_tok = make_user(cur, "DEPT_USER", DEPT)
    _, admin_tok = make_user(cur, "ANALYST")
    cur.execute("SELECT count(*), count(ip_address) FROM assets")
    total, with_ip = cur.fetchone()
    assert with_ip > 0
    for tok, want in ((dept_tok, 0), (admin_tok, with_ip)):
        cur.execute("SET LOCAL ROLE svc_api")
        cur.execute("SELECT set_config('app.session', %s, true)", (tok,))
        cur.execute("SELECT count(fn_api_asset_ip(a)) FROM generate_series(1, 1000) a")   # 보이든 안 보이든 모든 번호
        assert cur.fetchone()[0] == want
        cur.execute("RESET ROLE")
    cur.execute("SET LOCAL ROLE svc_api")
    with pytest.raises(psycopg2.errors.InsufficientPrivilege):
        cur.execute("SELECT ip_address FROM assets")                      # 컬럼 자체를 주지 않았다


@pytest.mark.parametrize("case", ["none", "empty", "wrong", "expired", "revoked", "inactive",
                                  "admin_no_mfa", "analyst_no_mfa"])
def test_v046_invalid_session_sees_nothing(su, case):
    cur = su.cursor()
    kw = {"expired": dict(expires="-1 minute"), "revoked": dict(revoked=True), "inactive": dict(active=False),
          "admin_no_mfa": dict(mfa=False), "analyst_no_mfa": dict(mfa=False)}.get(case, {})
    role = "ANALYST" if case == "analyst_no_mfa" else "ADMIN"
    _, token = make_user(cur, role, **kw)
    token = {"none": None, "empty": "", "wrong": token + "x"}.get(case, token)
    got = api_counts(cur, token)
    assert {t: got[t] for t in TABLES} == zero()
    assert got["who"] == (None, None, None)


@pytest.mark.parametrize("role, dept", [("MANAGER", None), ("DEPT_USER", DEPT)])
def test_v046_mfa_optional_for_manager_and_dept_user(su, role, dept):
    cur = su.cursor()
    uid, token = make_user(cur, role, dept, mfa=False)
    got = api_counts(cur, token)
    assert got["who"][0] == uid and got["security_events"] > 0


def test_v046_reused_connection_does_not_keep_previous_identity(scratch_db):
    """풀에서 연결을 이어 쓰는 경우 — set_config(..., true) 는 커밋·롤백과 함께 사라진다"""
    setup = _connect(SCRATCH_DB)
    cur = setup.cursor()
    _, admin_tok = make_user(cur, "ADMIN")
    _, dept_tok = make_user(cur, "DEPT_USER", DEPT)
    setup.commit()
    total = expected_counts(cur)["security_events"]
    dept_n = expected_counts(cur, DEPT)["security_events"]
    setup.close()

    conn = _connect(SCRATCH_DB)
    try:
        c = conn.cursor()
        c.execute("SET ROLE svc_api")                                     # 세션 단위 — 풀 연결 흉내
        conn.commit()

        def n_events(token=None):
            if token is not None:
                c.execute("SELECT set_config('app.session', %s, true)", (token,))
            c.execute("SELECT count(*), fn_app_user_id() FROM security_events")
            return c.fetchone()

        assert n_events(admin_tok)[0] == total
        conn.commit()
        assert n_events() == (0, None)                                    # 커밋 뒤: 앞 사용자 신원 없음
        conn.commit()
        assert n_events(dept_tok)[0] == dept_n
        conn.rollback()
        assert n_events() == (0, None)                                    # 롤백 뒤에도
        conn.rollback()
        assert n_events(admin_tok)[0] == total and n_events(dept_tok)[0] == dept_n   # 같은 트랜잭션 안 교체
        conn.rollback()
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# svc_api 로 시도하는 우회
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("stmt", [
    "SET ROLE security_admin", "SET ROLE postgres", "SET ROLE dept_dev", "SET ROLE svc_auth",
    "SELECT password_hash FROM app_users",
    "SELECT * FROM app_users",
    "SELECT count(*) FROM app_sessions",
    "INSERT INTO audit_log (table_name, row_pk, operation) VALUES ('x', '1', 'INSERT')",
    "INSERT INTO audit_log_archive (audit_id, table_name, operation) VALUES (-1, 'x', 'INSERT')",
    "ALTER TABLE security_events DISABLE ROW LEVEL SECURITY",
    "ALTER TABLE security_events NO FORCE ROW LEVEL SECURITY",
    "DROP POLICY p_events_svc_api ON security_events",
    "SELECT embedding FROM security_events",
    "SELECT count(*) FROM vw_open_high_risk_events",
    "SELECT count(*) FROM vw_asset_risk_score",
    "SELECT count(*) FROM mv_asset_risk_score",
    "SELECT count(*) FROM audit_log",
    "UPDATE security_events SET status = status",
    "SELECT fn_event_department(1)",
])
def test_v046_svc_api_bypass_attempts_denied(su, stmt):
    cur = su.cursor()
    # SET SESSION AUTHORIZATION: session_user 까지 svc_api 로 — SET ROLE 은 session_user 의 소속으로 검사된다
    # (SET LOCAL ROLE 만 하면 session_user 가 superuser 라 SET ROLE 이 통과한다)
    cur.execute("SET SESSION AUTHORIZATION svc_api")
    try:
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            cur.execute(stmt)
    finally:
        su.rollback()
        su.cursor().execute("RESET SESSION AUTHORIZATION")
        su.commit()


def test_v046_svc_api_has_no_role_membership(su):
    cur = su.cursor()
    cur.execute("SELECT count(*) FROM pg_roles r WHERE r.rolname <> 'svc_api' AND pg_has_role('svc_api', r.oid, 'MEMBER')")
    assert cur.fetchone()[0] == 0


def test_v046_svc_api_row_security_off_is_refused(su):
    cur = su.cursor()
    _, token = make_user(cur, "DEPT_USER", DEPT)
    cur.execute("SET LOCAL ROLE svc_api")
    cur.execute("SELECT set_config('app.session', %s, true)", (token,))
    cur.execute("SET LOCAL row_security = off")
    with pytest.raises(psycopg2.errors.InsufficientPrivilege):            # 정책을 끄는 대신 오류
        cur.execute("SELECT count(*) FROM security_events")


def test_v046_app_department_setting_has_no_effect_for_svc_api(su):
    cur = su.cursor()
    _, token = make_user(cur, "DEPT_USER", DEPT)
    want = expected_counts(cur, DEPT)["security_events"]
    cur.execute("SET LOCAL ROLE svc_api")
    cur.execute("SELECT set_config('app.department', %s, true)", (OTHER_DEPT,))
    cur.execute("SELECT count(*) FROM security_events")
    assert cur.fetchone()[0] == 0                                         # 토큰 없으면 부서 설정만으로는 0
    cur.execute("SELECT set_config('app.session', %s, true)", (token,))
    cur.execute("SELECT count(*) FROM security_events")
    assert cur.fetchone()[0] == want                                      # 토큰이 있어도 설정한 다른 부서는 안 보임


def test_v046_svc_auth_reaches_only_login_tables(su):
    cur = su.cursor()
    uid, _ = make_user(cur, "MANAGER")
    cur.execute("SET LOCAL ROLE svc_auth")
    cur.execute("SELECT password_hash FROM app_users WHERE user_id = %s", (uid,))
    assert cur.fetchone()[0] == PHC
    # V050 부터 세션은 함수로만 만든다/폐기한다 (직접 INSERT·UPDATE 권한 회수)
    tok = secrets.token_urlsafe(32)
    cur.execute("SELECT fn_auth_login_succeeded(%s, %s, NULL, NULL)", (uid, tok))
    assert cur.fetchone()[0] is not None
    cur.execute("SELECT fn_auth_logout(%s, NULL)", (tok,))
    assert cur.fetchone()[0] is True
    for stmt in ("SELECT count(*) FROM security_events", "SELECT count(*) FROM assets",
                 "SELECT count(*) FROM app_sessions",
                 "INSERT INTO app_sessions (token_hash, user_id, expires_at) VALUES ('\\x00', 1, now())",
                 "DELETE FROM app_sessions", "UPDATE app_users SET role = 'ADMIN'"):
        cur.execute("SAVEPOINT s")
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            cur.execute(stmt)
        cur.execute("ROLLBACK TO SAVEPOINT s")


# ---------------------------------------------------------------------------
# asset_vulnerabilities RLS — 기존 role 은 그대로
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("role", ["security_admin", "security_analyst", "security_manager", "svc_kisa_import"])
def test_v046_asset_vulnerabilities_existing_roles_unchanged(su, role):
    cur = su.cursor()
    cur.execute("SELECT count(*) FROM asset_vulnerabilities")
    total = cur.fetchone()[0]
    cur.execute(f"SET LOCAL ROLE {role}")
    cur.execute("SELECT count(*) FROM asset_vulnerabilities")
    assert cur.fetchone()[0] == total > 0


@pytest.mark.parametrize("role", ["dept_dev", "svc_dashboard", "svc_api"])
def test_v046_asset_vulnerabilities_still_closed_to_others(su, role):
    cur = su.cursor()
    cur.execute(f"SET LOCAL ROLE {role}")
    if role == "svc_api":
        cur.execute("SELECT count(*) FROM asset_vulnerabilities")         # 권한은 있지만 세션 없으면 0
        assert cur.fetchone()[0] == 0
        return
    with pytest.raises(psycopg2.errors.InsufficientPrivilege):
        cur.execute("SELECT count(*) FROM asset_vulnerabilities")


# ---------------------------------------------------------------------------
# 감사 로그
# ---------------------------------------------------------------------------
def verify(cur):
    cur.execute("SELECT count(*) FROM fn_verify_audit_chain()")
    return cur.fetchone()[0]


def test_v047_app_user_recorded_and_hashed(su):
    cur = su.cursor()
    uid, token = make_user(cur, "ANALYST")
    cur.execute("SELECT set_config('app.session', %s, true)", (token,))
    cur.execute("SET LOCAL ROLE security_admin")
    cur.execute("UPDATE security_events SET status = status WHERE event_id = (SELECT min(event_id) FROM security_events)")
    cur.execute("RESET ROLE")
    cur.execute("SELECT app_user_id, hash_version, changed_by FROM audit_log ORDER BY audit_id DESC LIMIT 1")
    assert cur.fetchone() == (uid, 2, "postgres")                        # changed_by = session_user
    cur.execute("SELECT count(*) FROM audit_log WHERE new_data::text LIKE %s OR old_data::text LIKE %s",
                (f"%{token}%", f"%{token}%"))
    assert cur.fetchone()[0] == 0                                         # 토큰은 감사 로그에 없다
    assert verify(cur) == 0
    # 새 행의 사용자 값을 바꾸면 감지
    cur.execute("ALTER TABLE audit_log DISABLE TRIGGER trg_audit_log_no_update")
    cur.execute("UPDATE audit_log SET app_user_id = NULL WHERE audit_id = (SELECT max(audit_id) FROM audit_log)")
    assert verify(cur) == 1


def test_v047_mixed_v1_v2_chain_verifies_and_version_downgrade_detected(su):
    cur = su.cursor()
    cur.execute("UPDATE responses SET status = status WHERE response_id = (SELECT min(response_id) FROM responses)")
    cur.execute("SELECT array_agg(DISTINCT hash_version ORDER BY hash_version) FROM audit_log")
    assert cur.fetchone()[0] == [1, 2]                                    # 마이그레이션 데이터(v1) + 새 행(v2)
    assert verify(cur) == 0
    cur.execute("ALTER TABLE audit_log DISABLE TRIGGER trg_audit_log_no_update")
    cur.execute("UPDATE audit_log SET hash_version = 1 WHERE audit_id = (SELECT max(audit_id) FROM audit_log)")
    assert verify(cur) == 1


def test_v047_v2_hash_independent_of_session_timezone(su):
    cur = su.cursor()
    cur.execute("UPDATE responses SET status = status WHERE response_id = (SELECT min(response_id) FROM responses)")
    cur.execute("SET LOCAL TimeZone = 'America/New_York'")
    cur.execute("SELECT problem FROM fn_verify_audit_chain() f JOIN audit_log l USING (audit_id) WHERE l.hash_version = 2")
    assert cur.fetchall() == []


def test_v047_human_roles_lost_direct_insert_but_changes_still_audited(su):
    cur = su.cursor()
    for role in ("security_admin", "security_analyst", "security_manager", "dept_infra", "dept_dev", "dept_sales"):
        cur.execute("SELECT has_table_privilege(%s, 'audit_log', 'INSERT'), "
                    "has_table_privilege(%s, 'audit_log_archive', 'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')", (role, role))
        assert cur.fetchone() == (False, False), role
    cur.execute("SELECT max(audit_id) FROM audit_log")
    before = cur.fetchone()[0]
    cur.execute("SET LOCAL ROLE security_analyst")
    cur.execute("UPDATE responses SET status = status WHERE response_id = (SELECT min(response_id) FROM responses)")
    cur.execute("SAVEPOINT s")
    with pytest.raises(psycopg2.errors.InsufficientPrivilege):
        cur.execute("INSERT INTO audit_log (table_name, row_pk, operation) VALUES ('x', '1', 'INSERT')")
    cur.execute("ROLLBACK TO SAVEPOINT s")
    cur.execute("RESET ROLE")
    cur.execute("SELECT count(*), max(changed_by) FROM audit_log WHERE audit_id > %s", (before,))
    assert cur.fetchone() == (1, "postgres")
    assert verify(cur) == 0


def test_v047_app_users_changes_audited_without_password_hash(su):
    cur = su.cursor()
    uid, _ = make_user(cur, "DEPT_USER", DEPT)
    new_hash = PHC.replace("aGFzaGhhc2h", "Y2hhbmdlZGN")
    cur.execute("UPDATE app_users SET role = 'MANAGER', department = %s, is_active = false WHERE user_id = %s", (OTHER_DEPT, uid))
    cur.execute("UPDATE app_users SET password_hash = %s WHERE user_id = %s", (new_hash, uid))
    cur.execute("SELECT operation, old_data, new_data FROM audit_log WHERE table_name = 'app_users' AND row_pk = %s "
                "ORDER BY audit_id", (str(uid),))
    rows = cur.fetchall()
    assert [r[0] for r in rows] == ["INSERT", "UPDATE", "UPDATE"]
    for _, old, new in rows:
        for d in (old or {}, new or {}):
            assert "password_hash" not in d
    assert rows[1][1]["role"] == "DEPT_USER" and rows[1][2]["role"] == "MANAGER" and rows[1][2]["is_active"] is False
    assert "password_hash_changed" not in rows[1][2]
    assert rows[2][2]["password_hash_changed"] is True
    cur.execute("SELECT count(*) FROM audit_log WHERE old_data::text LIKE '%argon2id%' OR new_data::text LIKE '%argon2id%'")
    assert cur.fetchone()[0] == 0
    assert verify(cur) == 0


def test_v047_repeatable_read_write_to_audited_table_refused(scratch_db):
    conn = _connect(SCRATCH_DB)
    try:
        conn.set_session(isolation_level="REPEATABLE READ")
        with pytest.raises(psycopg2.errors.FeatureNotSupported):
            conn.cursor().execute("UPDATE security_events SET status = status WHERE event_id = "
                                  "(SELECT min(event_id) FROM security_events)")
    finally:
        conn.rollback()
        conn.close()


# --- 보관(archive): 하나의 체인 + 보호 ------------------------------------------------
def test_v047_archive_keeps_hashes_and_chain_continues(su):
    cur = su.cursor()
    cur.execute("SELECT count(*) FROM audit_log")
    n = cur.fetchone()[0]
    cur.execute("SET LOCAL ROLE svc_maintenance")
    cur.execute("SELECT fn_archive_audit_log(interval '0 seconds')")    # 이 트랜잭션 전의 행을 전부 보관
    assert cur.fetchone()[0] == n
    cur.execute("RESET ROLE")
    cur.execute("SELECT count(*), count(row_hash), count(*) FILTER (WHERE hash_version = 1) FROM audit_log_archive")
    total, hashed, v1 = cur.fetchone()
    assert total == n == hashed and v1 > 0
    assert verify(cur) == 0
    # audit_log 가 빈 상태에서 새 쓰기 → 보관 테이블 마지막 행에 잇는다
    cur.execute("UPDATE responses SET status = status WHERE response_id = (SELECT min(response_id) FROM responses)")
    cur.execute("SELECT l.prev_hash = (SELECT row_hash FROM audit_log_archive ORDER BY audit_id DESC LIMIT 1) FROM audit_log l")
    assert cur.fetchone()[0] is True
    assert verify(cur) == 0
    # 보관된 행을 조작하면 감지
    cur.execute("ALTER TABLE audit_log_archive DISABLE TRIGGER trg_audit_archive_guard")
    cur.execute("UPDATE audit_log_archive SET changed_by = 'ATTACKER' WHERE audit_id = (SELECT min(audit_id) FROM audit_log_archive)")
    assert verify(cur) == 1


@pytest.mark.parametrize("stmt", [
    "INSERT INTO audit_log_archive (audit_id, table_name, operation) VALUES (-1, 'x', 'INSERT')",
    "UPDATE audit_log_archive SET changed_by = 'x'",
    "DELETE FROM audit_log_archive",
    "TRUNCATE audit_log_archive",
])
def test_v047_archive_guard_blocks_even_owner_outside_archive_function(su, stmt):
    cur = su.cursor()
    cur.execute("SET LOCAL ROLE svc_maintenance")
    cur.execute("SELECT fn_archive_audit_log(interval '0 seconds')")    # UPDATE·DELETE 대상 행이 있게
    cur.execute("RESET ROLE")
    with pytest.raises(psycopg2.errors.InsufficientPrivilege, match="보관 함수"):
        cur.execute(stmt)                                                 # superuser 라도 트리거가 거부


@pytest.mark.parametrize("role", ["security_admin", "security_manager", "security_analyst", "dept_dev", "svc_maintenance"])
@pytest.mark.parametrize("stmt", [
    "INSERT INTO audit_log_archive (audit_id, table_name, operation) VALUES (-1, 'x', 'INSERT')",
    "UPDATE audit_log_archive SET changed_by = 'x'",
    "DELETE FROM audit_log_archive",
    "TRUNCATE audit_log_archive",
])
def test_v047_archive_direct_writes_denied_for_roles(su, role, stmt):
    cur = su.cursor()
    cur.execute(f"SET LOCAL ROLE {role}")
    cur.execute("SELECT set_config('audit_log.maintenance', 'on', true)")   # 표시를 켜도 권한이 막는다
    with pytest.raises(psycopg2.errors.InsufficientPrivilege):
        cur.execute(stmt)


# --- 동시 쓰기 ----------------------------------------------------------------------
def _writer(n, results, start, delay=0.0):
    conn = _connect(SCRATCH_DB)
    try:
        cur = conn.cursor()
        start.wait()
        for i in range(n):
            cur.execute("UPDATE security_events SET status = status WHERE event_id = "
                        "(SELECT event_id FROM security_events ORDER BY random() LIMIT 1)")
            if delay:
                cur.execute("SELECT pg_sleep(%s)", (delay,))
            cur.execute("UPDATE responses SET status = status WHERE response_id = "
                        "(SELECT response_id FROM responses ORDER BY random() LIMIT 1)")
            conn.commit()
        results.append("ok")
    except Exception as e:                                                # 교착 등은 결과로 남겨 단언
        results.append(repr(e))
        conn.rollback()
    finally:
        conn.close()


def test_v047_concurrent_writers_keep_one_chain(su):
    results, start = [], threading.Barrier(8)
    threads = [threading.Thread(target=_writer, args=(6, results, start, 0.01)) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
    assert results == ["ok"] * 8                                          # 교착·오류 없음
    cur = su.cursor()
    assert verify(cur) == 0
    cur.execute("SELECT count(*) FROM (SELECT prev_hash FROM audit_log GROUP BY prev_hash HAVING count(*) > 1) d")
    assert cur.fetchone()[0] == 0                                         # 같은 이전 해시를 쓴 행이 없다


def test_v047_second_writer_waits_for_first_commit(scratch_db):
    """T1 이 커밋 전이면 T2 는 체인 잠금에서 기다린다 — 같은 prev_hash 를 쓰지 않는다"""
    t1, t2 = _connect(SCRATCH_DB), _connect(SCRATCH_DB)
    try:
        c1 = t1.cursor()
        c1.execute("UPDATE security_events SET status = status WHERE event_id = (SELECT min(event_id) FROM security_events)")
        done = {}

        def second():
            s = time.monotonic()
            c2 = t2.cursor()
            c2.execute("UPDATE security_events SET status = status WHERE event_id = (SELECT max(event_id) FROM security_events)")
            t2.commit()
            done["wait"] = time.monotonic() - s

        th = threading.Thread(target=second)
        th.start()
        time.sleep(1.0)
        assert "wait" not in done                                         # 아직 기다리는 중
        t1.commit()
        th.join(timeout=30)
        assert done["wait"] >= 0.9
        c1.execute("SELECT count(*) FROM fn_verify_audit_chain()")
        assert c1.fetchone()[0] == 0
    finally:
        t1.rollback(); t2.rollback(); t1.close(); t2.close()


def test_v047_crossing_row_updates_do_not_deadlock(scratch_db):
    """T1: A → (대기) → B, T2: B → A. 문장 시작에서 체인 잠금을 먼저 잡아 행 잠금 교착이 생기지 않는다"""
    t1, t2 = _connect(SCRATCH_DB), _connect(SCRATCH_DB)
    errors = []
    try:
        c1 = t1.cursor()
        c1.execute("SELECT min(event_id), max(event_id) FROM security_events")
        a, b = c1.fetchone()
        c1.execute("UPDATE security_events SET status = status WHERE event_id = %s", (a,))

        def second():
            try:
                c2 = t2.cursor()
                c2.execute("UPDATE security_events SET status = status WHERE event_id = %s", (b,))
                c2.execute("UPDATE security_events SET status = status WHERE event_id = %s", (a,))
                t2.commit()
            except Exception as e:
                errors.append(repr(e))
                t2.rollback()

        th = threading.Thread(target=second)
        th.start()
        time.sleep(0.5)
        c1.execute("UPDATE security_events SET status = status WHERE event_id = %s", (b,))
        t1.commit()
        th.join(timeout=30)
        assert errors == []
    finally:
        t1.rollback(); t2.rollback(); t1.close(); t2.close()

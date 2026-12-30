"""
2-2B API 서버 시험 — 테스트 클러스터(db-test)의 API 전용 스크래치 DB(security_db_pytest_api)에서.

앱(api/app)을 TestClient 로 띄우고 svc_api·svc_auth 로 실제 접속한다(비밀번호는 conftest 가 테스트 클러스터에만 임시로).
사용자는 superuser 로 직접 만든다(진짜 argon2id 해시). 시간 경과는 세션·잠금 시각을 superuser 로 과거로 옮겨 흉내 낸다.
"""
import base64
import hashlib
import secrets
import statistics
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import psycopg2
import pytest

from conftest import API_SCRATCH_DB, PROJECT_ROOT, _connect

sys.path.insert(0, str(PROJECT_ROOT / "api"))
from fastapi.testclient import TestClient  # noqa: E402

from app import config as api_config  # noqa: E402
from app import passwords, security  # noqa: E402
from app.main import create_app  # noqa: E402

BASE = "https://localhost:8443"
DEPT, OTHER_DEPT = "개발팀", "인프라팀"


# ---------------------------------------------------------------------------
# 픽스처
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def env(api_scratch_db, tmp_path_factory):
    dbname, pw = api_scratch_db
    d = tmp_path_factory.mktemp("apisecrets")
    (d / "pgpass").write_text("".join(f"localhost:5435:{dbname}:{r}:{p}\n" for r, p in pw.items()))
    mfa_key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    (d / "mfa").write_text(f"1:{mfa_key}\n")
    (d / "hmac").write_text(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode() + "\n")
    import os
    s = api_config.Settings(
        db_host=os.environ.get("PGHOST", "localhost"), db_port=int(os.environ.get("PGPORT", "5435")), db_name=dbname,
        db_sslrootcert=os.environ.get("PGSSLROOTCERT", str(PROJECT_ROOT / "deploy/certs/ca.crt")),
        pgpass_file=str(d / "pgpass"), mfa_key_file=str(d / "mfa"), hmac_key_file=str(d / "hmac"),
        allowed_hosts=("localhost:8443",), origin=BASE, pool_max=6)
    app = create_app(s)
    with TestClient(app, base_url=BASE) as main_client:      # lifespan(풀 열기)
        yield app, main_client


@pytest.fixture(scope="module")
def adb(env):
    c = _connect(API_SCRATCH_DB)
    c.autocommit = True
    yield c
    c.close()


@dataclass
class U:
    uid: int
    login: str
    password: str
    role: str
    dept: str | None
    secret: bytes | None


def mkuser(adb, app, role, dept=None, *, mfa=None, must_change=False, active=True, password=None) -> U:
    """mfa=None 이면 ADMIN·ANALYST 만 2단계를 켠 상태로 만든다(비밀키를 알고 있음)."""
    login = f"u{role[:3].lower()}{secrets.token_hex(4)}"
    password = password or "Lt-" + secrets.token_urlsafe(12)
    if mfa is None:
        mfa = role in ("ADMIN", "ANALYST")
    with adb.cursor() as cur:
        cur.execute("INSERT INTO app_users (login_name, display_name, password_hash, role, department, "
                    "must_change_password, is_active) VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING user_id",
                    (login, "시험 " + role, passwords.hash_password(password), role, dept, must_change, active))
        uid = cur.fetchone()[0]
        secret = None
        if mfa:
            secret = security.new_totp_secret()
            cur.execute("INSERT INTO app_user_mfa (user_id, secret_ciphertext, secret_sha256, enabled_at) VALUES (%s, %s, %s, now())",
                        (uid, app.state.keys.encrypt_totp(uid, secret), security.totp_verifier(secret)))
    return U(uid, login, password, role, dept, secret)


def client(app) -> TestClient:
    return TestClient(app, base_url=BASE)


def csrf(c) -> str:
    r = c.get("/api/v1/auth/csrf")
    assert r.status_code == 200
    return r.json()["csrf_token"]


def post(c, path, json=None, token=None, **kw):
    return c.post(path, json=json, headers={"X-CSRF-Token": token or csrf(c), **kw.pop("headers", {})}, **kw)


def next_code(adb, u: U) -> str:
    """DB 의 last_used_step 보다 큰, 지금 허용되는(앞뒤 1단계) 코드."""
    with adb.cursor() as cur:
        cur.execute("SELECT last_used_step FROM app_user_mfa WHERE user_id = %s", (u.uid,))
        last = cur.fetchone()[0]
    # 앞 단계(t-1) 코드는 서버가 볼 때 30초 경계를 넘으면 두 단계 전이 되어 거부된다(12-31 CI 에서 실제로 실패) → 경계가 가까우면 쓰지 않는다
    now = time.time()
    t = int(now // 30)
    for s in ((t - 1, t, t + 1) if now % 30 < 20 else (t, t + 1)):
        if last is None or s > last:
            return security.totp_at(u.secret, s)
    pytest.skip("같은 30초 안에 같은 사용자로 2단계를 너무 많이 함")


def login_full(app, adb, u: U) -> TestClient:
    c = client(app)
    r = post(c, "/api/v1/auth/login", {"login": u.login, "password": u.password})
    assert r.status_code == 200, r.text
    if r.json()["mfa_required"]:
        r = post(c, "/api/v1/auth/mfa/verify", {"code": next_code(adb, u)})
        assert r.status_code == 200, r.text
    assert c.get("/api/v1/me").json()["authenticated"] is True
    return c


def sid(c) -> str | None:
    return c.cookies.get(security.SESSION_COOKIE)


def sql1(adb, q, args=()):
    with adb.cursor() as cur:
        cur.execute(q, args)
        return cur.fetchone()


# ---------------------------------------------------------------------------
# 로그인 성공·실패 · 같은 메시지·시간 · 없는 아이디 기록
# ---------------------------------------------------------------------------
def test_login_success_and_cookie_flags(env, adb):
    app, _ = env
    u = mkuser(adb, app, "MANAGER")
    c = client(app)
    r = post(c, "/api/v1/auth/login", {"login": u.login, "password": u.password})
    assert r.status_code == 200
    body = r.json()
    assert body["authenticated"] is True and body["role"] == "MANAGER"
    sc = next(x for x in r.headers.get_list("set-cookie") if x.startswith("__Host-sid="))
    assert "Secure" in sc and "HttpOnly" in sc and "samesite=strict" in sc.lower()
    assert "Path=/" in sc and "domain" not in sc.lower()
    tok = sid(c)
    assert security.valid_token(tok) and len(base64.urlsafe_b64decode(tok + "=")) >= 32
    assert r.headers["cache-control"] == "no-store"


def test_login_failures_same_message_and_unknown_login_not_stored(env, adb):
    app, _ = env
    good = mkuser(adb, app, "MANAGER")
    locked = mkuser(adb, app, "MANAGER")
    inactive = mkuser(adb, app, "MANAGER", active=False)
    sql1(adb, "INSERT INTO app_login_state (user_id, locked_until) VALUES (%s, now() + interval '10 minutes') RETURNING 1",
         (locked.uid,))
    typed = "Secret-Typed-In-Login-" + secrets.token_hex(4)          # 비밀번호를 아이디 칸에 넣은 경우
    cases = [(good.login, "wrong-password-xx"), (typed, "x"), (locked.login, locked.password),
             (inactive.login, inactive.password)]
    msgs = set()
    for login, pw in cases:
        r = post(client(app), "/api/v1/auth/login", {"login": login, "password": pw})
        assert r.status_code == 401
        msgs.add(r.text)
    assert len(msgs) == 1, "실패 사유마다 응답이 달라서는 안 됨"
    row = sql1(adb, "SELECT count(*) FROM auth_events WHERE position(%s in coalesce(detail::text, '')) > 0", (typed,))
    assert row[0] == 0
    row = sql1(adb, "SELECT count(*) FROM auth_events WHERE user_id IS NULL AND login_hmac = %s",
               (app.state.keys.login_hmac(typed),))
    assert row[0] == 1, "없는 아이디는 HMAC 으로만"


def test_login_unknown_and_wrong_password_take_similar_time(env, adb):
    app, _ = env
    u = mkuser(adb, app, "MANAGER")
    c = client(app)
    tok = csrf(c)

    def t(login):
        t0 = time.perf_counter()
        c.post("/api/v1/auth/login", json={"login": login, "password": "wrong-password-xx"}, headers={"X-CSRF-Token": tok})
        return time.perf_counter() - t0

    known = statistics.median(t(u.login) for _ in range(3))
    unknown = statistics.median(t("nobody_" + secrets.token_hex(4)) for _ in range(3))
    assert 0.5 < unknown / known < 2.0, f"없는 아이디 {unknown:.3f}s / 있는 아이디 {known:.3f}s"
    sql1(adb, "UPDATE app_login_state SET failed_count = 0 WHERE user_id = %s RETURNING 1", (u.uid,))


# ---------------------------------------------------------------------------
# 잠금 · 만료 · 로그아웃 · 세션 고정
# ---------------------------------------------------------------------------
def test_five_failures_lock_then_unlock_after_15min(env, adb):
    app, _ = env
    u = mkuser(adb, app, "MANAGER")
    keep = login_full(app, adb, u)                                   # 이미 로그인한 세션
    c = client(app)
    for _ in range(5):
        assert post(c, "/api/v1/auth/login", {"login": u.login, "password": "wrong-password-xx"}).status_code == 401
    assert post(c, "/api/v1/auth/login", {"login": u.login, "password": u.password}).status_code == 401, "잠김"
    assert keep.get("/api/v1/me").status_code == 200, "인증을 끝낸 기존 세션은 유지(V052)"
    sql1(adb, "UPDATE app_login_state SET locked_until = now() - interval '1 second' WHERE user_id = %s RETURNING 1", (u.uid,))
    assert post(client(app), "/api/v1/auth/login", {"login": u.login, "password": u.password}).status_code == 200


@pytest.mark.parametrize("created,used,alive", [("1 hour", "29 minutes", True), ("1 hour", "31 minutes", False),
                                                ("7 hours 59 minutes", "1 minute", True), ("8 hours 1 minute", "1 minute", False)])
def test_idle_30min_and_max_8h(env, adb, created, used, alive):
    app, _ = env
    u = mkuser(adb, app, "MANAGER")
    c = login_full(app, adb, u)
    h = hashlib.sha256(sid(c).encode()).digest()
    sql1(adb, "UPDATE app_sessions SET created_at = now() - %s::interval, last_used_at = now() - %s::interval, "
              "expires_at = now() - %s::interval + interval '8 hours' WHERE token_hash = %s RETURNING 1",
         (created, used, created, h))
    assert (c.get("/api/v1/me").status_code == 200) is alive
    assert (c.get("/api/v1/assets").status_code == 200) is alive


def test_logout_kills_token_and_reuse_fails(env, adb):
    app, _ = env
    u = mkuser(adb, app, "MANAGER")
    c = login_full(app, adb, u)
    tok = sid(c)
    assert post(c, "/api/v1/auth/logout").status_code == 200
    assert sid(c) is None
    replay = client(app)
    for p in ("/api/v1/me", "/api/v1/assets"):
        assert replay.get(p, headers={"Cookie": f"{security.SESSION_COOKIE}={tok}"}).status_code == 401


def test_session_fixation_new_token_at_login_and_mfa(env, adb):
    app, _ = env
    u = mkuser(adb, app, "ANALYST")
    c = client(app)
    planted = security.new_token()                                  # 공격자가 심은 값
    pre = csrf(c)
    r = c.post("/api/v1/auth/login", json={"login": u.login, "password": u.password},
               headers={"X-CSRF-Token": pre, "Cookie": f"__Host-csrf={pre}; {security.SESSION_COOKIE}={planted}"})
    assert r.status_code == 200
    pending = sid(c)
    assert pending != planted
    r = post(c, "/api/v1/auth/mfa/verify", {"code": next_code(adb, u)})
    assert r.status_code == 200
    assert sid(c) not in (planted, pending), "2단계 완료 때 새 토큰"
    assert client(app).get("/api/v1/me", headers={"Cookie": f"{security.SESSION_COOKIE}={pending}"}).status_code == 401, \
        "2단계 전 토큰은 끊김"
    assert client(app).get("/api/v1/me", headers={"Cookie": f"{security.SESSION_COOKIE}={planted}"}).status_code == 401


# ---------------------------------------------------------------------------
# 2단계: 우회 · 재사용 · 복구 코드 · 등록
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("role", ["ADMIN", "ANALYST"])
def test_mfa_bypass_blocked(env, adb, role):
    app, _ = env
    u = mkuser(adb, app, role)
    c = client(app)
    assert post(c, "/api/v1/auth/login", {"login": u.login, "password": u.password}).json()["mfa_required"] is True
    for path in ("/api/v1/assets", "/api/v1/events", "/api/v1/vulnerabilities", "/api/v1/me/sessions", "/api/v1/admin/users"):
        r = c.get(path)
        assert r.status_code == 403 and r.json()["error"] == "mfa_required", path
    r = post(c, "/api/v1/me/password", {"current_password": u.password, "new_password": "Another-" + secrets.token_hex(8)})
    assert r.status_code == 403
    assert c.get("/docs").status_code == 403
    assert post(c, "/api/v1/auth/mfa/verify", {"code": "000000"}).status_code == 400
    with _connect(API_SCRATCH_DB) as conn, conn.cursor() as cur:         # DB 쪽에서도 업무 0건
        cur.execute("SET ROLE svc_api")
        cur.execute("SELECT set_config('app.session', %s, false)", (sid(c),))
        cur.execute("SELECT count(*) FROM assets")
        assert cur.fetchone()[0] == 0
        conn.rollback()


def test_totp_code_reuse_refused(env, adb):
    app, _ = env
    u = mkuser(adb, app, "ANALYST")
    c1 = client(app)
    post(c1, "/api/v1/auth/login", {"login": u.login, "password": u.password})
    code = next_code(adb, u)
    assert post(c1, "/api/v1/auth/mfa/verify", {"code": code}).status_code == 200
    c2 = client(app)
    post(c2, "/api/v1/auth/login", {"login": u.login, "password": u.password})
    r = post(c2, "/api/v1/auth/mfa/verify", {"code": code})
    assert r.status_code == 400, "같은 코드 두 번"
    assert c2.get("/api/v1/assets").status_code == 403


def test_enroll_flow_recovery_codes_single_use(env, adb):
    app, _ = env
    u = mkuser(adb, app, "ADMIN", mfa=False)
    c = client(app)
    assert post(c, "/api/v1/auth/login", {"login": u.login, "password": u.password}).json()["mfa_enabled"] is False
    assert c.get("/api/v1/assets").status_code == 403
    r = post(c, "/api/v1/auth/mfa/enroll")
    assert r.status_code == 200
    data = r.json()
    assert data["otpauth_uri"].startswith("otpauth://totp/") and "<svg" in data["qr_svg"] and "style=" not in data["qr_svg"]
    secret = base64.b32decode(data["manual_key"] + "=" * (-len(data["manual_key"]) % 8))
    row = sql1(adb, "SELECT secret_ciphertext FROM app_user_mfa WHERE user_id = %s", (u.uid,))
    assert secret not in bytes(row[0]) and data["manual_key"].encode() not in bytes(row[0]), "DB 에는 암호문만"
    r = post(c, "/api/v1/auth/mfa/enroll/confirm", {"code": security.totp_at(secret, int(time.time() // 30))})
    assert r.status_code == 200, r.text
    codes = r.json()["recovery_codes"]
    assert len(codes) == 10 and c.get("/api/v1/assets").status_code == 200
    stored = sql1(adb, "SELECT count(*) FROM app_user_recovery_codes WHERE user_id = %s AND code_hash = %s",
                  (u.uid, hashlib.sha256(codes[0].encode()).digest()))
    assert stored[0] == 1
    # 복구 코드로 한 번 → 두 번째는 거부
    for expect in (200, 400):
        x = client(app)
        post(x, "/api/v1/auth/login", {"login": u.login, "password": u.password})
        assert post(x, "/api/v1/auth/mfa/recovery", {"code": codes[0].upper().replace("-", " ")}).status_code == expect
    assert post(c, "/api/v1/auth/mfa/enroll").status_code == 409, "켠 뒤 덮어쓰기 불가"


def test_mfa_code_guessing_across_relogins_locks(env, adb):
    """V052: 코드 4번 틀림 → 다시 로그인 → 1번 더 = 잠김 (API 경로로)."""
    app, _ = env
    u = mkuser(adb, app, "ANALYST")
    c = client(app)
    post(c, "/api/v1/auth/login", {"login": u.login, "password": u.password})
    for _ in range(4):
        assert post(c, "/api/v1/auth/mfa/verify", {"code": "000000"}).status_code == 400
    c = client(app)
    assert post(c, "/api/v1/auth/login", {"login": u.login, "password": u.password}).status_code == 200
    r = post(c, "/api/v1/auth/mfa/verify", {"code": "000000"})
    assert r.status_code == 401 and r.json()["error"] == "locked"
    assert post(client(app), "/api/v1/auth/login", {"login": u.login, "password": u.password}).status_code == 401


# ---------------------------------------------------------------------------
# 역할 4종 × API 허용·거부 표
# ---------------------------------------------------------------------------
READ_ALL = ["/api/v1/me", "/api/v1/me/sessions", "/api/v1/departments", "/api/v1/assets", "/api/v1/events",
            "/api/v1/vulnerabilities"]
ADMIN_ONLY_GET = ["/api/v1/admin/users", "/docs", "/openapi.json"]


@pytest.mark.parametrize("role", ["ADMIN", "ANALYST", "MANAGER", "DEPT_USER", "NONE"])
def test_role_matrix(env, adb, role):
    app, _ = env
    if role == "NONE":
        c = client(app)
        for p in READ_ALL + ADMIN_ONLY_GET:
            assert c.get(p).status_code == 401, p
        assert post(c, "/api/v1/admin/users/1/unlock").status_code == 401
        return
    u = mkuser(adb, app, role, DEPT if role == "DEPT_USER" else None)
    c = login_full(app, adb, u)
    for p in READ_ALL:
        assert c.get(p).status_code == 200, (role, p)
    target = mkuser(adb, app, "MANAGER")
    writes = [
        ("POST", "/api/v1/admin/users", {"login_name": "n" + secrets.token_hex(5), "display_name": "새 사람",
                                        "role": "MANAGER", "temporary_password": "Temp-" + secrets.token_urlsafe(10)}, 201),
        ("PATCH", f"/api/v1/admin/users/{target.uid}", {"display_name": "바뀐 이름"}, 200),
        ("POST", f"/api/v1/admin/users/{target.uid}/unlock", None, 200),
        ("POST", f"/api/v1/admin/users/{target.uid}/reset-mfa", None, 200),
        ("POST", f"/api/v1/admin/users/{target.uid}/reset-password", {"temporary_password": "Temp-" + secrets.token_urlsafe(10)}, 200),
        ("POST", f"/api/v1/admin/users/{target.uid}/deactivate", None, 200),
        ("POST", f"/api/v1/admin/users/{target.uid}/activate", None, 200),
    ]
    for p in ADMIN_ONLY_GET:
        assert c.get(p).status_code == (200 if role == "ADMIN" else 403), (role, p)
    tok = csrf(c)
    for method, p, body, ok in writes:
        if p.endswith(("/admin/users", "/reset-mfa", "/reset-password")):    # V057: 직전 재확인
            assert post(c, "/api/v1/auth/reauth", {"password": u.password}, token=tok).status_code == 200
        r = c.request(method, p, json=body, headers={"X-CSRF-Token": tok})
        assert r.status_code == (ok if role == "ADMIN" else 403), (role, method, p, r.text)


def test_admin_docs_no_external_assets(env, adb):
    app, _ = env
    c = login_full(app, adb, mkuser(adb, app, "ADMIN"))
    html = c.get("/docs").text
    assert "/api/v1/auth/login" in html and "/api/v1/admin/users" in html
    for bad in ("http://", "https://cdn", "jsdelivr", "unpkg", "<script"):
        assert bad not in html, bad
    spec = c.get("/openapi.json").json()
    assert "/api/v1/events" in spec["paths"]


# ---------------------------------------------------------------------------
# IDOR · IP 비노출 · 부서 범위
# ---------------------------------------------------------------------------
def test_dept_user_scope_idor_and_no_ip(env, adb):
    app, _ = env
    dept = login_full(app, adb, mkuser(adb, app, "DEPT_USER", DEPT))
    ana = login_full(app, adb, mkuser(adb, app, "ANALYST"))
    other_asset = sql1(adb, "SELECT asset_id FROM assets WHERE department = %s AND ip_address IS NOT NULL LIMIT 1", (OTHER_DEPT,))[0]
    own_asset = sql1(adb, "SELECT asset_id FROM assets WHERE department = %s AND ip_address IS NOT NULL LIMIT 1", (DEPT,))[0]
    other_event = sql1(adb, "SELECT e.event_id FROM security_events e JOIN assets a USING (asset_id) "
                            "WHERE a.department = %s LIMIT 1", (OTHER_DEPT,))[0]
    # 다른 부서 번호를 직접 넣어도 없음과 같다
    assert dept.get(f"/api/v1/assets/{other_asset}").status_code == 404
    assert dept.get(f"/api/v1/assets/{other_asset}/vulnerabilities").status_code == 404
    assert dept.get(f"/api/v1/events/{other_event}").status_code == 404
    r = dept.get("/api/v1/events", params={"asset_id": other_asset, "kind": "all"})
    assert r.status_code == 200 and r.json()["total"] == 0
    r = dept.get("/api/v1/assets", params={"department": OTHER_DEPT})
    assert r.json()["total"] == 0
    # 목록은 자기 부서만, IP 는 없음
    items = dept.get("/api/v1/assets", params={"page_size": 100}).json()["items"]
    assert items and {i["department"] for i in items} == {DEPT}
    assert all(i["ip_address"] is None for i in items)
    assert dept.get(f"/api/v1/assets/{own_asset}").json()["ip_address"] is None
    ev = dept.get("/api/v1/events", params={"page_size": 100, "kind": "all"}).json()["items"]   # 3-1: 기본은 실제만(시드는 예시)
    assert ev and {e["department"] for e in ev} == {DEPT}
    # 분석가는 다른 부서도·IP 도 보임
    assert ana.get(f"/api/v1/assets/{other_asset}").json()["ip_address"] is not None
    assert ana.get(f"/api/v1/events/{other_event}").status_code == 200


def test_dept_user_vulnerabilities_only_linked_to_own_assets(env, adb):
    app, _ = env
    dept = login_full(app, adb, mkuser(adb, app, "DEPT_USER", DEPT))
    mgr = login_full(app, adb, mkuser(adb, app, "MANAGER"))
    allowed = {r[0] for r in _rows(adb, """
        SELECT av.vuln_id FROM asset_vulnerabilities av JOIN assets a USING (asset_id) WHERE a.department = %s
        UNION SELECT e.vuln_id FROM security_events e JOIN assets a USING (asset_id) WHERE a.department = %s AND e.vuln_id IS NOT NULL""",
        (DEPT, DEPT))}
    got = {v["vuln_id"] for v in dept.get("/api/v1/vulnerabilities", params={"page_size": 100}).json()["items"]}
    assert got <= allowed
    total = sql1(adb, "SELECT count(*) FROM vulnerabilities")[0]
    assert mgr.get("/api/v1/vulnerabilities", params={"page_size": 100}).json()["total"] == total
    assert len(got) < total, "부서 담당자는 전체 목록을 보지 못함"


def _rows(adb, q, args=()):
    with adb.cursor() as cur:
        cur.execute(q, args)
        return cur.fetchall()


def test_pagination_limits(env, adb):
    app, _ = env
    c = login_full(app, adb, mkuser(adb, app, "MANAGER"))
    r = c.get("/api/v1/events", params={"page_size": 100, "page": 2})
    assert r.status_code == 200 and len(r.json()["items"]) <= 100
    for bad in ({"page_size": 101}, {"page_size": 0}, {"page": 0}, {"page": 10_001}):
        assert c.get("/api/v1/events", params=bad).status_code == 422, bad


# ---------------------------------------------------------------------------
# CSRF · Host · 크기 · 주입 · 오류에 내부 정보 없음 · 보안 헤더
# ---------------------------------------------------------------------------
def test_csrf_required_for_writes(env, adb):
    app, _ = env
    u = mkuser(adb, app, "MANAGER")
    c = client(app)
    body = {"login": u.login, "password": u.password}
    assert c.post("/api/v1/auth/login", json=body).status_code == 403, "토큰 없음"
    assert c.post("/api/v1/auth/login", json=body, headers={"X-CSRF-Token": security.new_token()}).status_code == 403
    tok = csrf(c)
    assert c.post("/api/v1/auth/login", json=body, headers={"X-CSRF-Token": tok, "Origin": "https://evil.example"}).status_code == 403
    assert c.post("/api/v1/auth/login", json=body, headers={"X-CSRF-Token": tok, "Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert c.post("/api/v1/auth/login", json=body, headers={"X-CSRF-Token": tok, "Origin": BASE}).status_code == 200
    # 로그인 뒤에는 세션에 묶인 토큰만(로그인 전 토큰은 더 이상 안 됨)
    assert c.post("/api/v1/auth/logout", headers={"X-CSRF-Token": tok}).status_code == 403
    assert post(c, "/api/v1/auth/logout").status_code == 200
    # 다른 사용자의 세션 토큰으로 만든 CSRF 값은 통하지 않는다
    a = login_full(app, adb, mkuser(adb, app, "MANAGER"))
    b = login_full(app, adb, mkuser(adb, app, "MANAGER"))
    assert a.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf(b)}).status_code == 403
    # HTML 폼도 같은 규칙
    assert client(app).post("/login", data={"login": u.login, "password": u.password}).status_code == 403


def test_bad_host_rejected(env):
    app, _ = env
    for host in ("evil.example", "localhost", "127.0.0.1:8443", "localhost:8443.evil.example", "LOCALHOST:8443x", ""):
        r = client(app).get("/healthz", headers={"Host": host})
        assert r.status_code == 400 and (not host or host not in r.text), host
    assert client(app).get("/healthz").json() == {"status": "ok"}


def test_body_size_limit(env, adb):
    app, _ = env
    c = client(app)
    tok = csrf(c)
    r = c.post("/api/v1/auth/login", content=b"{" + b" " * 70_000 + b"}", headers={"X-CSRF-Token": tok,
                                                                                   "content-type": "application/json"})
    assert r.status_code == 413
    r = c.post("/api/v1/auth/login", json={"login": "x" * 300, "password": "y"}, headers={"X-CSRF-Token": tok})
    assert r.status_code == 422


INJECTIONS = ["' OR '1'='1", "'; DROP TABLE app_users; --", "\" OR 1=1 --", "1; SELECT pg_sleep(5)",
              "admin'--", "%' OR 1=1 --", "\\x00", "개발팀' OR department <> '"]


def test_sql_injection_strings_are_just_data(env, adb):
    app, _ = env
    for s in INJECTIONS:
        r = post(client(app), "/api/v1/auth/login", {"login": s, "password": s})
        assert r.status_code in (401, 422), s
    dept = login_full(app, adb, mkuser(adb, app, "DEPT_USER", DEPT))
    for s in INJECTIONS:
        r = dept.get("/api/v1/assets", params={"department": s[:50]})
        assert r.status_code == 200 and r.json()["total"] == 0, s
        r = dept.get("/api/v1/events", params={"event_type": s[:30]})
        assert r.status_code == 200 and r.json()["total"] == 0, s
    for p in ("/api/v1/assets/1%20OR%201=1", "/api/v1/events/1;DROP"):
        assert dept.get(p).status_code == 422
    assert sql1(adb, "SELECT count(*) FROM app_users")[0] > 0


def test_errors_do_not_leak_internals(env, adb):
    app, _ = env
    c = client(app)
    secret_pw = "Leak-Check-" + secrets.token_hex(6)
    r = post(c, "/api/v1/auth/login", {"login": "x" * 201, "password": secret_pw})
    assert r.status_code == 422 and secret_pw not in r.text and "input" not in r.json()["fields"][0]
    adm_u = mkuser(adb, app, "ADMIN")
    adm = login_full(app, adb, adm_u)
    dup = mkuser(adb, app, "MANAGER")
    assert post(adm, "/api/v1/auth/reauth", {"password": adm_u.password}).status_code == 200
    r = post(adm, "/api/v1/admin/users", {"login_name": dup.login, "display_name": "x", "role": "MANAGER",
                                          "temporary_password": "Temp-" + secrets.token_urlsafe(10)})
    assert r.status_code == 409
    r2 = post(adm, "/api/v1/admin/users", {"login_name": "n" + secrets.token_hex(4), "display_name": "x", "role": "DEPT_USER",
                                           "department": "없는부서", "temporary_password": "Temp-" + secrets.token_urlsafe(10)})
    assert r2.status_code == 400
    for resp in (r, r2, c.get("/nope"), c.get("/api/v1/nope")):
        t = resp.text.lower()
        for word in ("traceback", "psycopg", "sqlstate", "detail", "app_users", "violates", "constraint", "insert into", dup.login):
            assert word not in t, (word, resp.text)


def test_security_headers(env, adb):
    app, _ = env
    c = client(app)
    for r in (c.get("/login"), c.get("/healthz"), c.get("/api/v1/me")):
        h = r.headers
        assert "frame-ancestors 'none'" in h["content-security-policy"] and "script-src" not in h["content-security-policy"]
        assert h["x-content-type-options"] == "nosniff" and h["cache-control"] == "no-store"
        assert "server" not in h and "strict-transport-security" not in h
    assert c.get("/static/app.css").headers["cache-control"].startswith("public")


def test_password_policy_and_change_flow(env, adb):
    app, _ = env
    u = mkuser(adb, app, "MANAGER", must_change=True)
    c = client(app)
    r = post(c, "/api/v1/auth/login", {"login": u.login, "password": u.password})
    assert r.json()["must_change_password"] is True
    assert c.get("/api/v1/assets").json()["error"] == "password_change_required"
    other = login_full(app, adb, mkuser(adb, app, "MANAGER"))
    for bad in ("short", "password1234!", u.login + "-Abc-123", "Qwer1234Asdf"):
        r = post(c, "/api/v1/me/password", {"current_password": u.password, "new_password": bad})
        assert r.status_code == 400 and r.json()["error"] == "password_rejected", bad
    new = "Fresh-" + secrets.token_urlsafe(12)
    before = sid(c)
    r = post(c, "/api/v1/me/password", {"current_password": u.password, "new_password": new})
    assert r.status_code == 200 and sid(c) != before
    assert c.get("/api/v1/assets").status_code == 200
    assert other.get("/api/v1/me").status_code == 200, "다른 사용자 세션과는 무관"
    phc = sql1(adb, "SELECT password_hash FROM app_users WHERE user_id = %s", (u.uid,))[0]
    assert phc.startswith("$argon2id-sha256$") and new not in phc


def test_reauth_failures_lock_and_end_that_session(env, adb):
    app, _ = env
    u = mkuser(adb, app, "MANAGER")
    stolen, mine = login_full(app, adb, u), login_full(app, adb, u)
    for i in range(4):
        r = post(stolen, "/api/v1/me/password", {"current_password": f"guess-{i}-xxxxxx", "new_password": "N-" + secrets.token_hex(8)})
        assert r.status_code == 400
    r = post(stolen, "/api/v1/me/password", {"current_password": "guess-5-xxxxxx", "new_password": "N-" + secrets.token_hex(8)})
    assert r.status_code == 401 and r.json()["error"] == "locked"
    assert stolen.get("/api/v1/me").status_code == 401
    assert mine.get("/api/v1/me").status_code == 200
    r = post(mine, "/api/v1/me/password", {"current_password": u.password, "new_password": "N-" + secrets.token_urlsafe(12)})
    assert r.status_code == 400, "잠긴 동안 변경 거부"


def test_my_sessions_list_and_revoke(env, adb):
    app, _ = env
    u = mkuser(adb, app, "MANAGER")
    a, b = login_full(app, adb, u), login_full(app, adb, u)
    items = a.get("/api/v1/me/sessions").json()["items"]
    assert len(items) == 2 and sum(i["is_current"] for i in items) == 1
    other_sid = next(i["session_id"] for i in items if not i["is_current"])
    assert post(a, f"/api/v1/me/sessions/{other_sid}/revoke").status_code == 200
    assert b.get("/api/v1/me").status_code == 401
    stranger = login_full(app, adb, mkuser(adb, app, "MANAGER"))
    mine = a.get("/api/v1/me/sessions").json()["items"][0]["session_id"]
    assert post(stranger, f"/api/v1/me/sessions/{mine}/revoke").status_code == 404, "남의 세션"


def test_admin_last_admin_and_deactivate_revokes(env, adb):
    app, _ = env
    with adb.cursor() as cur:
        cur.execute("SELECT user_id FROM app_users WHERE role = 'ADMIN' AND is_active")
        others = [r[0] for r in cur.fetchall()]
        cur.execute("UPDATE app_users SET is_active = false WHERE user_id = ANY(%s)", (others,))
    try:
        u = mkuser(adb, app, "ADMIN")
        c = login_full(app, adb, u)
        r = post(c, f"/api/v1/admin/users/{u.uid}/deactivate")
        assert r.status_code == 409 and r.json()["error"] == "self_action"      # V057: 자기 자신이 먼저 걸림
        r = c.patch(f"/api/v1/admin/users/{u.uid}", json={"role": "ANALYST"}, headers={"X-CSRF-Token": csrf(c)})
        assert r.status_code == 409
        victim = mkuser(adb, app, "DEPT_USER", DEPT)
        vc = login_full(app, adb, victim)
        assert post(c, f"/api/v1/admin/users/{victim.uid}/deactivate").status_code == 200
        assert vc.get("/api/v1/me").status_code == 401
        users = c.get("/api/v1/admin/users").json()["items"]
        assert all("password_hash" not in x for x in users)
        r = post(c, "/api/v1/admin/users", {"login_name": "n" + secrets.token_hex(4), "display_name": "새", "role": "MANAGER",
                                            "temporary_password": "password1234!"})
        assert r.status_code == 400 and r.json()["error"] == "password_rejected"
    finally:
        with adb.cursor() as cur:
            cur.execute("UPDATE app_users SET is_active = true WHERE user_id = ANY(%s)", (others,))


# ---------------------------------------------------------------------------
# 동시 요청 신원 · 비밀값 노출 경로
# ---------------------------------------------------------------------------
def test_concurrent_users_identity_does_not_mix(env, adb):
    app, _ = env
    users = [mkuser(adb, app, "DEPT_USER", DEPT), mkuser(adb, app, "DEPT_USER", OTHER_DEPT),
             mkuser(adb, app, "DEPT_USER", "영업팀"), mkuser(adb, app, "MANAGER")]
    clients = [login_full(app, adb, u) for u in users]
    errors = []

    def worker(u, c):
        try:
            for _ in range(15):
                me = c.get("/api/v1/me").json()
                if me["user_id"] != u.uid:
                    errors.append(("me", u.uid, me["user_id"]))
                items = c.get("/api/v1/assets", params={"page_size": 100}).json()["items"]
                depts = {i["department"] for i in items}
                if u.dept and depts != {u.dept}:
                    errors.append(("assets", u.dept, depts))
                if u.dept and any(i["ip_address"] for i in items):
                    errors.append(("ip", u.dept))
        except Exception as e:  # noqa: BLE001
            errors.append(("exc", type(e).__name__))

    ts = [threading.Thread(target=worker, args=(u, c)) for u, c in zip(users, clients)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout=120)
    assert not errors, errors[:5]


def test_tokens_not_visible_in_pg_stat_activity_or_logs(env, adb, caplog):
    app, _ = env
    caplog.set_level("DEBUG")
    u = mkuser(adb, app, "ANALYST")
    c = login_full(app, adb, u)
    c.get("/api/v1/assets")
    c.get("/api/v1/me/sessions")
    tokens = [sid(c), u.password, u.login]
    rows = _rows(adb, "SELECT usename, coalesce(query, '') FROM pg_stat_activity WHERE application_name = 'security_db_api'")
    assert rows, "API 연결이 보여야 함"
    joined = "\n".join(q for _, q in rows)
    assert {r[0] for r in rows} <= {"svc_api", "svc_auth"}
    assert sid(c) not in joined and u.password not in joined
    # 트랜잭션 도중(다른 svc_api 연결이 볼 수 있는 순간)에도 SQL 원문에는 $1 만 — 앱과 같은 풀·같은 실행 경로
    for pool, sql in ((app.state.db.api, "SELECT set_config('app.session', %s, true)"),
                      (app.state.db.auth, "SELECT fn_auth_touch(%s)")):
        with pool.connection() as conn:
            conn.execute(sql, (sid(c),))
            pid = conn.info.backend_pid
            q = sql1(adb, "SELECT query, state FROM pg_stat_activity WHERE pid = %s", (pid,))
            assert sid(c) not in q[0] and "$1" in q[0], q
            conn.rollback()
    assert all(t not in caplog.text for t in tokens[:2]), "로그에 토큰·비밀번호 없음"
    assert "set_config" not in caplog.text
    ev = _rows(adb, "SELECT coalesce(detail::text, '') FROM auth_events WHERE user_id = %s", (u.uid,))
    assert all(sid(c) not in d and u.password not in d for (d,) in ev)


def test_connection_returned_without_identity(env, adb):
    app, _ = env
    c = login_full(app, adb, mkuser(adb, app, "MANAGER"))
    for _ in range(3):
        c.get("/api/v1/assets")
    pool = app.state.db.api
    with pool.connection() as conn:
        assert conn.execute("SELECT coalesce(current_setting('app.session', true), '')").fetchone()[0] == ""
        assert conn.execute("SELECT count(*) FROM assets").fetchone()[0] == 0, "신원 없는 연결은 0건"
        conn.rollback()


# ---------------------------------------------------------------------------
# HTML 화면(최소)
# ---------------------------------------------------------------------------
def test_html_login_mfa_pages(env, adb):
    app, _ = env
    u = mkuser(adb, app, "ADMIN", mfa=False)
    c = client(app)
    r = c.get("/login")
    assert r.status_code == 200 and 'name="csrf"' in r.text
    tok = r.text.split('name="csrf" value="', 1)[1].split('"', 1)[0]
    r = c.post("/login", data={"login": u.login, "password": u.password, "csrf": tok}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/mfa"
    r = c.get("/mfa")
    assert "등록 시작" in r.text
    tok = r.text.split('name="csrf" value="', 1)[1].split('"', 1)[0]
    r = c.post("/mfa/enroll", data={"csrf": tok})
    assert r.status_code == 200 and "<svg" in r.text and "<script" not in r.text
    manual = r.text.split('class="secret">', 1)[1].split("<", 1)[0]
    secret = base64.b32decode(manual + "=" * (-len(manual) % 8))
    r = c.post("/mfa/enroll/confirm", data={"csrf": tok, "code": security.totp_at(secret, int(time.time() // 30))})
    assert r.status_code == 200 and r.text.count("<li><code>") == 10
    r = c.get("/me")
    assert r.status_code == 200 and u.login in r.text
    tok = r.text.split('name="csrf" value="', 1)[1].split('"', 1)[0]
    r = c.post("/logout", data={"csrf": tok}, follow_redirects=False)
    assert r.status_code == 303 and c.get("/me", follow_redirects=False).headers["location"] == "/login"


# ---------------------------------------------------------------------------
# 3-3A: 결과값·비밀키가 어디에도 남지 않는다 — DB 서버 로그·pg_stat_activity·감사 로그·인증 기록·API 로그
# ---------------------------------------------------------------------------
def _server_log(adb) -> str:
    """시험 클러스터의 서버 로그. 클라우드는 데이터 폴더의 server.log, 맥·CI 는 db-test 컨테이너의 docker logs."""
    import subprocess
    try:
        return sql1(adb, "SELECT convert_from(pg_read_binary_file('server.log'), 'UTF8')")[0]
    except psycopg2.errors.UndefinedFile:
        r = subprocess.run(["docker", "logs", "security-db-postgres-test"], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, "db-test 로그를 읽을 수 없음"
        return r.stdout + r.stderr


def test_login_secrets_leave_no_trace(env, adb, caplog):
    import psycopg
    app, _ = env
    u = mkuser(adb, app, "ADMIN")
    new_pw = "Trace-" + secrets.token_urlsafe(12)
    wrong_pw = "Wrong-" + secrets.token_urlsafe(12)
    salt = base64.b64decode(sql1(adb, "SELECT password_hash FROM app_users WHERE user_id = %s", (u.uid,))[0].split("$")[4] + "==")
    proof, wrong = passwords.derive(u.password, salt), passwords.derive(wrong_pw, salt)
    seen, stop = set(), threading.Event()

    def sample():
        c = _connect(API_SCRATCH_DB)
        c.autocommit = True
        with c.cursor() as cur:
            while not stop.is_set():
                cur.execute("SELECT query FROM pg_stat_activity WHERE usename = 'svc_auth'")
                seen.update(q for (q,) in cur.fetchall())
                time.sleep(0.002)
        c.close()
    th = threading.Thread(target=sample)
    th.start()
    try:
        with caplog.at_level("DEBUG"):
            assert post(client(app), "/api/v1/auth/login", {"login": u.login, "password": wrong_pw}).status_code == 401
            c = login_full(app, adb, u)
            assert post(c, "/api/v1/auth/reauth", {"password": u.password}).status_code == 200
            assert post(c, "/api/v1/me/password", {"current_password": u.password, "new_password": new_pw}).status_code == 200
            # 일부러 오류를 낸다: 결과값·비밀키를 인자로 준 문장이 DB 에서 실패
            for q, args in (("SELECT fn_auth_login_begin(%s, %s, NULL, NULL)", (u.login, proof)),
                            ("SELECT fn_auth_mfa_code_begin(%s, %s, '000000', NULL)", (sid(c), u.secret))):
                with pytest.raises(psycopg.errors.InvalidTransactionState):
                    with app.state.db.auth_tx() as cur:
                        cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                        cur.execute(q, args)
            # 느린 문장 로그가 켜져 있어도(모든 문장) 인자는 적히지 않는다 — log_parameter_max_length = 0
            with psycopg.connect("dbname=" + API_SCRATCH_DB) as pc:
                pc.execute("SET log_min_duration_statement = 0")
                pc.execute("SELECT fn_auth_login_begin(%s, %s, NULL, NULL)", ("trace-marker-user", proof))
                pc.execute("SELECT fn_auth_mfa_state(%s)", (sid(c),))
    finally:
        stop.set()
        th.join()
    log = _server_log(adb)
    markers = ("READ COMMITTED", "fn_auth_login_begin($1, $2", "fn_auth_mfa_state($1")
    assert [m for m in markers if m not in log] == [], "로그를 제대로 읽고 있는지"
    # 2 ms 마다 엿보므로 짧은 문장 하나는 놓칠 수 있다(12-31 실제로 실패) → 로그인 계정의 함수 호출이 하나라도 보이면 된다
    assert any("fn_auth_" in q for q in seen), "pg_stat_activity 를 제대로 보고 있는지"
    db_text = "".join(str(sql1(adb, f"SELECT coalesce(string_agg(t::text, ' '), '') FROM {tb} t")[0])
                      for tb in ("audit_log", "auth_events", "app_auth_attempts", "app_users", "app_user_mfa", "app_sessions", "alert_log"))
    places = {"서버 로그": log, "pg_stat_activity": "\n".join(seen), "DB 표": db_text, "API 로그": caplog.text}
    raws = {"결과값": proof, "틀린 결과값": wrong, "새 결과값": None, "비밀키": u.secret}
    salt2 = base64.b64decode(sql1(adb, "SELECT password_hash FROM app_users WHERE user_id = %s", (u.uid,))[0].split("$")[4] + "==")
    raws["새 결과값"] = passwords.derive(new_pw, salt2)
    needles = {k + f: s for k, b in raws.items() for f, s in (
        ("(hex)", b.hex()), ("(base64)", base64.b64encode(b).decode().rstrip("=")), ("(repr)", repr(b)[2:-1]),
        ("(base32)", base64.b32encode(b).decode().rstrip("=")))}
    needles |= {"비밀번호": u.password, "틀린 비밀번호": wrong_pw, "새 비밀번호": new_pw, "세션 토큰": sid(c)}
    found = [(p, k) for p, text in places.items() for k, s in needles.items() if s.lower() in text.lower()]
    assert found == [], "비밀값이 남은 곳(값은 적지 않음)"


# ---------------------------------------------------------------------------
# 첫 관리자·복구 스크립트(scripts/api_admin.py) — 테스트 클러스터의 API 스크래치 DB 로
# ---------------------------------------------------------------------------
def _admin_script(args, stdin=""):
    import os
    import subprocess
    env = os.environ.copy()
    env["PGDATABASE"] = API_SCRATCH_DB
    return subprocess.run([sys.executable, str(PROJECT_ROOT / "scripts" / "api_admin.py"), *args], input=stdin,
                          capture_output=True, text=True, env=env, timeout=120)


def test_api_admin_script_create_and_recover(env, adb):
    app, _ = env
    login, pw = "boot" + secrets.token_hex(4), "Boot-" + secrets.token_urlsafe(14)
    r = _admin_script(["create-admin", "--login", login, "--name", "첫 관리자", "--password-stdin"], pw + "\n")
    assert r.returncode != 0 and "이미 활성 관리자" in r.stderr, "활성 관리자가 있으면 확인 플래그 필요"
    r = _admin_script(["create-admin", "--login", login, "--name", "첫 관리자", "--additional", "--password-stdin"],
                      "password1234!\n")
    assert r.returncode != 0 and "거부" in r.stderr
    r = _admin_script(["create-admin", "--login", login, "--name", "첫 관리자", "--additional", "--password-stdin"], pw + "\n")
    assert r.returncode == 0, r.stderr
    assert pw not in r.stdout + r.stderr
    uid = sql1(adb, "SELECT user_id FROM app_users WHERE login_name = %s AND role = 'ADMIN'", (login,))[0]
    c = client(app)
    body = post(c, "/api/v1/auth/login", {"login": login, "password": pw}).json()
    assert body["mfa_required"] is True and body["mfa_enabled"] is False, "첫 로그인 → 2단계 등록"
    # 잠김 + 기기 분실 → 스크립트로 복구, 세션 끊김
    sql1(adb, "INSERT INTO app_login_state (user_id, locked_until) VALUES (%s, now() + interval '15 minutes') "
              "ON CONFLICT (user_id) DO UPDATE SET locked_until = EXCLUDED.locked_until RETURNING 1", (uid,))
    new = "Again-" + secrets.token_urlsafe(14)
    r = _admin_script(["recover", "--login", login, "--password", "--unlock", "--reset-mfa", "--password-stdin"], new + "\n")
    assert r.returncode == 0, r.stderr
    assert c.get("/api/v1/me").status_code == 401
    assert post(client(app), "/api/v1/auth/login", {"login": login, "password": new}).status_code == 200
    kinds = [k for (k,) in _rows(adb, "SELECT event_type FROM auth_events WHERE user_id = %s AND detail->>'via' = 'api_admin.py' "
                                      "ORDER BY event_id", (uid,))]
    assert kinds == ["USER_CREATE", "PASSWORD_RESET", "MFA_RESET", "UNLOCK"]
    assert all(new not in d and pw not in d for (d,) in _rows(adb, "SELECT coalesce(detail::text,'') FROM auth_events"))
    r = _admin_script(["status"])
    assert r.returncode == 0 and login in r.stdout and "$argon2" not in r.stdout
    r = _admin_script(["recover", "--login", login])
    assert r.returncode != 0

"""
3-3A — 지금 쓰는 계정이 V065 뒤에도 그대로 로그인되는가. V064 까지만 적용한 DB 에 옛 방식으로 사용자를 만들고 V065·V066 으로 옮긴다.

순서대로 한 번에(모듈 픽스처): V064 DB → 사용자·2단계·복구 코드·세션 → 일부러 실패시키기(전부 되돌아가는지) → 옮기기
→ 확인값 채우기 전/후 → 진짜 API 로 로그인.
"""
import base64
import hashlib
import os
import secrets
import shutil
import subprocess
import sys

import psycopg2
import pytest
from psycopg2 import sql

from conftest import MAINT_DB, PROJECT_ROOT, UPGRADE_SCRATCH_DB, _assert_test_cluster, _connect, _drop_scratch, _migrate_up, _provision
from test_api import BASE, client, next_code, post, U

sys.path.insert(0, str(PROJECT_ROOT / "api"))
from argon2 import PasswordHasher  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import config as api_config  # noqa: E402
from app import security  # noqa: E402
from app.main import create_app  # noqa: E402

RECOVERY = "ABCDE-12345"


def _snapshot(cur):
    """되돌아갔는지 비교할 것: 해시·제약·함수·스키마·확장·적용 기록·auth_events 기본값."""
    out = {}
    for k, q in {
        "users": "SELECT md5(string_agg(u::text, '|' ORDER BY user_id)) FROM app_users u",
        "mfa": "SELECT md5(string_agg(m::text, '|' ORDER BY user_id)) FROM app_user_mfa m",
        "sessions": "SELECT md5(string_agg(s::text, '|' ORDER BY session_id)) FROM app_sessions s",
        "audit": "SELECT count(*) || ':' || coalesce(max(audit_id), 0) FROM audit_log",
        "funcs": "SELECT md5(string_agg(p.oid::regprocedure::text || md5(p.prosrc) || coalesce(p.proacl::text, ''), '|' ORDER BY p.oid)) "
                 "FROM pg_proc p WHERE p.proname LIKE 'fn\\_%'",
        "tables": "SELECT md5(string_agg(oid::regclass::text || coalesce(relacl::text, ''), '|' ORDER BY oid)) FROM pg_class "
                  "WHERE relnamespace = 'public'::regnamespace AND relkind = 'r'",
        "cons": "SELECT md5(string_agg(pg_get_constraintdef(oid), '|' ORDER BY oid)) FROM pg_constraint",
        "pol": "SELECT md5(string_agg(polname, '|' ORDER BY oid)) FROM pg_policy",
        "ns": "SELECT string_agg(nspname, ',' ORDER BY nspname) FROM pg_namespace WHERE nspname !~ '^pg_(toast_)?temp'",
        "ext": "SELECT string_agg(extname, ',' ORDER BY extname) FROM pg_extension",
        "ver": "SELECT max(version) FROM schema_migrations",
    }.items():
        cur.execute(q)
        out[k] = cur.fetchone()[0]
    return out


def _fill(tmp, *args):
    env = {**os.environ, "PGDATABASE": UPGRADE_SCRATCH_DB}
    return subprocess.run([sys.executable, str(PROJECT_ROOT / "scripts" / "fill_mfa_verifier.py"), "--key-file", str(tmp / "mfa"), *args],
                          capture_output=True, text=True, env=env, timeout=60)


@pytest.fixture(scope="module")
def up(api_scratch_db, tmp_path_factory):
    _assert_test_cluster()
    _, pw = api_scratch_db
    tmp = tmp_path_factory.mktemp("upgrade")
    old_sql = tmp / "sql"
    old_sql.mkdir()
    for f in (PROJECT_ROOT / "sql").glob("V*.sql"):
        if int(f.name[1:4]) <= 64:
            shutil.copy(f, old_sql)
    _provision(UPGRADE_SCRATCH_DB, old_sql)
    # 마이그레이션이 svc_* role 을 다시 만지므로(클러스터 공용) API 시험의 임시 비밀번호를 다시 건다
    m = _connect(MAINT_DB)
    m.autocommit = True
    with m.cursor() as cur:
        for role, p in pw.items():
            cur.execute(sql.SQL("ALTER ROLE {} PASSWORD %s").format(sql.Identifier(role)), (p,))
    m.close()

    mfa_key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    (tmp / "mfa").write_text(f"1:{mfa_key}\n")
    (tmp / "hmac").write_text(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode() + "\n")
    (tmp / "pgpass").write_text("".join(f"localhost:5435:{UPGRADE_SCRATCH_DB}:{r}:{p}\n" for r, p in pw.items()))
    s = api_config.Settings(
        db_host=os.environ.get("PGHOST", "localhost"), db_port=int(os.environ.get("PGPORT", "5435")), db_name=UPGRADE_SCRATCH_DB,
        db_sslrootcert=os.environ.get("PGSSLROOTCERT", str(PROJECT_ROOT / "deploy/certs/ca.crt")),
        pgpass_file=str(tmp / "pgpass"), mfa_key_file=str(tmp / "mfa"), hmac_key_file=str(tmp / "hmac"),
        allowed_hosts=("localhost:8443",), origin=BASE, pool_max=4)
    keys = security.Keys(api_config.load_mfa_keys(s.mfa_key_file), api_config.load_raw_key(s.hmac_key_file))

    c = _connect(UPGRADE_SCRATCH_DB)
    c.autocommit = True
    cur = c.cursor()
    ph = PasswordHasher()                                       # V064 까지의 API 가 쓰던 것 그대로
    users, live = {}, {}
    for key, role, mfa in (("admin", "ADMIN", True), ("mgr", "MANAGER", False), ("tmp", "MANAGER", False)):
        password = "Old-" + secrets.token_urlsafe(12)
        login = f"old_{key}_{secrets.token_hex(3)}"
        cur.execute("INSERT INTO app_users (login_name, display_name, password_hash, role, must_change_password) "
                    "VALUES (%s, '옛 사용자', %s, %s, %s) RETURNING user_id", (login, ph.hash(password), role, key == "tmp"))
        uid = cur.fetchone()[0]
        secret = security.new_totp_secret() if mfa else None
        if mfa:
            cur.execute("INSERT INTO app_user_mfa (user_id, secret_ciphertext, enabled_at) VALUES (%s, %s, now())",
                        (uid, keys.encrypt_totp(uid, secret)))
            cur.execute("INSERT INTO app_user_recovery_codes (user_id, code_hash) VALUES (%s, %s)",
                        (uid, hashlib.sha256(security.normalize_recovery(RECOVERY).encode()).digest()))
        users[key] = U(uid, login, password, role, None, secret)
        live[key] = secrets.token_urlsafe(32)
        cur.execute("INSERT INTO app_sessions (token_hash, user_id, expires_at, mfa_verified_at) VALUES (%s, %s, now() + interval '8 hours', "
                    "CASE WHEN %s THEN now() END)", (hashlib.sha256(live[key].encode()).digest(), uid, mfa))
    old_proofs = {}
    cur.execute("SELECT user_id, split_part(password_hash, '$', 6) FROM app_users")
    old_proofs.update(cur.fetchall())

    # 1) 일부러 실패: (가) 예상과 다른 해시가 있음  (나) 맨 끝(COMMIT 직전)에서 오류
    fails = []
    cur.execute("INSERT INTO app_users (login_name, display_name, password_hash, role) VALUES ('odd_hash_user', 'x', %s, 'MANAGER')",
                (PasswordHasher(memory_cost=8192).hash("x"),))
    before = _snapshot(cur)
    r = _migrate_up(UPGRADE_SCRATCH_DB)
    fails.append((r, before, _snapshot(cur)))
    cur.execute("DELETE FROM app_users WHERE login_name = 'odd_hash_user'")
    bad_sql = tmp / "badsql"
    shutil.copytree(old_sql, bad_sql)
    body = (PROJECT_ROOT / "sql" / "V065__auth_verify_in_db.sql").read_text(encoding="utf-8")
    assert body.count("\nCOMMIT;") == 1
    (bad_sql / "V065__auth_verify_in_db.sql").write_text(body.replace("\nCOMMIT;", "\nSELECT 1 / 0;\nCOMMIT;"), encoding="utf-8")
    before = _snapshot(cur)
    r = _migrate_up(UPGRADE_SCRATCH_DB, bad_sql)
    fails.append((r, before, _snapshot(cur)))

    # 2) 진짜로 옮기기
    r = _migrate_up(UPGRADE_SCRATCH_DB)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    app = create_app(s)
    try:
        with TestClient(app, base_url=BASE):
            yield dict(app=app, cur=cur, conn=c, users=users, live=live, fails=fails, old_proofs=old_proofs, tmp=tmp, out=r.stdout + r.stderr)
    finally:
        c.close()
        if not os.environ.get("PYTEST_KEEP_DB"):
            _drop_scratch(UPGRADE_SCRATCH_DB)


def test_failed_migration_leaves_everything_as_it_was(up):
    for r, before, after in up["fails"]:
        assert r.returncode != 0
        assert before == after and before["ver"] == "064"
        assert "$argon2id$" not in r.stdout + r.stderr, "실패 메시지에 해시가 나오면 안 됨"
    assert "예상과 다른 사용자 1명" in up["fails"][0][0].stdout + up["fails"][0][0].stderr


def test_old_results_are_gone_and_audit_chain_is_intact(up):
    cur = up["cur"]
    cur.execute("SELECT user_id, password_hash FROM app_users")
    for uid, phc in cur.fetchall():
        assert phc.startswith("$argon2id-sha256$")
        raw = base64.b64decode(up["old_proofs"][uid] + "=")
        assert phc.endswith("$" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("="))
    cur.execute("SELECT coalesce(string_agg(s::text, ''), '') FROM pg_stats s WHERE tablename = 'app_users'")
    stats = cur.fetchone()[0]
    cur.execute("SELECT coalesce(string_agg(a::text, ''), '') FROM audit_log a")
    audit = cur.fetchone()[0]
    for p in up["old_proofs"].values():
        assert p not in stats and p not in audit and p not in up["out"], "옛 결과값이 통계·감사 로그·출력에 남음"
    cur.execute("SELECT count(*) FROM fn_verify_audit_chain()")
    assert cur.fetchone()[0] == 0


def test_running_sessions_survive(up):
    for key in ("admin", "mgr"):
        c = client(up["app"])
        c.cookies.set(security.SESSION_COOKIE, up["live"][key], domain="localhost.local", path="/")
        r = c.get("/api/v1/me", headers={"Cookie": f"{security.SESSION_COOKIE}={up['live'][key]}"})
        assert r.status_code == 200, key


def test_old_password_mfa_and_recovery_code_still_work(up):
    app, users, cur, tmp = up["app"], up["users"], up["cur"], up["tmp"]

    def login(u, password=None):
        c = client(app)
        return c, post(c, "/api/v1/auth/login", {"login": u.login, "password": password or u.password})
    # 2단계가 없는 사용자·임시 비밀번호 사용자
    assert login(users["mgr"], "Wrong-password-123")[1].status_code == 401
    assert login(users["mgr"])[1].status_code == 200
    c, r = login(users["tmp"])
    assert r.status_code == 200 and r.json()["must_change_password"] is True
    assert post(c, "/api/v1/me/password", {"current_password": users["tmp"].password,
                                           "new_password": "New-" + secrets.token_urlsafe(12)}).status_code == 200
    # 확인값을 채우기 전: 2단계 코드는 거부(횟수는 세지 않음)
    adm = users["admin"]
    c, r = login(adm)
    assert r.status_code == 200 and r.json()["mfa_required"] is True
    r = post(c, "/api/v1/auth/mfa/verify", {"code": next_code(up["conn"], adm)})
    assert r.status_code == 400 and "확인값" in r.json()["message"]
    cur.execute("SELECT count(*) FROM auth_events WHERE user_id = %s AND event_type = 'MFA_FAIL'", (adm.uid,))
    assert cur.fetchone()[0] == 0
    # 미리 보기는 바꾸지 않고, --apply 는 한 번 채우고, 다시 돌려도 그대로. 값은 출력하지 않는다
    p = _fill(tmp)
    cur.execute("SELECT count(*) FROM app_user_mfa WHERE secret_sha256 IS NOT NULL")
    assert p.returncode == 0 and "채울 것(미리 보기) 1건" in p.stdout and cur.fetchone()[0] == 0
    p2, p3 = _fill(tmp, "--apply"), _fill(tmp, "--apply")
    assert p2.returncode == p3.returncode == 0 and "채움 1건" in p2.stdout and "이미 있음 1건 · 채움 0건" in p3.stdout
    want = hashlib.sha256(adm.secret).digest()
    for p in (p, p2, p3):
        for v in (adm.secret, want):
            assert v.hex() not in p.stdout + p.stderr and base64.b32encode(v).decode().rstrip("=") not in p.stdout + p.stderr
    # 이제 옛 2단계 앱 코드로 로그인
    assert post(c, "/api/v1/auth/mfa/verify", {"code": next_code(up["conn"], adm)}).status_code == 200
    assert c.get("/api/v1/assets").status_code == 200
    # 옛 복구 코드도 한 번
    for expect in (200, 400):
        c, _ = login(adm)
        assert post(c, "/api/v1/auth/mfa/recovery", {"code": RECOVERY}).status_code == expect


def test_fill_script_changes_nothing_when_something_is_wrong(up):
    cur, tmp = up["cur"], up["tmp"]
    cur.execute("SELECT user_id, secret_ciphertext, secret_sha256 FROM app_user_mfa ORDER BY user_id")
    keep = cur.fetchall()
    cur.execute("UPDATE app_user_mfa SET secret_sha256 = NULL")
    cur.execute("INSERT INTO app_user_mfa (user_id, secret_ciphertext, enabled_at) VALUES (%s, %s, now())",
                (up["users"]["mgr"].uid, psycopg2.Binary(b"\x01" * 60)))        # 풀 수 없는 암호문
    r = _fill(tmp, "--apply")
    assert r.returncode != 0 and "아무것도 바꾸지 않았습니다" in r.stderr
    cur.execute("SELECT count(*) FROM app_user_mfa WHERE secret_sha256 IS NOT NULL")
    assert cur.fetchone()[0] == 0
    cur.execute("DELETE FROM app_user_mfa WHERE user_id = %s", (up["users"]["mgr"].uid,))
    cur.execute("UPDATE app_user_mfa SET secret_sha256 = sha256('다른 비밀키') WHERE user_id = %s", (keep[0][0],))
    r = _fill(tmp, "--apply")
    assert r.returncode != 0 and "암호문과 다름" in r.stdout

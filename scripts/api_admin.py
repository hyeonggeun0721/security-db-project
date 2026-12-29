"""
api_admin.py — API 서버의 첫 관리자 만들기·복구 (2-2B). 사용자가 맥에서 직접 실행한다.

  python scripts/api_admin.py status                                   # 관리자 목록(잠김·2단계·세션 수) — 비밀값 없음
  python scripts/api_admin.py create-admin --login <아이디> --name "<표시 이름>"
  python scripts/api_admin.py recover --login <아이디> --password      # 비밀번호 새로 정하기
  python scripts/api_admin.py recover --login <아이디> --reset-mfa     # 2단계 기기 분실 → 다음 로그인 때 다시 등록
  python scripts/api_admin.py recover --login <아이디> --unlock        # 5회 실패 잠금 해제
  python scripts/api_admin.py recover --login <아이디> --activate      # 비활성화된 관리자 다시 켜기
  (recover 의 옵션은 함께 쓸 수 있다. 모든 recover 는 그 사용자의 세션을 전부 끊는다.)

  - 비밀번호는 화면에 보이지 않게 두 번 입력받는다(getpass). 인자·환경변수로는 받지 않는다.
    --password-stdin 은 자동 시험용(표준입력 첫 줄) — 일회용 비밀번호에만.
  - 정책은 API 서버와 같은 코드(api/app/passwords.py): argon2id, 12자 이상, 흔한 비밀번호·아이디 포함 거부.
  - 접속: postgres 로 운영 DB(기본 localhost:5434, TLS verify-full). 비밀번호는 secrets/postgres_password →
    .env 의 POSTGRES_PASSWORD → 프롬프트 순. PGHOST/PGPORT/PGDATABASE 로 바꿀 수 있지만 5432·5433 은 거부.
  - 한 일은 auth_events 에 남는다(detail.via = 'api_admin.py', 비밀값 없음).
  - 처음 로그인하면 2단계 등록(QR) 화면으로 간다. 복구 코드 10개는 그때 한 번만 보인다.
"""
import argparse
import getpass
import json
import os
import sys
from pathlib import Path

import psycopg2

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "api"))
from app import passwords  # noqa: E402

VIA = {"via": "api_admin.py"}
FORBIDDEN_PORTS = {"5432": "Homebrew(옛 DB, 읽기 전용)", "5433": "다른 프로젝트(aegis-postgres)"}


def _env_file_value(key):
    p = ROOT / ".env"
    if not p.exists():
        return None
    for line in p.read_text(encoding="utf-8").splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip().strip('"').strip("'") or None
    return None


def connect():
    host = os.environ.get("PGHOST", "localhost")
    port = os.environ.get("PGPORT", "5434")
    if port in FORBIDDEN_PORTS:
        sys.exit(f"거부: 포트 {port} 은 {FORBIDDEN_PORTS[port]} — 운영은 5434")
    kw = dict(host=host, port=port, dbname=os.environ.get("PGDATABASE", "security_db"),
              user=os.environ.get("PGUSER", "postgres"),
              sslmode=os.environ.get("PGSSLMODE", "verify-full"),
              sslrootcert=os.environ.get("PGSSLROOTCERT", str(ROOT / "deploy" / "certs" / "ca.crt")),
              application_name="api_admin.py", connect_timeout=10)
    if not os.environ.get("PGPASSWORD"):
        f = ROOT / "secrets" / "postgres_password"
        pw = f.read_text(encoding="utf-8").strip() if f.exists() else _env_file_value("POSTGRES_PASSWORD")
        if not pw:
            pw = getpass.getpass(f"DB 관리자(postgres) 비밀번호 [{host}:{port}]: ")
        kw["password"] = pw
    try:
        conn = psycopg2.connect(**kw)
    except psycopg2.OperationalError as e:
        sys.exit(f"DB 접속 실패({host}:{port}): {str(e).splitlines()[0]}")
    return conn


def read_new_password(login, display, from_stdin):
    if from_stdin:
        pw = sys.stdin.readline().rstrip("\n")
    else:
        print(f"새 비밀번호 — {passwords.MIN_LEN}자 이상, 흔한 비밀번호·아이디·이름이 들어가면 거부. 화면에 보이지 않습니다.")
        pw = getpass.getpass("비밀번호: ")
        if pw != getpass.getpass("한 번 더: "):
            sys.exit("두 입력이 다릅니다 — 아무것도 바꾸지 않았습니다")
    err = passwords.policy_error(pw, login, display)
    if err:
        sys.exit(f"거부: {err} — 아무것도 바꾸지 않았습니다")
    return passwords.hash_password(pw)


def find_user(cur, login):
    cur.execute("SELECT user_id, display_name, role, is_active FROM app_users WHERE login_name = %s", (login,))
    row = cur.fetchone()
    if not row:
        sys.exit(f"'{login}' 사용자가 없습니다")
    return row


def event(cur, kind, uid, extra=None):
    cur.execute("SELECT fn_auth_event(%s, %s, NULL, NULL, NULL, %s::jsonb)", (kind, uid, json.dumps({**VIA, **(extra or {})})))


def revoke(cur, uid):
    cur.execute("UPDATE app_sessions SET revoked_at = now() WHERE user_id = %s AND revoked_at IS NULL", (uid,))
    return cur.rowcount


def cmd_status(conn, _a):
    with conn.cursor() as cur:
        cur.execute("""
            SELECT u.login_name, u.display_name, u.is_active,
                   (l.locked_until > now()) AS locked, m.enabled_at IS NOT NULL AS mfa,
                   (m.enabled_at IS NOT NULL AND m.secret_sha256 IS NULL) AS mfa_not_ready,
                   (SELECT count(*) FROM app_user_recovery_codes r WHERE r.user_id = u.user_id AND r.used_at IS NULL),
                   (SELECT count(*) FROM app_sessions s WHERE s.user_id = u.user_id AND s.revoked_at IS NULL
                                                         AND s.expires_at > now())
            FROM app_users u
            LEFT JOIN app_login_state l USING (user_id) LEFT JOIN app_user_mfa m USING (user_id)
            WHERE u.role = 'ADMIN' ORDER BY u.user_id""")
        rows = cur.fetchall()
    if not rows:
        print("관리자 없음 — create-admin 으로 만든다")
    for login, name, active, locked, mfa, not_ready, codes, sess in rows:
        print(f"{login:<20} {name:<16} {'활성' if active else '비활성'}  {'잠김' if locked else '-'}  "
              f"2단계 {'확인값 없음(fill_mfa_verifier.py)' if not_ready else '등록' if mfa else '미등록'}  복구코드 {codes}개 남음  세션 {sess}")
    conn.rollback()


def cmd_create_admin(conn, a):
    login, name = a.login.strip(), a.name.strip()
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM app_users WHERE role = 'ADMIN' AND is_active")
        if cur.fetchone()[0] and not a.additional:
            sys.exit("이미 활성 관리자가 있습니다. 관리자를 더 만들려면 --additional (또는 API 의 사용자 관리)")
        cur.execute("SELECT login_name FROM app_users WHERE lower(login_name) = lower(%s)", (login,))
        row = cur.fetchone()
        if row and row[0] == login:
            sys.exit(f"'{login}' 은 이미 있습니다 — 복구는 recover")
        if row:                                            # 아이디는 대소문자를 가리지 않고 하나만(V046)
            sys.exit(f"'{login}' 은 대소문자만 다른 '{row[0]}' 와 겹칩니다 — 아이디는 대소문자를 가리지 않습니다. "
                     "다른 아이디를 쓰거나, 그 계정이면 recover")
    phc = read_new_password(login, name, a.password_stdin)
    with conn, conn.cursor() as cur:
        try:
            cur.execute("INSERT INTO app_users (login_name, display_name, password_hash, role, department) "
                        "VALUES (%s, %s, %s, 'ADMIN', NULL) RETURNING user_id", (login, name, phc))
        except psycopg2.errors.UniqueViolation:         # 확인과 넣기 사이에 누가 먼저 만든 경우
            sys.exit(f"'{login}' (대소문자 무시)은 이미 있습니다 — 다른 아이디를 쓰거나 recover")
        except psycopg2.errors.CheckViolation:
            sys.exit("거부: 아이디·이름 형식이 맞지 않습니다(아이디는 영문·숫자·._@- 3~64자, 이름 1~100자)")
        uid = cur.fetchone()[0]
        event(cur, "USER_CREATE", uid, {"role": "ADMIN"})
    print(f"관리자 '{login}' 을 만들었습니다. https://localhost:8443/login 에서 로그인하면 2단계 등록(QR) 화면으로 갑니다.")


def cmd_recover(conn, a):
    if not (a.password or a.reset_mfa or a.unlock or a.activate):
        sys.exit("무엇을 복구할지 고르세요: --password / --reset-mfa / --unlock / --activate")
    with conn.cursor() as cur:
        uid, name, role, active = find_user(cur, a.login)
    conn.rollback()
    if role != "ADMIN" and not a.any_role:
        sys.exit(f"'{a.login}' 은 관리자({role})가 아닙니다 — 일반 사용자는 API 의 사용자 관리로(또는 --any-role)")
    phc = read_new_password(a.login, name, a.password_stdin) if a.password else None
    done = []
    with conn, conn.cursor() as cur:
        if a.activate and not active:
            cur.execute("UPDATE app_users SET is_active = true WHERE user_id = %s", (uid,))
            event(cur, "USER_ACTIVATE", uid)
            done.append("활성화")
        if phc:
            cur.execute("UPDATE app_users SET password_hash = %s, must_change_password = false, "
                        "updated_at = now() WHERE user_id = %s", (phc, uid))
            event(cur, "PASSWORD_RESET", uid)
            done.append("비밀번호")
        if a.reset_mfa:
            cur.execute("DELETE FROM app_user_recovery_codes WHERE user_id = %s", (uid,))
            cur.execute("DELETE FROM app_user_mfa WHERE user_id = %s", (uid,))
            event(cur, "MFA_RESET", uid)
            done.append("2단계 초기화(다음 로그인 때 다시 등록)")
        if a.unlock or phc:
            # 결과를 받지 않은 확인 시도를 먼저 정리한다 — 남겨 두면 풀자마자 실패로 세어진다(V065)
            cur.execute("SELECT fn_auth_settle_user(%s, interval '0')", (uid,))
            cur.execute("UPDATE app_login_state SET failed_count = 0, window_started_at = NULL, locked_until = NULL "
                        "WHERE user_id = %s", (uid,))
            event(cur, "UNLOCK", uid)
            done.append("잠금 해제")
        n = revoke(cur, uid)
    print(f"'{a.login}': {', '.join(done)} — 세션 {n}개 끊음")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    c = sub.add_parser("create-admin")
    c.add_argument("--login", required=True)
    c.add_argument("--name", required=True)
    c.add_argument("--additional", action="store_true", help="활성 관리자가 이미 있어도 하나 더")
    c.add_argument("--password-stdin", action="store_true", help=argparse.SUPPRESS)
    r = sub.add_parser("recover")
    r.add_argument("--login", required=True)
    r.add_argument("--password", action="store_true", help="새 비밀번호 입력(프롬프트)")
    r.add_argument("--reset-mfa", action="store_true")
    r.add_argument("--unlock", action="store_true")
    r.add_argument("--activate", action="store_true")
    r.add_argument("--any-role", action="store_true", help=argparse.SUPPRESS)
    r.add_argument("--password-stdin", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args()
    conn = connect()
    try:
        {"status": cmd_status, "create-admin": cmd_create_admin, "recover": cmd_recover}[a.cmd](conn, a)
    finally:
        conn.close()


if __name__ == "__main__":
    main()

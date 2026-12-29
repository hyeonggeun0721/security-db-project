"""V065 로그인 함수(시도 → 커밋 → 결과)를 시험에서 부르는 도우미. PROOF 가 비밀번호(argon2id 결과값) 자리.

DB 시험 대부분은 한 트랜잭션 안에서 돌고 되돌린다. V065 는 시도와 결과가 **다른 트랜잭션**이어야 하므로,
superuser 로 시도의 begun_xid 를 옛 값으로 바꿔 '커밋된 시도'를 흉내 낸다(committed()).
진짜 규칙은 실제로 커밋하는 test_auth_verify_db.py 와 test_api*.py 가 확인한다.
"""
import base64
import hashlib
import secrets
import time
from contextlib import contextmanager


def _b64(b):
    return base64.b64encode(b).decode().rstrip("=")


def phc_of(proof, salt=b"saltsaltsaltsalt"):
    return f"$argon2id-sha256$v=19$m=65536,t=3,p=4${_b64(salt)}${_b64(hashlib.sha256(proof).digest())}"


PROOF, PROOF2, WRONG = b"p" * 32, b"q" * 32, b"w" * 32
PHC, PHC2 = phc_of(PROOF), phc_of(PROOF2, b"othersaltothersa")
CIPHER = b"\x01" * 60                                   # 암호문 자리(형식만)
SECRET = b"12345678901234567890"                        # 2단계 비밀키(RFC 6238 의 시험용 값)
SECRET_SHA = hashlib.sha256(SECRET).digest()


def totp(secret=SECRET, step=None):
    import hmac
    step = int(time.time() // 30) if step is None else step
    mac = hmac.new(secret, step.to_bytes(8, "big"), hashlib.sha1).digest()
    o = mac[19] & 15
    return f"{(int.from_bytes(mac[o:o + 4], 'big') & 0x7FFFFFFF) % 1_000_000:06d}"


@contextmanager
def as_role(cur, role, token=None):
    cur.execute(f"SET LOCAL ROLE {role}")
    cur.execute("SELECT set_config('app.session', %s, true)", (token or "",))
    try:
        yield
    finally:
        cur.execute("RESET ROLE")
        cur.execute("SELECT set_config('app.session', '', true)")


def call(cur, sql, args):
    """svc_auth 로 함수 하나."""
    with as_role(cur, "svc_auth"):
        cur.execute(sql, args)
        return cur.fetchone()[0]


def committed(cur, attempt, step=None):
    """같은 트랜잭션의 시도를 '이미 커밋된 것'으로. step 을 주면 맞은 시간 단계도 그 값으로(재사용 시험용)."""
    cur.execute("UPDATE app_auth_attempts SET begun_xid = '3', matched_ref = coalesce(%s, matched_ref) WHERE attempt_id = %s",
                (step, attempt))
    assert cur.rowcount == 1
    return attempt


def try_login(cur, uid, proof=PROOF, addr="10.0.0.1", token=None):
    """로그인. 되면 토큰, 아니면 None."""
    cur.execute("SELECT login_name FROM app_users WHERE user_id = %s", (uid,))
    name = cur.fetchone()[0]
    tok = token or secrets.token_urlsafe(32)
    a = committed(cur, call(cur, "SELECT fn_auth_login_begin(%s, %s, NULL, %s)", (name, proof, addr)))
    return tok if call(cur, "SELECT fn_auth_login_finish(%s, %s, 'pytest')", (a, tok)) is not None else None


def password_begin(cur, tok, proof=PROOF):
    return committed(cur, call(cur, "SELECT fn_auth_password_begin(%s, %s, '10.0.0.1')", (tok, proof)))


def reauth_finish(cur, tok, proof=PROOF):
    return call(cur, "SELECT fn_auth_reauth_finish(%s, %s)", (tok, password_begin(cur, tok, proof)))


def change_password(cur, tok, proof=PROOF, new=PHC2):
    new_tok = secrets.token_urlsafe(32)
    a = password_begin(cur, tok, proof)
    return new_tok if call(cur, "SELECT fn_auth_change_password(%s, %s, %s, %s)", (tok, a, new, new_tok)) is not None else None


def mfa_begin(cur, tok):
    call(cur, "SELECT fn_auth_mfa_begin(%s, %s, %s, NULL)", (tok, CIPHER, SECRET_SHA))


def mfa_code(cur, tok, step=None, *, code=None, secret=SECRET, recovery=None):
    """코드 확인(또는 recovery 를 주면 등록 확인). 되면 새 토큰."""
    new = secrets.token_urlsafe(32)
    a = committed(cur, call(cur, "SELECT fn_auth_mfa_code_begin(%s, %s, %s, NULL)", (tok, secret, code or totp())), step)
    ok = call(cur, "SELECT fn_auth_mfa_complete(%s, %s, %s, %s)", (tok, a, new, recovery))
    return new if ok is not None else None


def recover(cur, tok, code):
    new = secrets.token_urlsafe(32)
    a = committed(cur, call(cur, "SELECT fn_auth_recovery_begin(%s, %s, NULL)", (tok, code)))
    return new if call(cur, "SELECT fn_auth_recovery_complete(%s, %s, %s)", (tok, a, new)) is not None else None


def locked_until(cur, uid):
    cur.execute("SELECT max(locked_until) FROM app_login_state WHERE user_id = %s AND locked_until > now()", (uid,))
    return cur.fetchone()[0]

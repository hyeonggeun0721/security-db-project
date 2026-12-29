"""로그인·2단계·비밀번호 흐름(HTML 과 JSON 이 함께 쓴다). 맞는지는 **DB 함수가 직접 판단**한다(V065).

- API 는 근거(argon2id 결과값, 푼 TOTP 비밀키와 코드)를 보내고, DB 가 비교·계산·실패 기록·잠금을 모두 한다.
- 확인은 트랜잭션 두 개다: …_begin(시도를 적음, 결과는 모름) → 커밋 → …_finish/…_complete(결과). 같은 트랜잭션이면 DB 가 거부한다.
- 결과값과 비밀키는 비밀번호만큼 민감하다. 서버 측 바인드 인자로만 넘긴다(db.py).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime

import psycopg

from . import passwords, security
from .db import Database

GENERIC_LOGIN_FAIL = "아이디 또는 비밀번호가 맞지 않거나, 지금은 로그인할 수 없는 계정입니다."


def client_addr(request) -> str | None:
    host = request.client.host if request.client else None
    try:
        return str(ipaddress.ip_address(host)) if host else None
    except ValueError:
        return None


def user_agent(request) -> str | None:
    ua = request.headers.get("user-agent")
    return ua[:200] if ua else None


@dataclass
class Session:
    token: str
    session_id: int
    user_id: int
    login_name: str
    display_name: str
    role: str
    department: str | None
    mfa_required: bool
    mfa_enabled: bool
    mfa_pending: bool
    mfa_verified: bool
    must_change_password: bool
    created_at: datetime
    expires_at: datetime

    @property
    def needs_mfa(self) -> bool:
        return self.mfa_required and not self.mfa_verified

    @property
    def authenticated(self) -> bool:
        """업무에 쓸 수 있는 세션(2단계·임시 비밀번호까지 끝남). DB 의 fn_app_session_user() 와 같은 판단."""
        return not self.needs_mfa and not self.must_change_password


def load_session(db: Database, token: str | None) -> Session | None:
    """살아 있는 세션이면 마지막 사용 시각을 갱신(1분 규칙은 DB)하고 상태를 돌려준다."""
    if not security.valid_token(token):
        return None
    with db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_touch(%s) AS alive", (token,))
        if not cur.fetchone()["alive"]:
            return None
        cur.execute("SELECT * FROM fn_auth_session_state(%s)", (token,))
        row = cur.fetchone()
    if row is None:
        return None
    return Session(token=token, **row)


# ---------------------------------------------------------------------------
# 로그인
# ---------------------------------------------------------------------------
@dataclass
class LoginResult:
    ok: bool
    token: str | None = None
    message: str = GENERIC_LOGIN_FAIL


def _password_proof(db: Database, login_name: str, password: str) -> bytes:
    """소금값을 받아 argon2id 결과값을 만든다. 없는 아이디도 DB 가 늘 같은 가짜 소금값을 준다. 계산 중에는 연결을 잡지 않는다."""
    with db.auth_tx() as cur:
        cur.execute("SELECT salt FROM fn_auth_password_params(%s)", (login_name,))
        salt = bytes(cur.fetchone()["salt"])
    return passwords.derive(password or "", salt)


def login(db: Database, keys: security.Keys, login_name: str, password: str, addr: str | None,
          ua: str | None) -> LoginResult:
    """없는 아이디·틀린 비밀번호·잠김·비활성 모두 같은 메시지, 같은 경로(argon2 1회 + DB 트랜잭션 3번). 이유는 API 도 모른다."""
    login_name = (login_name or "").strip()[:200]
    proof = _password_proof(db, login_name, password)
    with db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_login_begin(%s, %s, %s, %s) AS attempt",
                    (login_name, proof, keys.login_hmac(login_name), addr))
        attempt = cur.fetchone()["attempt"]
    token = security.new_token()
    with db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_login_finish(%s, %s, %s) AS sid", (attempt, token, ua))
        sid = cur.fetchone()["sid"]
    return LoginResult(False) if sid is None else LoginResult(True, token=token, message="")


def logout(db: Database, token: str, addr: str | None) -> None:
    with db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_logout(%s, %s)", (token, addr))


# ---------------------------------------------------------------------------
# 2단계
# ---------------------------------------------------------------------------
@dataclass
class MfaResult:
    ok: bool
    token: str | None = None
    message: str = ""
    session_ended: bool = False
    recovery_codes: list[str] | None = None


def mfa_begin(db: Database, keys: security.Keys, s: Session, issuer: str, addr: str | None) -> tuple[str, str, str]:
    """등록 시작: (otpauth URI, 수동 입력용 base32, QR SVG). DB 에는 암호문과 sha256(비밀키)만."""
    secret = security.new_totp_secret()
    blob = keys.encrypt_totp(s.user_id, secret)
    with db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_mfa_begin(%s, %s, %s, %s)", (s.token, blob, security.totp_verifier(secret), addr))
    uri = security.otpauth_uri(issuer, s.login_name, secret)
    return uri, security.b32(secret), security.qr_svg(uri)


LOCKED_OUT = "실패가 많아 계정이 잠겼습니다. 15분 뒤에 다시 로그인하세요."


def _not_ok(db: Database, s: Session, message: str) -> MfaResult:
    """확인 실패 뒤: 이 세션도 끊겼는지(5회째) 보고 문구를 고른다. 기록·잠금은 DB 가 이미 했다."""
    if load_session(db, s.token) is None:
        return MfaResult(False, message=LOCKED_OUT, session_ended=True)
    with db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_session_locked(%s) AS locked", (s.token,))
        if cur.fetchone()["locked"]:
            return MfaResult(False, message="계정이 잠겨 있어 지금은 확인할 수 없습니다.")
    return MfaResult(False, message=message)


def mfa_verify(db: Database, keys: security.Keys, s: Session, code: str, addr: str | None,
               enrolling: bool = False) -> MfaResult:
    """코드 확인. enrolling=True 면 등록 확인(복구 코드 발급). 비밀키를 풀어 코드와 함께 DB 에 보내면 DB 가 계산한다."""
    with db.auth_tx() as cur:
        cur.execute("SELECT secret_ciphertext, enabled, ready FROM fn_auth_mfa_state(%s)", (s.token,))
        row = cur.fetchone()
    if row is None or enrolling == row["enabled"]:
        return MfaResult(False, message="2단계 인증 상태가 맞지 않습니다. 처음부터 다시 하세요.")
    if not row["ready"]:                             # V065 적용 뒤 fill_mfa_verifier.py 를 아직 안 돌림 — DB 도 통과시키지 않는다
        return MfaResult(False, message="이 계정의 2단계 확인값이 아직 준비되지 않았습니다. 복구 코드를 쓰거나 관리자에게 알리세요.")
    secret = keys.decrypt_totp(s.user_id, row["secret_ciphertext"])
    with db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_mfa_code_begin(%s, %s, %s, %s) AS attempt",
                    (s.token, secret, (code or "").strip().replace(" ", ""), addr))
        attempt = cur.fetchone()["attempt"]
    codes = security.new_recovery_codes() if enrolling else None
    new = security.new_token()
    with db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_mfa_complete(%s, %s, %s, %s) AS sid", (s.token, attempt, new, codes))
        sid = cur.fetchone()["sid"]
    if sid is None:
        return _not_ok(db, s, "코드가 맞지 않거나 이미 쓴 코드입니다. 다음 코드를 기다려 입력하세요.")
    return MfaResult(True, token=new, recovery_codes=codes)


def mfa_recovery(db: Database, s: Session, code: str, addr: str | None) -> MfaResult:
    with db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_recovery_begin(%s, %s, %s) AS attempt", (s.token, security.normalize_recovery(code), addr))
        attempt = cur.fetchone()["attempt"]
    new = security.new_token()
    with db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_recovery_complete(%s, %s, %s) AS sid", (s.token, attempt, new))
        sid = cur.fetchone()["sid"]
    if sid is None:
        return _not_ok(db, s, "복구 코드가 맞지 않습니다.")
    return MfaResult(True, token=new)


# ---------------------------------------------------------------------------
# 세션 안에서 현재 비밀번호 확인 — 비밀번호 변경, 관리 동작 재확인
# ---------------------------------------------------------------------------
def _password_begin(db: Database, s: Session, password: str, addr: str | None):
    proof = _password_proof(db, s.login_name, password)
    with db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_password_begin(%s, %s, %s) AS attempt", (s.token, proof, addr))
        return cur.fetchone()["attempt"]


def change_password(db: Database, s: Session, current: str, new: str, addr: str | None) -> MfaResult:
    """새 비밀번호 규칙을 먼저 본다(DB 를 부르기 전, 입력만으로 정해지므로 현재 비밀번호가 맞는지는 드러나지 않는다)."""
    err = passwords.policy_error(new, s.login_name, s.display_name)
    if err is None and new == current:
        err = "지금과 다른 비밀번호를 쓰세요."
    if err:
        return MfaResult(False, message=err)
    tok = security.new_token()
    try:
        phc = passwords.hash_password(new)               # 시도를 적기 전에 — 여기서 503(바쁨)이 나도 실패로 세지 않게
        attempt = _password_begin(db, s, current, addr)
        with db.auth_tx() as cur:
            cur.execute("SELECT fn_auth_change_password(%s, %s, %s, %s) AS sid", (s.token, attempt, phc, tok))
            sid = cur.fetchone()["sid"]
    except psycopg.errors.InsufficientPrivilege:          # 그 사이 세션이 끝남
        return MfaResult(False, message="세션이 끝났습니다.", session_ended=True)
    if sid is None:
        return _not_ok(db, s, "현재 비밀번호가 맞지 않습니다.")
    return MfaResult(True, token=tok)


def reauth(db: Database, s: Session, password: str, addr: str | None) -> MfaResult:
    """현재 비밀번호 재확인(2-5, V057) — 맞으면 DB 가 이 세션에 5분짜리 1회 표시를 남기고, 관리 함수가 그 표시를 쓰고 지운다."""
    try:
        attempt = _password_begin(db, s, password, addr)
        with db.auth_tx() as cur:
            cur.execute("SELECT fn_auth_reauth_finish(%s, %s) AS ok", (s.token, attempt))
            ok = cur.fetchone()["ok"]
    except psycopg.errors.InsufficientPrivilege:
        return MfaResult(False, message="세션이 끝났습니다.", session_ended=True)
    if not ok:
        return _not_ok(db, s, "현재 비밀번호가 맞지 않습니다.")
    return MfaResult(True)

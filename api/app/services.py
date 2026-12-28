"""로그인·2단계·비밀번호 흐름(HTML 과 JSON 이 함께 쓴다). 판단의 근거는 DB 함수(V050~V052)의 결과다."""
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


def login(db: Database, keys: security.Keys, login_name: str, password: str, addr: str | None,
          ua: str | None) -> LoginResult:
    """없는 아이디·틀린 비밀번호·잠김·비활성 모두 같은 메시지, argon2 검증 1회 + DB 호출 2번으로 같은 경로."""
    login_name = (login_name or "").strip()[:200]
    with db.auth_tx() as cur:
        cur.execute("SELECT user_id, password_hash, is_active, locked_until FROM fn_auth_lookup(%s)", (login_name,))
        row = cur.fetchone()
    ok = passwords.verify_password(row["password_hash"] if row else None, password or "")
    if row is None:
        with db.auth_tx() as cur:
            cur.execute("SELECT fn_auth_login_failed(NULL, %s, %s)", (keys.login_hmac(login_name), addr))
        return LoginResult(False)
    uid = row["user_id"]
    if not ok or not row["is_active"] or row["locked_until"] is not None:
        # 잠긴 동안·비활성 계정의 시도도 기록만(잠금 연장은 DB 가 하지 않음). 비밀번호가 맞았는지는 응답에 드러내지 않는다
        with db.auth_tx() as cur:
            cur.execute("SELECT fn_auth_login_failed(%s, NULL, %s)", (uid, addr))
        return LoginResult(False)
    token = security.new_token()
    try:
        with db.auth_tx() as cur:
            cur.execute("SELECT fn_auth_login_succeeded(%s, %s, %s, %s)", (uid, token, addr, ua))
    except psycopg.errors.InsufficientPrivilege:          # 그 사이에 잠김·비활성
        return LoginResult(False)
    return LoginResult(True, token=token, message="")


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
    """등록 시작: (otpauth URI, 수동 입력용 base32, QR SVG). 비밀키는 암호문만 DB 에."""
    secret = security.new_totp_secret()
    blob = keys.encrypt_totp(s.user_id, secret)
    with db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_mfa_begin(%s, %s, %s)", (s.token, blob, addr))
    uri = security.otpauth_uri(issuer, s.login_name, secret)
    return uri, security.b32(secret), security.qr_svg(uri)


def _mfa_secret(db: Database, keys: security.Keys, s: Session) -> tuple[bytes | None, bool]:
    with db.auth_tx() as cur:
        cur.execute("SELECT secret_ciphertext, enabled FROM fn_auth_mfa_state(%s)", (s.token,))
        row = cur.fetchone()
    if row is None:
        return None, False
    return keys.decrypt_totp(s.user_id, row["secret_ciphertext"]), row["enabled"]


def _failed(db: Database, s: Session, addr: str | None) -> MfaResult:
    with db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_mfa_failed(%s, %s) AS locked", (s.token, addr))
        locked = cur.fetchone()["locked"]
    if locked is not None:
        return MfaResult(False, message="실패가 많아 계정이 잠겼습니다. 15분 뒤에 다시 로그인하세요.", session_ended=True)
    return MfaResult(False, message="코드가 맞지 않습니다.")


def mfa_verify(db: Database, keys: security.Keys, s: Session, code: str, addr: str | None,
               enrolling: bool = False) -> MfaResult:
    """코드 확인. enrolling=True 면 등록 확인(복구 코드 발급)."""
    secret, enabled = _mfa_secret(db, keys, s)
    if secret is None or (enrolling and enabled) or (not enrolling and not enabled):
        return MfaResult(False, message="2단계 인증 상태가 맞지 않습니다. 처음부터 다시 하세요.")
    step = security.totp_match(secret, code)
    if step is None:
        return _failed(db, s, addr)
    codes = security.new_recovery_codes() if enrolling else None
    new = security.new_token()
    with db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_mfa_complete(%s, %s, %s, %s, %s) AS sid", (s.token, step, new, codes, addr))
        sid = cur.fetchone()["sid"]
    if sid is None:                                  # 재사용 코드 또는 잠김 — DB 가 실패로 셈
        st = load_session(db, s.token)
        if st is None:
            return MfaResult(False, message="실패가 많아 계정이 잠겼습니다. 15분 뒤에 다시 로그인하세요.", session_ended=True)
        return MfaResult(False, message="이미 쓴 코드이거나 지금은 확인할 수 없습니다. 다음 코드를 기다려 입력하세요.")
    return MfaResult(True, token=new, recovery_codes=codes)


def mfa_recovery(db: Database, s: Session, code: str, addr: str | None) -> MfaResult:
    new = security.new_token()
    with db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_recovery_complete(%s, %s, %s, %s) AS sid",
                    (s.token, security.normalize_recovery(code), new, addr))
        sid = cur.fetchone()["sid"]
    if sid is None:
        if load_session(db, s.token) is None:
            return MfaResult(False, message="실패가 많아 계정이 잠겼습니다. 15분 뒤에 다시 로그인하세요.", session_ended=True)
        return MfaResult(False, message="복구 코드가 맞지 않습니다.")
    return MfaResult(True, token=new)


# ---------------------------------------------------------------------------
# 비밀번호 변경
# ---------------------------------------------------------------------------
def change_password(db: Database, s: Session, current: str, new: str, addr: str | None) -> MfaResult:
    with db.auth_tx() as cur:
        cur.execute("SELECT password_hash, locked_until FROM fn_auth_lookup(%s)", (s.login_name,))
        row = cur.fetchone()
    if row is None:
        return MfaResult(False, message="세션이 끝났습니다.", session_ended=True)
    if row["locked_until"] is not None:
        passwords.verify_password(None, current or "")          # 같은 비용
        return MfaResult(False, message="계정이 잠겨 있어 지금은 비밀번호를 바꿀 수 없습니다.")
    if not passwords.verify_password(row["password_hash"], current or ""):
        with db.auth_tx() as cur:
            cur.execute("SELECT fn_auth_reauth_failed(%s, %s) AS locked", (s.token, addr))
            locked = cur.fetchone()["locked"]
        if locked is not None:
            ended = load_session(db, s.token) is None
            return MfaResult(False, message="실패가 많아 계정이 잠겼습니다.", session_ended=ended)
        return MfaResult(False, message="현재 비밀번호가 맞지 않습니다.")
    err = passwords.policy_error(new, s.login_name, s.display_name)
    if err:
        return MfaResult(False, message=err)
    if new == current:
        return MfaResult(False, message="지금과 다른 비밀번호를 쓰세요.")
    phc = passwords.hash_password(new)
    tok = security.new_token()
    try:
        with db.auth_tx() as cur:
            cur.execute("SELECT fn_auth_change_password(%s, %s, %s, %s)", (s.token, phc, tok, addr))
    except psycopg.errors.InsufficientPrivilege:
        return MfaResult(False, message="지금은 비밀번호를 바꿀 수 없습니다.")
    return MfaResult(True, token=tok)


# ---------------------------------------------------------------------------
# 현재 비밀번호 재확인(2-5, V057) — 사용자 만들기·역할 변경·비밀번호·2단계 초기화 직전.
# 맞으면 DB 가 이 세션에 5분짜리 1회 표시를 남기고, 관리 함수가 그 표시를 쓰고 지운다. 틀리면 2-2A 규칙대로 실패 횟수에 합산.
# ---------------------------------------------------------------------------
def reauth(db: Database, s: Session, password: str, addr: str | None) -> MfaResult:
    with db.auth_tx() as cur:
        cur.execute("SELECT password_hash, locked_until FROM fn_auth_lookup(%s)", (s.login_name,))
        row = cur.fetchone()
    if row is None:
        return MfaResult(False, message="세션이 끝났습니다.", session_ended=True)
    if row["locked_until"] is not None:
        passwords.verify_password(None, password or "")
        return MfaResult(False, message="계정이 잠겨 있습니다.")
    if not passwords.verify_password(row["password_hash"], password or ""):
        with db.auth_tx() as cur:
            cur.execute("SELECT fn_auth_reauth_failed(%s, %s) AS locked", (s.token, addr))
            locked = cur.fetchone()["locked"]
        if locked is not None:
            ended = load_session(db, s.token) is None
            return MfaResult(False, message="실패가 많아 계정이 잠겼습니다.", session_ended=ended)
        return MfaResult(False, message="현재 비밀번호가 맞지 않습니다.")
    with db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_reauth_ok(%s, %s) AS ok", (s.token, addr))
        ok = cur.fetchone()["ok"]
    if not ok:
        return MfaResult(False, message="지금은 확인할 수 없습니다. 다시 로그인하세요.")
    return MfaResult(True)

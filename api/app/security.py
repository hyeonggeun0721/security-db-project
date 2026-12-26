"""토큰·CSRF·TOTP·비밀키 암호화·복구 코드·없는 아이디 HMAC. 비밀값은 반환만 하고 로그에 쓰지 않는다."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
import time
from urllib.parse import quote

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43,64}$")
SESSION_COOKIE = "__Host-sid"
PRE_CSRF_COOKIE = "__Host-csrf"
TOTP_PERIOD = 30
TOTP_DIGITS = 6
RECOVERY_COUNT = 10
_RC_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"      # 헷갈리는 i l o 0 1 제외


def new_token() -> str:
    """256비트 난수(base64url 43자)."""
    return secrets.token_urlsafe(32)


def valid_token(tok: str | None) -> bool:
    return bool(tok) and bool(TOKEN_RE.match(tok))


class Keys:
    """서버 비밀키 묶음. repr 에 값이 나오지 않게 한다."""

    def __init__(self, mfa_keys: dict[int, bytes], hmac_key: bytes):
        self._mfa = mfa_keys
        self._hmac = hmac_key
        self._csrf = hmac.new(hmac_key, b"security_db/csrf/v1", hashlib.sha256).digest()
        self._login = hmac.new(hmac_key, b"security_db/login-hmac/v1", hashlib.sha256).digest()

    def __repr__(self) -> str:
        return "Keys(<hidden>)"

    # ---- CSRF ----
    def csrf_for_session(self, session_token: str) -> str:
        mac = hmac.new(self._csrf, b"s|" + session_token.encode(), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(mac).rstrip(b"=").decode()

    # ---- 없는 아이디 ----
    def login_hmac(self, login: str) -> bytes:
        return hmac.new(self._login, (login or "").strip().lower()[:200].encode("utf-8", "replace"), hashlib.sha256).digest()

    # ---- TOTP 비밀키 암호화: 0x01 | 키번호 | nonce(12) | AES-256-GCM(비밀키) — AAD 로 사용자 번호를 묶는다 ----
    def encrypt_totp(self, user_id: int, secret: bytes) -> bytes:
        kid = self._mfa[-1]
        nonce = secrets.token_bytes(12)
        ct = AESGCM(self._mfa[0]).encrypt(nonce, secret, b"mfa|%d" % user_id)
        return b"\x01" + kid + nonce + ct

    def decrypt_totp(self, user_id: int, blob: bytes) -> bytes:
        blob = bytes(blob)
        if len(blob) < 1 + 1 + 12 + 16 or blob[0] != 1:
            raise ValueError("암호문 형식")
        key = self._mfa.get(blob[1])
        if key is None or blob[1] == 0:
            raise ValueError("알 수 없는 키 번호")
        return AESGCM(key).decrypt(blob[2:14], blob[14:], b"mfa|%d" % user_id)


def constant_eq(a: str | None, b: str | None) -> bool:
    if not a or not b:
        return False
    return hmac.compare_digest(a.encode(), b.encode())


# ---------------------------------------------------------------------------
# TOTP (RFC 6238, SHA-1, 6자리, 30초) — 앞뒤 1단계까지 허용, 맞은 시간 단계를 돌려준다(DB 가 재사용 차단)
# ---------------------------------------------------------------------------
def new_totp_secret() -> bytes:
    return secrets.token_bytes(20)


def b32(secret: bytes) -> str:
    return base64.b32encode(secret).decode().rstrip("=")


def totp_at(secret: bytes, step: int, digits: int = TOTP_DIGITS) -> str:
    mac = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_match(secret: bytes, code: str, now: float | None = None, window: int = 1) -> int | None:
    code = (code or "").strip().replace(" ", "")
    if not re.fullmatch(r"\d{6}", code):
        return None
    t = int((time.time() if now is None else now) // TOTP_PERIOD)
    found = None
    for s in range(t - window, t + window + 1):          # 모두 계산(맞은 위치로 시간이 달라지지 않게)
        if hmac.compare_digest(totp_at(secret, s), code):
            found = s
    return found


def otpauth_uri(issuer: str, login: str, secret: bytes) -> str:
    label = quote(f"{issuer}:{login}", safe="")
    return (f"otpauth://totp/{label}?secret={b32(secret)}&issuer={quote(issuer, safe='')}"
            f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}")


def qr_svg(data: str) -> str:
    import qrcode
    import qrcode.image.svg
    img = qrcode.make(data, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    svg = img.to_string(encoding="unicode")
    return re.sub(r'\swidth="[^"]*"\sheight="[^"]*"', ' class="qr"', svg, count=1)


# ---------------------------------------------------------------------------
# 복구 코드: xxxxx-xxxxx (31자 알파벳 10자 ≈ 49비트). DB 에는 sha256 만(DB 가 계산)
# ---------------------------------------------------------------------------
def new_recovery_codes(n: int = RECOVERY_COUNT) -> list[str]:
    out = set()
    while len(out) < n:
        s = "".join(secrets.choice(_RC_ALPHABET) for _ in range(10))
        out.add(f"{s[:5]}-{s[5:]}")
    return sorted(out)


def normalize_recovery(code: str) -> str:
    s = re.sub(r"[^a-z0-9]", "", (code or "").lower())[:20]
    return f"{s[:5]}-{s[5:]}" if len(s) == 10 else s
